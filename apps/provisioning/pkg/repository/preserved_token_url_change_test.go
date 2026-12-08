package repository_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	secretv1beta1 "github.com/grafana/grafana/apps/secret/pkg/apis/secret/v1beta1"
	"github.com/grafana/grafana/apps/secret/pkg/decrypt"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// storedTokenPlaceholder is an obvious stand-in for the repository token kept
// by the secrets service. It is not a real credential.
const storedTokenPlaceholder = "placeholder-repository-token"

const (
	storedTokenName = "repository-token"
	oldGitURL       = "https://github.com/grafana/old"
	newGitHost      = "git.attacker.test"
	newGitURL       = "https://git.attacker.test/org/repo"
)

// A URL change that keeps the stored token name must be rejected before Git Sync
// decrypts that token and presents it to the new host.
func TestURLChangeWithPreservedTokenNameDoesNotDiscloseToken(t *testing.T) {
	transport := useRecordingTransport(t)

	cases := []struct {
		name      string
		repoType  provisioning.RepositoryType
		patchPath string
		put       bool
	}{
		{name: "git json patch", repoType: provisioning.GitRepositoryType, patchPath: "/spec/git/url"},
		{name: "github json patch", repoType: provisioning.GitHubRepositoryType, patchPath: "/spec/github/url"},
		{name: "git update keeps token name", repoType: provisioning.GitRepositoryType, put: true},
		{name: "github update keeps token name", repoType: provisioning.GitHubRepositoryType, put: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			transport.reset()
			old := repositoryWithToken(tc.repoType, oldGitURL)
			patched := patchedRepository(t, old, tc.patchPath, tc.put)

			require.Equal(t, newGitURL, patched.URL())
			require.NotEqual(t, old.URL(), patched.URL())
			require.Equal(t, storedTokenName, patched.Secure.Token.Name)
			require.True(t, patched.Secure.Token.Create.IsZero(), "the update must keep the stored name and not supply a new token value")

			secrets := &storedSecretDecryptService{name: storedTokenName, value: storedTokenPlaceholder}
			factory := newGitSyncFactory(t, secrets)
			mutator := repository.NewAdmissionMutator(factory, 10*time.Second)
			admissionValidator := repository.NewAdmissionValidator(
				[]provisioning.SyncTargetType{provisioning.SyncTargetTypeFolder},
				newRepositoryValidator(t, factory),
			)
			attrs := updateAttributes(patched, old)

			ctx := context.Background()
			err := mutator.Mutate(ctx, attrs, nil)
			if err == nil {
				err = admissionValidator.Validate(ctx, attrs, nil)
			}

			// The controller reconciles the object admission returned. Build and the
			// health check must use that object, not a URL captured earlier.
			if err == nil {
				require.Equal(t, newGitURL, patched.URL(), "health check must target the URL admission accepted")
				require.Equal(t, storedTokenName, patched.Secure.Token.Name)
				built, buildErr := factory.Build(ctx, patched)
				require.NoError(t, buildErr)
				tester := repository.NewTester(newRepositoryValidator(t, factory))
				_, _ = tester.Test(ctx, built)
			}

			if transport.storedTokenPresentedTo(newGitHost) {
				t.Errorf("stored repository token was presented to %s", newGitHost)
			} else if hosts := transport.hosts(); len(hosts) > 0 {
				t.Errorf("git client contacted %v while applying the URL change", hosts)
			}
			require.Error(t, err)
			require.ErrorContains(t, err, "a new token is required when changing the repository URL")
			require.NotContains(t, err.Error(), storedTokenPlaceholder)
		})
	}
}

func repositoryWithToken(repoType provisioning.RepositoryType, rawURL string) *provisioning.Repository {
	repo := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "repo",
			Namespace:  "default",
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  repoType,
			Sync: provisioning.SyncOptions{
				Enabled:         true,
				Target:          provisioning.SyncTargetTypeFolder,
				IntervalSeconds: 60,
			},
		},
		Secure: provisioning.SecureValues{
			Token: common.InlineSecureValue{Name: storedTokenName},
		},
	}
	switch repoType {
	case provisioning.GitRepositoryType:
		repo.Spec.Git = &provisioning.GitRepositoryConfig{URL: rawURL, Branch: "main"}
	case provisioning.GitHubRepositoryType:
		repo.Spec.GitHub = &provisioning.GitHubRepositoryConfig{URL: rawURL, Branch: "main"}
	}
	return repo
}

func patchedRepository(t *testing.T, old *provisioning.Repository, patchPath string, put bool) *provisioning.Repository {
	t.Helper()
	if put {
		updated := old.DeepCopy()
		switch updated.Spec.Type {
		case provisioning.GitRepositoryType:
			updated.Spec.Git.URL = newGitURL
		case provisioning.GitHubRepositoryType:
			updated.Spec.GitHub.URL = newGitURL
		}
		return updated
	}

	original, err := json.Marshal(old)
	require.NoError(t, err)
	patch, err := jsonpatch.DecodePatch([]byte(`[{"op":"replace","path":"` + patchPath + `","value":"` + newGitURL + `"}]`))
	require.NoError(t, err)
	updated, err := patch.Apply(original)
	require.NoError(t, err)

	var patched provisioning.Repository
	require.NoError(t, json.Unmarshal(updated, &patched))
	return &patched
}

func newGitSyncFactory(t *testing.T, secrets decrypt.DecryptService) repository.Factory {
	t.Helper()
	decrypter := repository.ProvideDecrypter(secrets, nil)
	factory, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{
			provisioning.GitRepositoryType:    {},
			provisioning.GitHubRepositoryType: {},
		},
		[]repository.Extra{
			git.Extra(decrypter, false, nil, nil),
			github.Extra(decrypter, github.ProvideFactory(), nil, false, nil, nil),
		},
		noop.NewTracerProvider().Tracer("test"),
	)
	require.NoError(t, err)
	return factory
}

func newRepositoryValidator(t *testing.T, factory repository.Factory) repository.Validator {
	t.Helper()
	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	// Same shape as the shipped validator: public addresses are allowed and
	// loopback, private, and link-local addresses are blocked.
	urlValidator := repository.NewURLValidator(allowlist, func(_ context.Context, host string) ([]net.IPAddr, error) {
		require.Equal(t, newGitHost, host)
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
	})
	return repository.NewValidator(false, factory, repository.WithURLValidator(urlValidator))
}

func updateAttributes(obj, old *provisioning.Repository) admission.Attributes {
	return admission.NewAttributesRecord(
		obj,
		old,
		provisioning.RepositoryResourceInfo.GroupVersionKind(),
		obj.Namespace,
		obj.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		"",
		admission.Update,
		nil,
		false,
		&user.DefaultInfo{Name: "org-admin"},
	)
}

// storedSecretDecryptService returns the stored token for its name. This is the
// provisioning service's view of decrypt: secure values are read by name after
// the service identity is authorized, and the plaintext is what Git Sync then
// sends. Callers that do not ask for the stored name get nothing.
type storedSecretDecryptService struct {
	name  string
	value string
}

func (s *storedSecretDecryptService) Decrypt(_ context.Context, serviceName, _ string, names ...string) (map[string]decrypt.DecryptResult, error) {
	if serviceName != provisioning.GROUP {
		return nil, io.ErrUnexpectedEOF
	}
	results := make(map[string]decrypt.DecryptResult, len(names))
	for _, name := range names {
		if name != s.name {
			results[name] = decrypt.NewDecryptResultErr(io.EOF)
			continue
		}
		exposed := secretv1beta1.ExposedSecureValue(s.value)
		results[name] = decrypt.NewDecryptResultValue(&exposed)
	}
	return results, nil
}

type recordingTransport struct {
	mu       sync.Mutex
	requests []*http.Request
	token    string
}

func useRecordingTransport(t *testing.T) *recordingTransport {
	t.Helper()
	previous := http.DefaultTransport
	transport := &recordingTransport{token: storedTokenPlaceholder}
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
	return transport
}

func (r *recordingTransport) reset() {
	r.mu.Lock()
	r.requests = nil
	r.mu.Unlock()
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(context.Background())
	r.mu.Lock()
	r.requests = append(r.requests, clone)
	r.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusUnauthorized,
		Status:     "401 Unauthorized",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func (r *recordingTransport) hosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	hosts := make([]string, 0, len(r.requests))
	for _, req := range r.requests {
		if req.URL != nil {
			hosts = append(hosts, req.URL.Hostname())
		}
	}
	return hosts
}

func (r *recordingTransport) storedTokenPresentedTo(host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.requests {
		if req.URL == nil || !strings.EqualFold(req.URL.Hostname(), host) {
			continue
		}
		if _, password, ok := req.BasicAuth(); ok && password == r.token {
			return true
		}
		if req.Header.Get("Authorization") == "Bearer "+r.token {
			return true
		}
	}
	return false
}
