package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/endpoints/request"

	provisioningv0alpha1 "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	secretv1beta1 "github.com/grafana/grafana/apps/secret/pkg/apis/secret/v1beta1"
	"github.com/grafana/grafana/apps/secret/pkg/decrypt"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// connectorTokenPlaceholder is an obvious stand-in for the repository token
// kept by the secrets service. It is not a real credential.
const connectorTokenPlaceholder = "placeholder-repository-token"

// The test subresource repeats the admission rule: a URL change that keeps the
// stored token name must be refused before the repository is built and tested.
func TestTestConnector_PreservedTokenNameOnURLChangeDoesNotDiscloseToken(t *testing.T) {
	previous := http.DefaultTransport
	transport := &connectorRecordingTransport{token: connectorTokenPlaceholder}
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })

	cases := []provisioningv0alpha1.RepositoryType{
		provisioningv0alpha1.GitRepositoryType,
		provisioningv0alpha1.GitHubRepositoryType,
	}
	for _, repoType := range cases {
		t.Run(string(repoType), func(t *testing.T) {
			transport.reset()
			const (
				name     = "repo"
				tokenRef = "repository-token"
				newHost  = "git.attacker.test"
				newURL   = "https://git.attacker.test/org/repo"
			)

			old := connectorRepository(repoType, name, "https://github.com/grafana/old", tokenRef)
			updated := old.DeepCopy()
			switch repoType {
			case provisioningv0alpha1.GitRepositoryType:
				updated.Spec.Git.URL = newURL
			case provisioningv0alpha1.GitHubRepositoryType:
				updated.Spec.GitHub.URL = newURL
			}
			require.Equal(t, tokenRef, updated.Secure.Token.Name)
			require.True(t, updated.Secure.Token.Create.IsZero())

			body, err := json.Marshal(updated)
			require.NoError(t, err)

			secrets := &connectorDecryptService{name: tokenRef, value: connectorTokenPlaceholder}
			factory := connectorGitSyncFactory(t, secrets)
			validator := connectorRepositoryValidator(t, factory, newHost)
			connector := NewTestConnector(
				&testConnectorDeps{
					repo:        &staticTestRepository{cfg: old},
					repoFactory: factory,
				},
				repository.NewTester(validator),
			)

			ctx := request.WithNamespace(context.Background(), "default")
			responder := &testResponder{}
			handler, err := connector.Connect(ctx, name, nil, responder)
			require.NoError(t, err)
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/test", bytes.NewReader(body)).WithContext(ctx))

			if transport.storedTokenPresentedTo(newHost) {
				t.Errorf("stored repository token was presented to %s", newHost)
			} else if hosts := transport.hosts(); len(hosts) > 0 {
				t.Errorf("git client contacted %v while testing the URL change", hosts)
			}
			require.Error(t, responder.err)
			require.ErrorContains(t, responder.err, "a new token is required when changing the repository URL")
			require.NotContains(t, responder.err.Error(), connectorTokenPlaceholder)
		})
	}
}

func connectorRepository(repoType provisioningv0alpha1.RepositoryType, name, rawURL, tokenRef string) *provisioningv0alpha1.Repository {
	repo := &provisioningv0alpha1.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  "default",
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioningv0alpha1.RepositorySpec{
			Title: "Git Sync",
			Type:  repoType,
			Sync: provisioningv0alpha1.SyncOptions{
				Enabled:         true,
				Target:          provisioningv0alpha1.SyncTargetTypeFolder,
				IntervalSeconds: 60,
			},
		},
		Secure: provisioningv0alpha1.SecureValues{
			Token: common.InlineSecureValue{Name: tokenRef},
		},
	}
	switch repoType {
	case provisioningv0alpha1.GitRepositoryType:
		repo.Spec.Git = &provisioningv0alpha1.GitRepositoryConfig{URL: rawURL, Branch: "main"}
	case provisioningv0alpha1.GitHubRepositoryType:
		repo.Spec.GitHub = &provisioningv0alpha1.GitHubRepositoryConfig{URL: rawURL, Branch: "main"}
	}
	return repo
}

func connectorGitSyncFactory(t *testing.T, secrets decrypt.DecryptService) repository.Factory {
	t.Helper()
	decrypter := repository.ProvideDecrypter(secrets, nil)
	factory, err := repository.ProvideFactory(
		map[provisioningv0alpha1.RepositoryType]struct{}{
			provisioningv0alpha1.GitRepositoryType:    {},
			provisioningv0alpha1.GitHubRepositoryType: {},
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

func connectorRepositoryValidator(t *testing.T, factory repository.Factory, host string) repository.Validator {
	t.Helper()
	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	urlValidator := repository.NewURLValidator(allowlist, func(_ context.Context, got string) ([]net.IPAddr, error) {
		require.Equal(t, host, got)
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
	})
	return repository.NewValidator(false, factory, repository.WithURLValidator(urlValidator))
}

type connectorDecryptService struct {
	name  string
	value string
}

func (s *connectorDecryptService) Decrypt(_ context.Context, serviceName, _ string, names ...string) (map[string]decrypt.DecryptResult, error) {
	if serviceName != provisioningv0alpha1.GROUP {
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

type connectorRecordingTransport struct {
	mu       sync.Mutex
	requests []*http.Request
	token    string
}

func (r *connectorRecordingTransport) reset() {
	r.mu.Lock()
	r.requests = nil
	r.mu.Unlock()
}

func (r *connectorRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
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

func (r *connectorRecordingTransport) hosts() []string {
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

func (r *connectorRecordingTransport) storedTokenPresentedTo(host string) bool {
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
