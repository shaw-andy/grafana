package provisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/grafana/apps/provisioning/pkg/connection"
	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	provisioningcontroller "github.com/grafana/grafana/pkg/registry/apis/provisioning/controller"

	provisioningv0alpha1 "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	ghrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	secretv1beta1 "github.com/grafana/grafana/apps/secret/pkg/apis/secret/v1beta1"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/registry/apis/secret/contracts"
	secretdecrypt "github.com/grafana/grafana/pkg/registry/apis/secret/decrypt"
	"github.com/grafana/grafana/pkg/registry/apis/secret/xkube"
	"github.com/grafana/grafana/pkg/storage/secret/metadata"
)

// Placeholders stand in for stored secure values. They are not credentials.
const (
	exfilStoredSecretName   = "inline-stored-token"
	exfilOtherSecretName    = "inline-other-token"
	exfilStoredPlaceholder  = "stored-git-token"
	exfilOtherPlaceholder   = "other-stored-git-token"
	exfilCreatedPlaceholder = "caller-supplied-token"
	exfilRequestNamespace   = "default"
	exfilOtherNamespace     = "org-2"
	exfilGitHost            = "git.example.test"
	exfilPublicIP           = "203.0.113.10"
	exfilOriginalURL        = "https://github.com/example-org/synced.git"
)

// TestRepositoryTestDoesNotPresentStoredToken checks the repository test endpoint
// and repository admission update. Both accept a caller-chosen secure-value name
// and, after the public-host check, the git client presents that stored value to
// the URL in the same request.
func TestRepositoryTestDoesNotPresentStoredToken(t *testing.T) {
	h := newExfilHarness(t)

	t.Run("missing repository uses caller secret name", func(t *testing.T) {
		h.reset()
		h.postTest(t, "does-not-exist", exfilRequestNamespace, h.gitBody("git", exfilRequestNamespace, exfilStoredSecretName, ""))
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	t.Run("reserved name new uses caller secret name", func(t *testing.T) {
		h.reset()
		h.postTest(t, "new", exfilRequestNamespace, h.gitBody("git", exfilRequestNamespace, exfilStoredSecretName, ""))
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	t.Run("existing repository changed url keeps stored secret name", func(t *testing.T) {
		h.reset()
		h.postTest(t, "synced", exfilRequestNamespace, h.gitBody("git", exfilRequestNamespace, exfilStoredSecretName, ""))
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	t.Run("existing repository changed url uses a different stored secret", func(t *testing.T) {
		h.reset()
		h.postTest(t, "synced", exfilRequestNamespace, h.gitBody("git", exfilRequestNamespace, exfilOtherSecretName, ""))
		h.requirePlaceholderAbsent(t, exfilOtherPlaceholder)
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	t.Run("body namespace selects the secret namespace", func(t *testing.T) {
		h.reset()
		h.postTest(t, "does-not-exist", exfilRequestNamespace, h.gitBody("git", exfilOtherNamespace, exfilStoredSecretName, ""))
		h.requirePlaceholderAbsent(t, exfilOtherPlaceholder)
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	t.Run("github repository uses caller secret name", func(t *testing.T) {
		h.reset()
		h.postTest(t, "does-not-exist", exfilRequestNamespace, h.gitBody("github", exfilRequestNamespace, exfilStoredSecretName, ""))
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	t.Run("admission update with stored secret name is not tested against the new url", func(t *testing.T) {
		h.reset()
		newRepo := h.repository("git", exfilRequestNamespace, exfilStoredSecretName, "")
		newRepo.Name = "synced"
		newRepo.Finalizers = []string{repository.CleanFinalizer}
		oldRepo := h.storedRepository()
		attrs := admission.NewAttributesRecord(
			newRepo,
			oldRepo,
			provisioningv0alpha1.RepositoryResourceInfo.GroupVersionKind(),
			exfilRequestNamespace,
			"synced",
			provisioningv0alpha1.RepositoryResourceInfo.GroupVersionResource(),
			"",
			admission.Update,
			nil,
			false,
			&user.DefaultInfo{Name: "org-admin"},
		)
		err := h.admission.Validate(context.Background(), attrs, nil)
		if err == nil {
			// Admission accepted the object the health checker would then connect with.
			ctx := request.WithNamespace(context.Background(), exfilRequestNamespace)
			built, buildErr := h.factory.Build(ctx, newRepo)
			require.NoError(t, buildErr)
			_, _ = built.Test(ctx)
		}
		require.Error(t, err)
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})

	// The caller may still test a repository with a value they just supplied.
	// This subtest passes while the bug is present and keeps the harness honest.
	t.Run("caller supplied create value is presented", func(t *testing.T) {
		h.reset()
		h.postTest(t, "does-not-exist", exfilRequestNamespace, h.gitBody("git", exfilRequestNamespace, "", exfilCreatedPlaceholder))
		h.requirePlaceholderPresent(t, exfilCreatedPlaceholder)
		h.requirePlaceholderAbsent(t, exfilStoredPlaceholder)
	})
}

type exfilHarness struct {
	t         *testing.T
	gitURL    string
	factory   repository.Factory
	connector *testConnector
	admission *repository.AdmissionValidator
	captured  *exfilCapture
}

func newExfilHarness(t *testing.T) *exfilHarness {
	t.Helper()

	captured := &exfilCapture{}
	gitURL := startExfilGitServer(t, captured)

	secrets := map[string]string{
		exfilRequestNamespace + "/" + exfilStoredSecretName: exfilStoredPlaceholder,
		exfilRequestNamespace + "/" + exfilOtherSecretName:  exfilOtherPlaceholder,
		// Same name in another organization, different stored value.
		exfilOtherNamespace + "/" + exfilStoredSecretName: exfilOtherPlaceholder,
	}
	decryptStorage, err := metadata.ProvideDecryptStorage(
		noop.NewTracerProvider().Tracer("exfil-test"),
		&exfilKeeperService{values: secrets},
		&exfilKeeperMetadata{},
		&exfilSecureValueMetadata{values: secrets},
		secretdecrypt.ProvideDecryptAuthorizer(noop.NewTracerProvider().Tracer("exfil-authz"), nil),
		nil,
	)
	require.NoError(t, err)

	localClient, err := secretdecrypt.NewLocalDecryptClient(decryptStorage)
	require.NoError(t, err)
	decrypter := repository.ProvideDecrypter(localClient, nil)

	tracer := noop.NewTracerProvider().Tracer("exfil-factory")
	factory, err := repository.ProvideFactory(
		map[provisioningv0alpha1.RepositoryType]struct{}{
			provisioningv0alpha1.GitRepositoryType:    {},
			provisioningv0alpha1.GitHubRepositoryType: {},
		},
		[]repository.Extra{
			git.Extra(decrypter, false, nil, nil),
			ghrepo.Extra(decrypter, ghrepo.ProvideFactory(), nil, false, nil, nil),
		},
		tracer,
	)
	require.NoError(t, err)

	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	urlValidator := repository.NewURLValidator(allowlist, func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == exfilGitHost {
			return []net.IPAddr{{IP: net.ParseIP(exfilPublicIP)}}, nil
		}
		return nil, fmt.Errorf("unexpected host %q", host)
	})
	repoValidator := repository.NewValidator(false, factory, repository.WithURLValidator(urlValidator))
	existing := repository.NewVerifyAgainstExistingRepositoriesValidator(
		exfilLister{},
		quotas.NewFixedQuotaGetter(provisioningv0alpha1.QuotaStatus{}),
	)
	tester := repository.NewTester(repoValidator, existing)

	stored := &staticTestRepository{cfg: storedRepositoryConfig()}
	connector := NewTestConnector(&exfilDeps{
		repos: map[string]repository.Repository{
			"synced": stored,
		},
		factory: factory,
	}, tester)

	return &exfilHarness{
		t:         t,
		gitURL:    gitURL,
		factory:   factory,
		connector: connector,
		admission: repository.NewAdmissionValidator(
			[]provisioningv0alpha1.SyncTargetType{provisioningv0alpha1.SyncTargetTypeFolder},
			repoValidator,
			existing,
		),
		captured: captured,
	}
}

func (h *exfilHarness) reset() {
	h.captured.reset()
}

func (h *exfilHarness) postTest(t *testing.T, name, namespace, body string) {
	t.Helper()
	responder := &testResponder{}
	ctx := request.WithNamespace(context.Background(), namespace)
	handler, err := h.connector.Connect(ctx, name, nil, responder)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(body)).WithContext(ctx)
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func (h *exfilHarness) gitBody(repoType, namespace, secretName, create string) string {
	h.t.Helper()
	repo := h.repository(repoType, namespace, secretName, create)
	raw, err := json.Marshal(repo)
	require.NoError(h.t, err)
	if create == "" {
		return string(raw)
	}
	// RawSecureValue marshals as a redacted marker, so the create value is written directly.
	var doc map[string]any
	require.NoError(h.t, json.Unmarshal(raw, &doc))
	doc["secure"] = map[string]any{
		"token": map[string]any{"create": create},
	}
	raw, err = json.Marshal(doc)
	require.NoError(h.t, err)
	return string(raw)
}

func (h *exfilHarness) repository(repoType, namespace, secretName, create string) *provisioningv0alpha1.Repository {
	repo := &provisioningv0alpha1.Repository{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace},
		Spec: provisioningv0alpha1.RepositorySpec{
			Title: "Example",
			Type:  provisioningv0alpha1.RepositoryType(repoType),
		},
	}
	switch provisioningv0alpha1.RepositoryType(repoType) {
	case provisioningv0alpha1.GitHubRepositoryType:
		repo.Spec.GitHub = &provisioningv0alpha1.GitHubRepositoryConfig{URL: h.gitURL, Branch: "main"}
	default:
		repo.Spec.Git = &provisioningv0alpha1.GitRepositoryConfig{URL: h.gitURL, Branch: "main"}
	}
	if secretName != "" {
		repo.Secure.Token.Name = secretName
	}
	if create != "" {
		repo.Secure.Token.Create = common.RawSecureValue(create)
	}
	return repo
}

func (h *exfilHarness) storedRepository() *provisioningv0alpha1.Repository {
	return storedRepositoryConfig()
}

func storedRepositoryConfig() *provisioningv0alpha1.Repository {
	return &provisioningv0alpha1.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "synced",
			Namespace:  exfilRequestNamespace,
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioningv0alpha1.RepositorySpec{
			Title: "Synced",
			Type:  provisioningv0alpha1.GitRepositoryType,
			Git: &provisioningv0alpha1.GitRepositoryConfig{
				URL:    exfilOriginalURL,
				Branch: "main",
			},
		},
		Secure: provisioningv0alpha1.SecureValues{
			Token: common.InlineSecureValue{Name: exfilStoredSecretName},
		},
	}
}

func (h *exfilHarness) requirePlaceholderAbsent(t *testing.T, placeholder string) {
	t.Helper()
	for _, got := range h.captured.tokens() {
		if got == placeholder {
			t.Fatal("repository test presented a stored secure value to the caller-supplied git host")
		}
	}
}

func (h *exfilHarness) requirePlaceholderPresent(t *testing.T, placeholder string) {
	t.Helper()
	for _, got := range h.captured.tokens() {
		if got == placeholder {
			return
		}
	}
	t.Fatal("caller-supplied token was not presented to the git host")
}

type exfilCapture struct {
	mu   sync.Mutex
	seen []string
}

func (c *exfilCapture) add(token string) {
	c.mu.Lock()
	c.seen = append(c.seen, token)
	c.mu.Unlock()
}

func (c *exfilCapture) tokens() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.seen))
	copy(out, c.seen)
	return out
}

func (c *exfilCapture) reset() {
	c.mu.Lock()
	c.seen = nil
	c.mu.Unlock()
}

func startExfilGitServer(t *testing.T, captured *exfilCapture) string {
	t.Helper()
	serverTLS, clientPool := exfilCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	require.NoError(t, err)

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, password, ok := r.BasicAuth(); ok && password != "" {
				captured.add(password)
			}
			if rest, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && rest != "" {
				captured.add(rest)
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() {
		_ = srv.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})

	port := listener.Addr().(*net.TCPAddr).Port
	redirectExfilDial(t, port, clientPool)
	return fmt.Sprintf("https://%s:%d/org/repo.git", exfilGitHost, port)
}

func redirectExfilDial(t *testing.T, port int, roots *x509.CertPool) {
	t.Helper()
	base, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	transport := base.Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr == nil && host == exfilGitHost {
			addr = fmt.Sprintf("127.0.0.1:%d", port)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = previous
	})
}

func exfilCertificate(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: exfilGitHost},
		DNSNames:     []string{exfilGitHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
		MinVersion: tls.VersionTLS12,
	}, pool
}

type exfilDeps struct {
	repos   map[string]repository.Repository
	factory repository.Factory
}

func (d *exfilDeps) GetRepository(_ context.Context, name string) (repository.Repository, error) {
	repo, ok := d.repos[name]
	if !ok {
		return nil, fmt.Errorf("repository %q not found", name)
	}
	return repo, nil
}

func (d *exfilDeps) GetHealthyRepository(ctx context.Context, name string) (repository.Repository, error) {
	return d.GetRepository(ctx, name)
}

func (d *exfilDeps) GetConnection(context.Context, string) (connection.Connection, error) {
	return nil, fmt.Errorf("no connection")
}

func (d *exfilDeps) GetStatusPatcher() *appcontroller.RepositoryStatusPatcher { return nil }

func (d *exfilDeps) GetHealthChecker() *provisioningcontroller.RepositoryHealthChecker {
	return nil
}

func (d *exfilDeps) GetRepoFactory() repository.Factory { return d.factory }

type exfilLister struct{}

func (exfilLister) List(context.Context) ([]provisioningv0alpha1.Repository, error) {
	return nil, nil
}

type exfilSecureValueMetadata struct {
	values map[string]string
}

func (s *exfilSecureValueMetadata) Read(_ context.Context, namespace xkube.Namespace, name string, _ contracts.ReadOpts) (*secretv1beta1.SecureValue, error) {
	if _, ok := s.values[namespace.String()+"/"+name]; !ok {
		return nil, contracts.ErrSecureValueNotFound
	}
	return &secretv1beta1.SecureValue{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace.String()},
		Spec: secretv1beta1.SecureValueSpec{
			Decrypters: []string{provisioningv0alpha1.GROUP},
		},
		Status: secretv1beta1.SecureValueStatus{Keeper: "system", Version: 1},
	}, nil
}

func (s *exfilSecureValueMetadata) Create(context.Context, string, *secretv1beta1.SecureValue, string) (*secretv1beta1.SecureValue, error) {
	return nil, fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) List(context.Context, xkube.Namespace) ([]secretv1beta1.SecureValue, error) {
	return nil, fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) SetVersionToActive(context.Context, xkube.Namespace, string, int64) error {
	return fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) SetVersionToInactive(context.Context, xkube.Namespace, string, int64) error {
	return fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) SetExternalID(context.Context, xkube.Namespace, string, int64, contracts.ExternalID) error {
	return fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) Delete(context.Context, []contracts.DeleteInput) error {
	return fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) SetInactiveAllFromGroup(context.Context, xkube.Namespace, string) error {
	return fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) LeaseInactiveSecureValues(context.Context, uint16) ([]secretv1beta1.SecureValue, error) {
	return nil, fmt.Errorf("unused")
}
func (s *exfilSecureValueMetadata) AddGCAttemptCount(context.Context, []string) (map[string]int, error) {
	return nil, fmt.Errorf("unused")
}

type exfilKeeperMetadata struct{}

func (exfilKeeperMetadata) GetKeeperConfig(context.Context, string, string, contracts.ReadOpts) (secretv1beta1.KeeperConfig, error) {
	return secretv1beta1.NewNamedKeeperConfig("system", &secretv1beta1.SystemKeeperConfig{}), nil
}
func (exfilKeeperMetadata) Create(context.Context, *secretv1beta1.Keeper, string) (*secretv1beta1.Keeper, error) {
	return nil, fmt.Errorf("unused")
}
func (exfilKeeperMetadata) Read(context.Context, xkube.Namespace, string, contracts.ReadOpts) (*secretv1beta1.Keeper, error) {
	return nil, fmt.Errorf("unused")
}
func (exfilKeeperMetadata) Update(context.Context, *secretv1beta1.Keeper, string) (*secretv1beta1.Keeper, error) {
	return nil, fmt.Errorf("unused")
}
func (exfilKeeperMetadata) Delete(context.Context, xkube.Namespace, string) error {
	return fmt.Errorf("unused")
}
func (exfilKeeperMetadata) List(context.Context, xkube.Namespace) ([]secretv1beta1.Keeper, error) {
	return nil, fmt.Errorf("unused")
}
func (exfilKeeperMetadata) SetAsActive(context.Context, xkube.Namespace, string) error {
	return fmt.Errorf("unused")
}
func (exfilKeeperMetadata) GetActiveKeeperConfig(context.Context, string) (string, secretv1beta1.KeeperConfig, error) {
	return "", nil, fmt.Errorf("unused")
}

type exfilKeeperService struct {
	values map[string]string
}

func (s *exfilKeeperService) KeeperForConfig(secretv1beta1.KeeperConfig) (contracts.Keeper, error) {
	return &exfilKeeper{values: s.values}, nil
}

type exfilKeeper struct {
	values map[string]string
}

func (k *exfilKeeper) Expose(_ context.Context, _ secretv1beta1.KeeperConfig, namespace xkube.Namespace, name string, _ int64) (secretv1beta1.ExposedSecureValue, error) {
	value, ok := k.values[namespace.String()+"/"+name]
	if !ok {
		return "", contracts.ErrDecryptNotFound
	}
	return secretv1beta1.NewExposedSecureValue(value), nil
}
func (k *exfilKeeper) Store(context.Context, secretv1beta1.KeeperConfig, xkube.Namespace, string, int64, string) (contracts.ExternalID, error) {
	return "", fmt.Errorf("unused")
}
func (k *exfilKeeper) RetrieveReference(context.Context, secretv1beta1.KeeperConfig, string) (secretv1beta1.ExposedSecureValue, error) {
	return "", fmt.Errorf("unused")
}
func (k *exfilKeeper) Delete(context.Context, secretv1beta1.KeeperConfig, xkube.Namespace, string, int64) error {
	return fmt.Errorf("unused")
}
