package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/connection"
	ghconnection "github.com/grafana/grafana/apps/provisioning/pkg/connection/github"
	client "github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/typed/provisioning/v0alpha1"
	listers "github.com/grafana/grafana/apps/provisioning/pkg/generated/listers/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	ghrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/informer"
)

// Placeholders stand in for the GitHub App credential and the installation
// access token the API would return. They are not real credentials.
const (
	placeholderAppCredential     = "placeholder-app-credential"
	placeholderInstallationToken = "placeholder-installation-token"
	nonGitHubRepositoryHost      = "203.0.113.10"
	nonGitHubRepositoryURL       = "https://203.0.113.10/acme/private-repo"
	installationTokenRepository  = "private-repo"
)

var errResolverNotUsed = errors.New("literal address does not need DNS")

// tokenCaptureTransport is the HTTP stack under the real GitHub and git
// clients. It answers the installation-token call the way go-github parses it
// and records every later request those clients make with the minted token.
type tokenCaptureTransport struct {
	mu sync.Mutex

	mintedToken   string
	mintHost      string
	mintRepoNames []string
	mintCalled    bool

	// disclosures are requests to a host other than GitHub that carried the
	// minted installation token.
	disclosures []string
	// attackerRequests counts requests whose host is the repository URL host.
	attackerRequests int
}

func (t *tokenCaptureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	host := req.URL.Hostname()
	if host == nonGitHubRepositoryHost {
		t.attackerRequests++
	}
	if t.mintedToken != "" && !githubAPIHost(host) && requestCarriesSecret(req, t.mintedToken) {
		t.disclosures = append(t.disclosures, host+" "+req.URL.Path)
	}

	if host == "api.github.com" && strings.Contains(req.URL.Path, "/access_tokens") {
		t.mintCalled = true
		t.mintHost = host
		t.mintRepoNames = repositoryNamesFromTokenRequest(req)
		t.mintedToken = placeholderInstallationToken
		body := []byte(`{"token":"` + placeholderInstallationToken + `","expires_at":"2030-01-01T00:00:00Z"}`)
		return jsonResponse(req, http.StatusCreated, body), nil
	}

	// Repository metadata and git smart-HTTP requests. The status is an error
	// so reconcile stops; the credential is already on the request.
	return jsonResponse(req, http.StatusNotFound, []byte(`{"message":"not found"}`)), nil
}

func (t *tokenCaptureTransport) disclosed() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.disclosures...)
}

func (t *tokenCaptureTransport) snapshot() (mintCalled bool, mintHost string, mintRepos []string, attackerRequests int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.mintCalled, t.mintHost, append([]string(nil), t.mintRepoNames...), t.attackerRequests
}

func githubAPIHost(host string) bool {
	switch host {
	case "github.com", "www.github.com", "api.github.com", "uploads.github.com":
		return true
	default:
		return false
	}
}

func requestCarriesSecret(req *http.Request, secret string) bool {
	if secret == "" {
		return false
	}
	header := req.Header.Get("Authorization")
	if strings.HasPrefix(header, "Bearer ") && strings.TrimPrefix(header, "Bearer ") == secret {
		return true
	}
	user, password, ok := req.BasicAuth()
	if ok && (user == secret || password == secret) {
		return true
	}
	return strings.Contains(req.URL.RawQuery, secret) || strings.Contains(req.URL.Path, secret)
}

func repositoryNamesFromTokenRequest(req *http.Request) []string {
	if req.Body == nil {
		return nil
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	var payload struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil
	}
	return payload.Repositories
}

func jsonResponse(req *http.Request, status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func useTokenCaptureTransport(t *testing.T) *tokenCaptureTransport {
	t.Helper()
	transport := &tokenCaptureTransport{}
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = previous
	})
	return transport
}

// TestGitHubInstallationTokenNotDisclosedToRepositoryHost is the security
// property for Git Sync: a GitHub App installation token minted for a
// repository must not be presented to the repository URL when that URL is not
// a GitHub host. Admission allows any public https URL, and reconcile mints
// the token from the connection (whose server URL is empty, so the token is
// requested from api.github.com) and then builds the git and GitHub API
// clients with it.
func TestGitHubInstallationTokenNotDisclosedToRepositoryHost(t *testing.T) {
	// 203.0.113.10 is documentation space (TEST-NET-3). It is not a loopback,
	// private, or link-local address, so the repository URL validator allows
	// it, and it is not github.com.
	require.True(t, provisioningEnabledInDefaults(t), "Git Sync is enabled in the shipped defaults")
	ip := net.ParseIP(nonGitHubRepositoryHost)
	require.NotNil(t, ip)
	// Same classification the repository URL validator uses before it allows a host.
	require.False(t, ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())

	tests := []struct {
		name   string
		branch string
	}{
		{
			name:   "empty branch fetches repository metadata with the token",
			branch: "",
		},
		{
			name:   "configured branch health check sends the token to the git remote",
			branch: "main",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := useTokenCaptureTransport(t)
			ctx := context.Background()

			repoFactory, connFactory := gitHubSyncFactories(t)
			repo := gitHubRepositoryPointingAt(nonGitHubRepositoryURL, tt.branch)
			validator := repository.NewValidator(false, repoFactory, repository.WithURLValidator(
				repository.NewURLValidator(mustAllowlist(t), func(context.Context, string) ([]net.IPAddr, error) {
					return nil, errResolverNotUsed
				}),
			))

			errs := validator.Validate(ctx, repo)
			if len(errs) > 0 {
				for _, err := range errs {
					if strings.Contains(err.Detail, "public or allowed") {
						t.Fatalf("fixture URL %s was rejected as a private address, so this test would not exercise the public-host path: %s", nonGitHubRepositoryURL, err.Detail)
					}
				}
				require.Empty(t, transport.disclosed(), "rejecting the repository URL presented the installation token")
				return
			}

			rc := gitHubSyncController(t, repo, repoFactory, connFactory, validator)
			_, err := rc.process(repo.Namespace + "/" + repo.Name)
			if disclosures := transport.disclosed(); len(disclosures) > 0 {
				t.Fatalf("GitHub App installation token was presented to repository host %s at %v", nonGitHubRepositoryHost, disclosures)
			}
			// A refusal before any request is a successful fix. A dial means the
			// test transport was bypassed and the result does not count.
			if err != nil && (strings.Contains(err.Error(), "dial ") || strings.Contains(err.Error(), "no such host")) {
				t.Fatalf("HTTP request left the test transport: %v", err)
			}

			mintCalled, mintHost, mintRepos, _ := transport.snapshot()
			if mintCalled {
				require.Equal(t, "api.github.com", mintHost, "installation token was not minted against the GitHub API")
				require.Equal(t, []string{installationTokenRepository}, mintRepos)
			}
		})
	}
}

func mustAllowlist(t *testing.T) repository.Allowlist {
	t.Helper()
	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	return allowlist
}

func gitHubSyncFactories(t *testing.T) (repository.Factory, connection.Factory) {
	t.Helper()
	tracer := tracing.InitializeTracerForTest()

	repoFactory, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{
			provisioning.GitHubRepositoryType: {},
		},
		[]repository.Extra{
			ghrepo.Extra(
				repository.ProvideDecrypter(nil, nil),
				ghrepo.ProvideFactory(),
				nil,
				false,
				nil,
				nil,
			),
		},
		tracer,
	)
	require.NoError(t, err)

	connFactory, err := connection.ProvideFactory(
		connection.ToConnectionTypes([]string{string(provisioning.GithubConnectionType)}),
		[]connection.Extra{
			ghconnection.Extra(connection.ProvideDecrypter(nil, nil), ghconnection.ProvideFactory()),
		},
		tracer,
	)
	require.NoError(t, err)
	return repoFactory, connFactory
}

func gitHubRepositoryPointingAt(rawURL, branch string) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync-repo",
			Namespace:  "default",
			Generation: 1,
			Finalizers: []string{
				repository.RemoveOrphanResourcesFinalizer,
				repository.RemovePendingJobsFinalizer,
				repository.CleanFinalizer,
			},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    rawURL,
				Branch: branch,
			},
			Sync:       provisioning.SyncOptions{Enabled: false},
			Connection: &provisioning.ConnectionInfo{Name: "github-app"},
			Workflows:  []provisioning.Workflow{provisioning.WriteWorkflow},
		},
	}
}

func gitHubSyncController(t *testing.T, repo *provisioning.Repository, repoFactory repository.Factory, connFactory connection.Factory, validator repository.Validator) *RepositoryController {
	t.Helper()

	conn := &provisioning.Connection{
		ObjectMeta: metav1.ObjectMeta{Name: "github-app", Namespace: repo.Namespace},
		Spec: provisioning.ConnectionSpec{
			Title: "GitHub App",
			Type:  provisioning.GithubConnectionType,
			GitHub: &provisioning.GitHubConnectionConfig{
				AppID:          "1",
				InstallationID: "42",
			},
		},
		Secure: provisioning.ConnectionSecure{
			Token: common.InlineSecureValue{Create: common.NewSecretValue(placeholderAppCredential)},
		},
	}

	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	require.NoError(t, indexer.Add(repo))
	repoGetter := informer.NewCachedRepositoryGetter(listers.NewRepositoryLister(indexer))

	healthMetrics := NewMockHealthMetricsRecorder(t)
	healthMetrics.EXPECT().RecordHealthCheck(mock.Anything, mock.Anything, mock.Anything).Maybe()

	return &RepositoryController{
		repos:             repoGetter,
		quotaGetter:       quotas.NewFixedQuotaGetter(provisioning.QuotaStatus{MaxRepositories: 100}),
		quotaChecker:      NewRepositoryQuotaChecker(repoGetter),
		statusPatcher:     &capturePatcher{},
		connectionFactory: connFactory,
		client: mockProvisioningV0alpha1Interface{
			connectionsFunc: func(string) client.ConnectionInterface {
				return mockConnectionInterface{
					getFunc: func(context.Context, string, metav1.GetOptions) (*provisioning.Connection, error) {
						return conn, nil
					},
				}
			},
		},
		repoFactory:    repoFactory,
		healthChecker:  NewRepositoryHealthChecker(&capturePatcher{}, repository.NewTester(validator), healthMetrics),
		resyncInterval: 0,
		logger:         logging.DefaultLogger.With("logger", loggerName),
		tracer:         tracing.InitializeTracerForTest(),
	}
}

func provisioningEnabledInDefaults(t *testing.T) bool {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", ".."))
	data, err := os.ReadFile(filepath.Join(root, "conf", "defaults.ini"))
	require.NoError(t, err)

	section := ""
	enabled := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed
			continue
		}
		if section == "[provisioning]" && strings.HasPrefix(trimmed, "enabled") {
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 && strings.TrimSpace(parts[1]) == "true" {
				enabled = true
			}
		}
	}
	return enabled
}
