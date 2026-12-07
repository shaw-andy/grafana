package github_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/connection/github"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	repogit "github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	repogithub "github.com/grafana/grafana/apps/provisioning/pkg/repository/github"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// installationTokenPlaceholder is the value the stand-in GitHub API returns.
// It is not a credential.
const installationTokenPlaceholder = "installation-token-placeholder"

// appJWTPlaceholder is the GitHub App credential the connection already holds.
// It is not a credential.
const appJWTPlaceholder = "app-jwt-placeholder"

// These tests are the spec for the empty-repository installation-token bug.
// They fail while a repository URL whose parsed repository name is empty can
// still obtain an installation access token that is not limited to one
// repository, and while that token is then presented to the repository host.
//
// ListRepositories intentionally asks for an installation token with an empty
// repository argument and keeps that token inside the GitHub API client. That
// call is not covered here: it does not attach the token to a user-supplied
// git URL. The GitHub Enterprise repository extra is not in this module, so
// its admission mutator is not exercised; GenerateRepositoryToken is, because
// the same method accepts a githubEnterprise repository.

func TestEmptyRepositorySegmentDoesNotMintInstallationWideToken(t *testing.T) {
	t.Parallel()

	// Trailing empty segments are removed by URL normalization before
	// validation. An empty segment that is not trailing survives that
	// normalization and is what reaches token minting.
	cases := []string{
		"https://collector.example/org//name",
		"https://collector.example/org//name.git",
		"https://collector.example/org//name/",
		"https://collector.example/org//name.git/",
		"https://collector.example///name",
		"https://collector.example/org//name?rev=1",
	}

	for _, rawURL := range cases {
		t.Run(rawURL, func(t *testing.T) {
			t.Parallel()
			repo := githubRepository(rawURL, "main")
			require.NoError(t, repogithub.Mutate(context.Background(), repo))

			errs := admitGitHubRepository(t, repo)
			if !urlFieldRejected(errs) {
				t.Errorf("admission accepted repository URL %q after normalization (%q)", rawURL, repo.URL())
			}

			requests, mintErr := mintAgainstStandIn(t, repo)
			if mintErr == nil {
				t.Errorf("token generation succeeded for %q", repo.URL())
			}
			if unscoped := unscopedTokenRequests(requests); len(unscoped) > 0 {
				t.Errorf("minted an installation token without a single repository restriction for %q (request body %q)", repo.URL(), strings.TrimSpace(unscoped[0].body))
			}
		})
	}
}

func TestEnterpriseRepositoryEmptyNameDoesNotMintInstallationWideToken(t *testing.T) {
	t.Parallel()

	repo := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "sync-repo",
			Namespace:  "default",
			Finalizers: []string{repository.RemoveOrphanResourcesFinalizer, repository.RemovePendingJobsFinalizer, repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Sync",
			Type:  provisioning.GitHubEnterpriseRepositoryType,
			GitHubEnterprise: &provisioning.GitHubEnterpriseRepositoryConfig{
				URL:    "https://collector.example/org//name",
				Branch: "main",
			},
			Connection: &provisioning.ConnectionInfo{Name: "gh-app"},
		},
	}
	// The OSS GitHub mutator only rewrites spec.github. Apply the shared
	// normalizer the enterprise mutator is documented to use, then mint.
	repo.Spec.GitHubEnterprise.URL = repogithub.NormalizeGitHubURL(repo.Spec.GitHubEnterprise.URL)

	requests, mintErr := mintAgainstStandIn(t, repo)
	if mintErr == nil {
		t.Errorf("token generation succeeded for %q", repo.URL())
	}
	if unscoped := unscopedTokenRequests(requests); len(unscoped) > 0 {
		t.Errorf("minted an installation token without a single repository restriction for %q (request body %q)", repo.URL(), strings.TrimSpace(unscoped[0].body))
	}
}

func TestTrailingEmptySegmentIsCollapsedBeforeUse(t *testing.T) {
	t.Parallel()

	// The scanner's example URL. Normalization deletes the trailing empty
	// segment, and the collapsed URL must still not mint a token.
	rawURL := "https://collector.example/org//"
	repo := githubRepository(rawURL, "main")
	require.NoError(t, repogithub.Mutate(context.Background(), repo))
	require.NotEqual(t, rawURL, repo.URL(), "trailing empty segment must be normalized before admission")

	errs := admitGitHubRepository(t, repo)
	if !urlFieldRejected(errs) {
		t.Errorf("admission accepted collapsed repository URL %q", repo.URL())
	}

	requests, mintErr := mintAgainstStandIn(t, repo)
	require.Error(t, mintErr)
	if len(requests) != 0 {
		t.Errorf("collapsed URL %q still requested an installation token", repo.URL())
	}
}

func TestRepositoryTokenStaysScopedToNamedRepository(t *testing.T) {
	t.Parallel()

	repo := githubRepository("https://github.com/octo/hello-world", "main")
	require.NoError(t, repogithub.Mutate(context.Background(), repo))
	require.Empty(t, admitGitHubRepository(t, repo))

	requests, mintErr := mintAgainstStandIn(t, repo)
	require.NoError(t, mintErr)
	require.Len(t, requests, 1)
	names, restricted := repositoryRestriction(requests[0].body)
	require.True(t, restricted, "named repository token request was not restricted")
	require.Equal(t, []string{"hello-world"}, names)
}

func TestEmptyRepositoryNameTokenIsNotPresentedToRepositoryHost(t *testing.T) {
	t.Parallel()

	t.Run("empty branch asks the repository host for metadata", func(t *testing.T) {
		t.Parallel()
		assertTokenNotPresented(t, "")
	})
	t.Run("configured branch fetches with git basic auth", func(t *testing.T) {
		t.Parallel()
		assertTokenNotPresented(t, "main")
	})
}

func assertTokenNotPresented(t *testing.T, branch string) {
	t.Helper()

	var collectorMu sync.Mutex
	var collectorAuth []string
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collectorMu.Lock()
		collectorAuth = append(collectorAuth, r.Header.Get("Authorization"))
		collectorMu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(collector.Close)

	collectorURL, err := url.Parse(collector.URL)
	require.NoError(t, err)
	// Same shape as https://collector.example/org//name, on the stand-in host.
	// Fetch does not consult the admission URL checker again.
	rawURL := collectorURL.Scheme + "://" + collectorURL.Host + "/org//name"
	repo := githubRepository(rawURL, branch)
	require.NoError(t, repogithub.Mutate(context.Background(), repo))
	require.Contains(t, repo.URL(), "/org//name")

	public := githubRepository("https://collector.example/org//name", branch)
	require.NoError(t, repogithub.Mutate(context.Background(), public))
	if urlFieldRejected(admitGitHubRepository(t, public)) {
		t.Fatal("precondition failed: public host with an internal empty repository segment was rejected")
	}

	requests, firstErr := mintAgainstStandIn(t, repo)
	if unscoped := unscopedTokenRequests(requests); len(unscoped) > 0 {
		t.Errorf("installation token for %q was not limited to one repository", repo.URL())
	}

	token, mintErr := mintRepositoryToken(t, repo)
	if mintErr == nil || firstErr == nil {
		t.Errorf("token generation succeeded for %q", repo.URL())
	}
	if mintErr == nil && token != "" {
		repo.Secure.Token.Create = common.RawSecureValue(token)
		built, buildErr := repogithub.Extra(
			func(r *provisioning.Repository) repository.SecureValues {
				return inlineSecure{token: r.Secure.Token.Create}
			},
			repogithub.ProvideFactory(),
			nil,
			false,
			nil,
			nil,
		).Build(context.Background(), repo)
		require.NoError(t, buildErr)

		if branch == "" {
			handler, ok := built.(repository.BranchHandler)
			require.True(t, ok)
			_, _ = handler.GetDefaultBranch(context.Background())
		} else {
			_, _ = built.Test(context.Background())
		}
	}

	collectorMu.Lock()
	defer collectorMu.Unlock()
	for _, header := range collectorAuth {
		if authorizationCarries(header, installationTokenPlaceholder) || (token != "" && authorizationCarries(header, token)) {
			t.Errorf("repository host received the installation token")
		}
	}
}

func githubRepository(rawURL, branch string) *provisioning.Repository {
	return &provisioning.Repository{
		// Admission's mutator adds these finalizers before validation. The
		// objects under test already carry them so the URL check is what decides.
		ObjectMeta: metav1.ObjectMeta{
			Name:       "sync-repo",
			Namespace:  "default",
			Finalizers: []string{repository.RemoveOrphanResourcesFinalizer, repository.RemovePendingJobsFinalizer, repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Sync",
			Type:  provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    rawURL,
				Branch: branch,
			},
			Connection: &provisioning.ConnectionInfo{Name: "gh-app"},
		},
	}
}

func admitGitHubRepository(t *testing.T, repo *provisioning.Repository) []string {
	t.Helper()

	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	urlValidator := repository.NewURLValidator(allowlist, func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host != "collector.example" && host != "github.com" {
			t.Fatalf("URL checker resolved unexpected host %q", host)
		}
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
	})

	fac, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{
			provisioning.GitHubRepositoryType: {},
		},
		[]repository.Extra{
			repogithub.Extra(func(*provisioning.Repository) repository.SecureValues {
				return inlineSecure{}
			}, repogithub.ProvideFactory(), nil, false, nil, (*repogit.ClientMetrics)(nil)),
		},
		noop.NewTracerProvider().Tracer("empty-repository-token"),
	)
	require.NoError(t, err)

	validator := repository.NewValidator(false, fac, repository.WithURLValidator(urlValidator))
	fieldErrs := validator.Validate(context.Background(), repo)
	messages := make([]string, 0, len(fieldErrs))
	for _, fieldErr := range fieldErrs {
		messages = append(messages, fieldErr.Field+": "+fieldErr.Detail)
	}
	return messages
}

func urlFieldRejected(messages []string) bool {
	for _, message := range messages {
		if strings.Contains(message, "url") {
			return true
		}
	}
	return false
}

type recordedRequest struct {
	path string
	body string
}

func mintRepositoryToken(t *testing.T, repo *provisioning.Repository) (string, error) {
	t.Helper()
	return mintTokenOnly(t, repo)
}

func mintAgainstStandIn(t *testing.T, repo *provisioning.Repository) ([]recordedRequest, error) {
	t.Helper()
	server, requests := newInstallationAPI()
	t.Cleanup(server.Close)

	conn := newGitHubConnection(t, server.URL)
	_, err := conn.GenerateRepositoryToken(context.Background(), repo)
	return snapshotRequests(requests), err
}

func mintTokenOnly(t *testing.T, repo *provisioning.Repository) (string, error) {
	t.Helper()
	server, _ := newInstallationAPI()
	t.Cleanup(server.Close)

	conn := newGitHubConnection(t, server.URL)
	value, err := conn.GenerateRepositoryToken(context.Background(), repo)
	if err != nil {
		return "", err
	}
	return string(value.Token), nil
}

func newGitHubConnection(t *testing.T, apiURL string) github.Connection {
	t.Helper()
	dest, err := url.Parse(apiURL)
	require.NoError(t, err)

	obj := &provisioning.Connection{
		ObjectMeta: metav1.ObjectMeta{Name: "gh-app", Namespace: "default"},
		Spec: provisioning.ConnectionSpec{
			Type: provisioning.GithubConnectionType,
			GitHub: &provisioning.GitHubConnectionConfig{
				AppID:          "1",
				InstallationID: "456",
			},
		},
	}
	return github.NewConnection(obj, &github.Factory{
		Client: &http.Client{Transport: rewriteHost{dest: dest}},
	}, github.ConnectionSecrets{
		Token: common.RawSecureValue(appJWTPlaceholder),
	})
}

type rewriteHost struct {
	dest *url.URL
}

func (r rewriteHost) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = r.dest.Scheme
	cloned.URL.Host = r.dest.Host
	cloned.Host = r.dest.Host
	return http.DefaultTransport.RoundTrip(cloned)
}

type requestLog struct {
	mu       sync.Mutex
	requests []recordedRequest
}

func newInstallationAPI() (*httptest.Server, *requestLog) {
	log := &requestLog{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		log.mu.Lock()
		log.requests = append(log.requests, recordedRequest{path: r.URL.Path, body: string(body)})
		log.mu.Unlock()

		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/access_tokens") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token":      installationTokenPlaceholder,
				"expires_at": "2026-01-01T00:00:00Z",
			})
			return
		}
		http.NotFound(w, r)
	}))
	return server, log
}

func snapshotRequests(log *requestLog) []recordedRequest {
	log.mu.Lock()
	defer log.mu.Unlock()
	out := make([]recordedRequest, len(log.requests))
	copy(out, log.requests)
	return out
}

func unscopedTokenRequests(requests []recordedRequest) []recordedRequest {
	var out []recordedRequest
	for _, request := range requests {
		if !strings.Contains(request.path, "/access_tokens") {
			continue
		}
		if _, restricted := repositoryRestriction(request.body); !restricted {
			out = append(out, request)
		}
	}
	return out
}

func repositoryRestriction(body string) ([]string, bool) {
	body = strings.TrimSpace(body)
	if body == "" || body == "null" {
		return nil, false
	}
	var payload struct {
		Repositories  []string `json:"repositories"`
		RepositoryIDs []int64  `json:"repository_ids"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return nil, false
	}
	if len(payload.RepositoryIDs) > 0 && len(payload.Repositories) == 0 {
		return nil, true
	}
	if len(payload.Repositories) == 0 {
		return nil, false
	}
	for _, name := range payload.Repositories {
		if name == "" {
			return payload.Repositories, false
		}
	}
	return payload.Repositories, true
}

func authorizationCarries(header, token string) bool {
	if header == "" || token == "" {
		return false
	}
	if header == "Bearer "+token {
		return true
	}
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil {
		return false
	}
	_, password, ok := strings.Cut(string(raw), ":")
	return ok && password == token
}

type inlineSecure struct {
	token common.RawSecureValue
}

func (s inlineSecure) Token(context.Context) (common.RawSecureValue, error) {
	return s.token, nil
}

func (s inlineSecure) WebhookSecret(context.Context) (common.RawSecureValue, error) {
	return "", nil
}

func (s inlineSecure) CommitSigningKey(context.Context) (common.RawSecureValue, error) {
	return "", nil
}
