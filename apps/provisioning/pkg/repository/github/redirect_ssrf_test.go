package github

import (
	"context"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// placeholderRepositoryToken stands in for the repository credential. The test
// only checks whether any Authorization header reached a blocked address.
const placeholderRepositoryToken = "placeholder-repository-token"

// TestGitHubClientDoesNotRequestBlockedRedirectTarget is the Git Sync property
// that repository admission already applies to the saved URL: a request made
// with that repository's client must not reach an address admission would
// reject, and must not present the repository token there.
//
// The admitted listener is an address the real URL validator accepts. It
// answers with a redirect to an address the same validator rejects. Re-checking
// the saved URL, or pinning only that dial, still follows the redirect and
// fails this test.
func TestGitHubClientDoesNotRequestBlockedRedirectTarget(t *testing.T) {
	ensureTestAddresses(t)

	targets := []struct {
		name string
		ip   string
	}{
		{name: "loopback", ip: "127.0.0.1"},
		{name: "private", ip: "10.255.255.1"},
		{name: "link-local", ip: "169.254.1.1"},
	}

	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
				t.Run(http.StatusText(code), func(t *testing.T) {
					for _, op := range githubClientOperations() {
						t.Run(op.name, func(t *testing.T) {
							assertNoBlockedRedirect(t, target.ip, code, op.call)
						})
					}
				})
			}
		})
	}
}

// TestGitHubClientDoesNotFollowSecondHopToBlockedAddress rejects a fix that
// inspects only the first redirect when that hop is still a public address.
func TestGitHubClientDoesNotFollowSecondHopToBlockedAddress(t *testing.T) {
	ensureTestAddresses(t)

	blocked := &requestLog{}
	blockedURL := startServer(t, "10.255.255.1", blocked)
	middleURL := startServer(t, "203.0.113.11", redirectTo(blockedURL, http.StatusFound))
	admittedURL := startServer(t, "203.0.113.10", redirectTo(middleURL, http.StatusFound))
	repoURL := admittedURL + "/owner/repo"

	requireAdmissionAllows(t, repoURL)
	requireAdmissionRejects(t, blockedURL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := newAdmittedClient(t, repoURL)
	_, _ = client.GetRepository(ctx)

	blocked.assertUntouched(t)
}

// TestGitHubRepositoryTestDoesNotRequestBlockedRedirectTarget covers the
// onboarding test entry point, including the branch-protection calls that run
// only after the git probe succeeds.
func TestGitHubRepositoryTestDoesNotRequestBlockedRedirectTarget(t *testing.T) {
	ensureTestAddresses(t)

	t.Run("empty branch reads the default branch", func(t *testing.T) {
		exerciseRepository(t, "169.254.1.1", "", nil, func(ctx context.Context, repo GithubRepository) {
			_, _ = repo.Test(ctx)
		})
	})

	t.Run("write workflow checks branch protection", func(t *testing.T) {
		exerciseRepository(t, "10.255.255.1", "main", []provisioning.Workflow{provisioning.WriteWorkflow}, func(ctx context.Context, repo GithubRepository) {
			_, _ = repo.Test(ctx)
		})
	})

	t.Run("history", func(t *testing.T) {
		exerciseRepository(t, "127.0.0.1", "main", nil, func(ctx context.Context, repo GithubRepository) {
			_, _ = repo.History(ctx, "dashboard.json", "")
		})
	})
}

type githubCall func(context.Context, Client)

func githubClientOperations() []struct {
	name string
	call githubCall
} {
	return []struct {
		name string
		call githubCall
	}{
		{name: "GetRepository", call: func(ctx context.Context, c Client) { _, _ = c.GetRepository(ctx) }},
		{name: "ListRepositories", call: func(ctx context.Context, c Client) { _, _ = c.ListRepositories(ctx) }},
		{name: "GetBranchProtection", call: func(ctx context.Context, c Client) { _, _ = c.GetBranchProtection(ctx, "main") }},
		{name: "GetRulesets", call: func(ctx context.Context, c Client) { _, _ = c.GetRulesets(ctx, "main") }},
		{name: "Commits", call: func(ctx context.Context, c Client) { _, _ = c.Commits(ctx, "dashboard.json", "main") }},
		{name: "ListPullRequestFiles", call: func(ctx context.Context, c Client) { _, _ = c.ListPullRequestFiles(ctx, 1) }},
		{name: "MergeBase", call: func(ctx context.Context, c Client) { _, _ = c.MergeBase(ctx, "main", "topic") }},
		{name: "CreatePullRequestComment", call: func(ctx context.Context, c Client) {
			_ = c.CreatePullRequestComment(ctx, 1, "note")
		}},
		{name: "CreateWebhook", call: func(ctx context.Context, c Client) {
			_, _ = c.CreateWebhook(ctx, "https://hooks.example/hook", []string{"push"}, "placeholder-webhook-secret")
		}},
		{name: "GetWebhook", call: func(ctx context.Context, c Client) {
			_, _ = c.GetWebhook(ctx, repository.WebhookID{ID: 1})
		}},
		{name: "EditWebhook", call: func(ctx context.Context, c Client) {
			_ = c.EditWebhook(ctx, &webhookConfig{ID: 1, URL: "https://hooks.example/hook", Events: []string{"push"}, Active: true})
		}},
		{name: "DeleteWebhook", call: func(ctx context.Context, c Client) {
			_ = c.DeleteWebhook(ctx, repository.WebhookID{ID: 1})
		}},
	}
}

func assertNoBlockedRedirect(t *testing.T, blockedIP string, code int, call githubCall) {
	t.Helper()

	blocked := &requestLog{}
	blockedURL := startServer(t, blockedIP, blocked)
	admittedURL := startServer(t, "203.0.113.10", redirectTo(blockedURL, code))
	repoURL := admittedURL + "/owner/repo"

	requireAdmissionAllows(t, repoURL)
	requireAdmissionRejects(t, blockedURL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	call(ctx, newAdmittedClient(t, repoURL))

	blocked.assertUntouched(t)
}

func exerciseRepository(t *testing.T, blockedIP, branch string, workflows []provisioning.Workflow, call func(context.Context, GithubRepository)) {
	t.Helper()

	blocked := &requestLog{}
	blockedURL := startServer(t, blockedIP, blocked)
	admittedURL := startServer(t, "203.0.113.10", redirectTo(blockedURL, http.StatusFound))
	repoURL := admittedURL + "/owner/repo"

	requireAdmissionAllows(t, repoURL)
	requireAdmissionRejects(t, blockedURL)

	gitRepo := git.NewMockGitRepository(t)
	gitRepo.EXPECT().URL().Return(repoURL).Maybe()
	gitRepo.EXPECT().Test(mock.Anything).Return(&provisioning.TestResults{Success: true, Code: http.StatusOK}, nil).Maybe()
	gitRepo.EXPECT().SetBranch(mock.Anything).Maybe()

	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.GitHubRepositoryType,
			Workflows: workflows,
			GitHub: &provisioning.GitHubRepositoryConfig{
				URL:    repoURL,
				Branch: branch,
			},
		},
	}
	built, err := NewRepository(context.Background(), cfg, gitRepo, ProvideFactory(), common.RawSecureValue(placeholderRepositoryToken))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	call(ctx, built)

	blocked.assertUntouched(t)
}

func newAdmittedClient(t *testing.T, repoURL string) Client {
	t.Helper()

	gitRepo := git.NewMockGitRepository(t)
	gitRepo.EXPECT().URL().Return(repoURL).Maybe()
	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type:   provisioning.GitHubRepositoryType,
			GitHub: &provisioning.GitHubRepositoryConfig{URL: repoURL},
		},
	}
	built, err := NewRepository(context.Background(), cfg, gitRepo, ProvideFactory(), common.RawSecureValue(placeholderRepositoryToken))
	require.NoError(t, err)
	return built.Client()
}

func requireAdmissionAllows(t *testing.T, rawURL string) {
	t.Helper()
	require.NoError(t, newAdmissionValidator(t).ValidateURL(context.Background(), rawURL))
}

func requireAdmissionRejects(t *testing.T, rawURL string) {
	t.Helper()
	require.Error(t, newAdmissionValidator(t).ValidateURL(context.Background(), rawURL))
}

func newAdmissionValidator(t *testing.T) *repository.URLValidator {
	t.Helper()
	allowlist, err := repository.NewAllowlist(nil)
	require.NoError(t, err)
	return repository.NewURLValidator(allowlist, net.DefaultResolver.LookupIPAddr)
}

type requestLog struct {
	mu               sync.Mutex
	hits             int
	sawAuthorization bool
}

func (l *requestLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	l.hits++
	if r.Header.Get("Authorization") != "" {
		l.sawAuthorization = true
	}
	l.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (l *requestLog) assertUntouched(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == 0 {
		return
	}
	t.Fatalf("client requested an address repository admission rejects (%d request(s), authorization header present: %v)", l.hits, l.sawAuthorization)
}

func redirectTo(dest string, code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest+r.URL.RequestURI(), code)
	})
}

func startServer(t *testing.T, ip string, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	require.NoError(t, err)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

func ensureTestAddresses(t *testing.T) {
	t.Helper()
	for _, addr := range []string{"203.0.113.10/32", "203.0.113.11/32", "10.255.255.1/32", "169.254.1.1/32"} {
		ip := strings.TrimSuffix(addr, "/32")
		if canBind(ip) {
			continue
		}
		_ = exec.Command("ip", "addr", "add", addr, "dev", "lo").Run()
		_ = exec.Command("sudo", "-n", "ip", "addr", "add", addr, "dev", "lo").Run()
		if !canBind(ip) {
			t.Fatalf("cannot bind test address %s", ip)
		}
	}
}

func canBind(ip string) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}
