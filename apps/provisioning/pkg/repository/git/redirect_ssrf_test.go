package git

import (
	"context"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/nanogit/retry"
)

// placeholderRepositoryToken stands in for the repository credential. The test
// only checks whether any Authorization header reached a blocked address.
const placeholderRepositoryToken = "placeholder-repository-token"

// TestGitHTTPClientDoesNotRequestBlockedRedirectTarget covers the git client
// Git Sync builds from the same repository URL it admits. Admission accepts the
// listener below and rejects the redirect target. Every method that contacts
// the remote uses that client.
func TestGitHTTPClientDoesNotRequestBlockedRedirectTarget(t *testing.T) {
	ensureTestAddresses(t)

	targets := []struct {
		name string
		ip   string
	}{
		{name: "loopback", ip: "127.0.0.1"},
		{name: "private", ip: "10.255.255.1"},
		{name: "link-local", ip: "169.254.1.1"},
	}

	ops := []struct {
		name string
		call func(context.Context, GitRepository)
	}{
		{name: "Test", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.Test(ctx) }},
		{name: "GetDefaultBranch", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.GetDefaultBranch(ctx) }},
		{name: "ListRefs", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.ListRefs(ctx) }},
		{name: "LatestRef", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.LatestRef(ctx) }},
		{name: "Read", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.Read(ctx, "dashboard.json", "main") }},
		{name: "ReadTree", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.ReadTree(ctx, "main") }},
		{name: "CompareFiles", call: func(ctx context.Context, repo GitRepository) { _, _ = repo.CompareFiles(ctx, "main", "topic") }},
		{name: "Create", call: func(ctx context.Context, repo GitRepository) {
			_ = repo.Create(ctx, "dashboard.json", "main", []byte("{}"), "sync")
		}},
		{name: "Update", call: func(ctx context.Context, repo GitRepository) {
			_ = repo.Update(ctx, "dashboard.json", "main", []byte("{}"), "sync")
		}},
		{name: "Write", call: func(ctx context.Context, repo GitRepository) {
			_ = repo.Write(ctx, "dashboard.json", "main", []byte("{}"), "sync")
		}},
		{name: "Delete", call: func(ctx context.Context, repo GitRepository) {
			_ = repo.Delete(ctx, "dashboard.json", "main", "sync")
		}},
		{name: "Move", call: func(ctx context.Context, repo GitRepository) {
			_ = repo.Move(ctx, "dashboard.json", "moved.json", "main", "sync")
		}},
	}

	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			for _, op := range ops {
				t.Run(op.name, func(t *testing.T) {
					blocked := &requestLog{}
					blockedURL := startServer(t, target.ip, blocked)
					admittedURL := startServer(t, "203.0.113.10", redirectTo(blockedURL, http.StatusFound))
					repoURL := admittedURL + "/owner/repo"

					requireAdmissionAllows(t, repoURL)
					requireAdmissionRejects(t, blockedURL)

					cfg := &provisioning.Repository{
						Spec: provisioning.RepositorySpec{
							Type: provisioning.GitRepositoryType,
							Git:  &provisioning.GitRepositoryConfig{URL: repoURL, Branch: "main"},
						},
					}
					built, err := NewRepository(context.Background(), cfg, RepositoryConfig{
						URL:    repoURL,
						Branch: "main",
						Token:  common.RawSecureValue(placeholderRepositoryToken),
					}, nil, nil)
					require.NoError(t, err)

					ctx, cancel := callContext()
					defer cancel()
					op.call(ctx, built)

					blocked.assertUntouched(t)
				})
			}
		})
	}
}

func callContext() (context.Context, context.CancelFunc) {
	ctx := retry.ToContext(context.Background(), retry.NewExponentialBackoffRetrier().
		WithMaxAttempts(2).
		WithInitialDelay(time.Millisecond).
		WithMaxDelay(5*time.Millisecond).
		WithMultiplier(1))
	return context.WithTimeout(ctx, 5*time.Second)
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
	for _, addr := range []string{"203.0.113.10/32", "10.255.255.1/32", "169.254.1.1/32"} {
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
