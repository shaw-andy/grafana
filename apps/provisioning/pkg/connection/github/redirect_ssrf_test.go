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

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
)

// placeholderRepositoryToken stands in for the credential the connection client
// attaches. The test only checks whether any Authorization header reached a
// blocked address.
const placeholderRepositoryToken = "placeholder-repository-token"

// TestConnectionClientDoesNotRequestBlockedRedirectTarget covers the GitHub
// connection client. It is built with the same default HTTP client and token
// transport as a repository client, and WithCustomServerURL points it at a
// caller-supplied base URL.
func TestConnectionClientDoesNotRequestBlockedRedirectTarget(t *testing.T) {
	ensureTestAddresses(t)

	ops := []struct {
		name string
		call func(context.Context, Client)
	}{
		{name: "GetApp", call: func(ctx context.Context, c Client) { _, _ = c.GetApp(ctx) }},
		{name: "GetAppInstallation", call: func(ctx context.Context, c Client) { _, _ = c.GetAppInstallation(ctx, "1") }},
		{name: "ListInstallationRepositories", call: func(ctx context.Context, c Client) { _, _ = c.ListInstallationRepositories(ctx) }},
		{name: "CreateInstallationAccessToken", call: func(ctx context.Context, c Client) {
			_, _ = c.CreateInstallationAccessToken(ctx, "1", "repo")
		}},
	}

	for _, target := range []struct {
		name string
		ip   string
	}{
		{name: "loopback", ip: "127.0.0.1"},
		{name: "private", ip: "10.255.255.1"},
		{name: "link-local", ip: "169.254.1.1"},
	} {
		t.Run(target.name, func(t *testing.T) {
			for _, op := range ops {
				t.Run(op.name, func(t *testing.T) {
					blocked := &requestLog{}
					blockedURL := startServer(t, target.ip, blocked)
					admittedURL := startServer(t, "203.0.113.10", redirectTo(blockedURL, http.StatusFound))

					requireAdmissionAllows(t, admittedURL)
					requireAdmissionRejects(t, blockedURL)

					client, err := ProvideFactory().New(context.Background(), common.RawSecureValue(placeholderRepositoryToken), WithCustomServerURL(admittedURL))
					require.NoError(t, err)

					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					// A non-GitHub response body makes ListInstallationRepositories panic
					// after the request. Keep that from hiding the assertion below.
					func() {
						defer func() { _ = recover() }()
						op.call(ctx, client)
					}()

					blocked.assertUntouched(t)
				})
			}
		})
	}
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
