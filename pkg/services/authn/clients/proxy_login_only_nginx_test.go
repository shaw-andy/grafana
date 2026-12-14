package clients

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/setting"
)

// TestLoginOnlyAuthProxyDoesNotHonorClientSuppliedIdentity checks the devenv
// nginx auth-proxy configs that publish a login proxy. An unauthenticated
// client must not be able to choose the username Grafana's auth proxy accepts.
func TestLoginOnlyAuthProxyDoesNotHonorClientSuppliedIdentity(t *testing.T) {
	nginxBin := nginxBinary(t)
	root := grafanaRoot(t)
	ensureHostDockerInternal(t)
	installBlockHtpasswd(t, filepath.Join(root, "devenv/docker/blocks/auth/nginx_proxy_mac/htpasswd"))

	proxy := authProxyAsDocumented(t, root)
	headerName := proxy.cfg.AuthProxy.HeaderName
	require.NotEmpty(t, headerName)

	upstream := startUpstream(t, "127.0.0.1:3000")

	configs := []string{
		"devenv/docker/blocks/auth/nginx_proxy_mac/nginx_login_only.conf",
		"devenv/docker/blocks/auth/nginx_proxy_mac/nginx.conf",
		"devenv/docker/blocks/auth/nginx_proxy/nginx_login_only.conf",
	}
	requests := []struct {
		method string
		path   string
		user   string
	}{
		{http.MethodGet, "/grafana/api/user", "admin"},
		{http.MethodGet, "/grafana/api/org", "auth-proxy-untrusted"},
		{http.MethodPost, "/grafana/api/admin/users", "admin"},
		{http.MethodGet, "/grafana/", "admin"},
		{http.MethodGet, "/grafana/login", "admin"},
	}

	for _, rel := range configs {
		t.Run(rel, func(t *testing.T) {
			stop := startNginx(t, nginxBin, filepath.Join(root, rel))
			t.Cleanup(stop)
			for _, req := range requests {
				t.Run(req.method+" "+req.path+" as "+req.user, func(t *testing.T) {
					captured := upstream.do(t, req.method, "http://127.0.0.1:8090"+req.path, headerName, req.user)
					if !captured.called {
						return
					}
					upstreamReq, err := http.NewRequest(req.method, "http://upstream.local"+captured.path, nil)
					require.NoError(t, err)
					upstreamReq.Header = captured.header
					upstreamReq.RemoteAddr = captured.remoteAddr

					identity, err := proxy.Authenticate(context.Background(), &authn.Request{HTTPRequest: upstreamReq})
					if err != nil {
						return
					}
					require.NotNil(t, identity)
					signedIn := identity.SignedInUser()
					require.NotEqual(t, req.user, identity.Login, "auth proxy accepted a client-supplied username")
					require.NotEqual(t, req.user, identity.AuthID, "auth proxy accepted a client-supplied username")
					require.NotEqual(t, req.user, signedIn.Login, "signed-in user is the client-supplied username")
				})
			}
		})
	}
}

func nginxBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("NGINX_BIN"); bin != "" {
		_, err := os.Stat(bin)
		require.NoError(t, err)
		return bin
	}
	bin, err := exec.LookPath("nginx")
	require.NoError(t, err)
	return bin
}

func grafanaRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
	_, err := os.Stat(filepath.Join(root, "conf", "defaults.ini"))
	require.NoError(t, err)
	return root
}

// authProxyAsDocumented loads the shipped auth.proxy defaults and enables the
// proxy, which is what the nginx block comments tell the operator to do.
func authProxyAsDocumented(t *testing.T, root string) *Proxy {
	t.Helper()
	file, err := ini.Load(filepath.Join(root, "conf", "defaults.ini"))
	require.NoError(t, err)
	sec := file.Section("auth.proxy")

	cfg := setting.NewCfg()
	cfg.AuthProxy.Enabled = true
	cfg.AuthProxy.HeaderName = sec.Key("header_name").String()
	cfg.AuthProxy.HeaderProperty = sec.Key("header_property").String()
	cfg.AuthProxy.AutoSignUp = sec.Key("auto_sign_up").MustBool(true)
	cfg.AuthProxy.Whitelist = sec.Key("whitelist").String()
	cfg.AuthProxy.EnableLoginToken = sec.Key("enable_login_token").MustBool(false)
	cfg.AuthProxy.HeadersEncoded = sec.Key("headers_encoded").MustBool(false)
	cfg.AuthProxy.SyncTTL = sec.Key("sync_ttl").MustInt(15)

	tracer := tracing.InitializeTracerForTest()
	client := ProvideGrafana(cfg, nil, tracer)
	proxy, err := ProvideProxy(cfg, missCache{}, tracer, client)
	require.NoError(t, err)
	require.True(t, proxy.IsEnabled(context.Background()))
	require.Empty(t, strings.TrimSpace(cfg.AuthProxy.Whitelist))
	return proxy
}

type missCache struct{}

func (missCache) Get(context.Context, string) ([]byte, error) {
	return nil, remotecache.ErrCacheItemNotFound
}

func (missCache) Set(context.Context, string, []byte, time.Duration) error { return nil }

func (missCache) Delete(context.Context, string) error { return nil }

type capturedRequest struct {
	called     bool
	header     http.Header
	remoteAddr string
	path       string
}

type upstreamServer struct {
	server *http.Server
	mu     sync.Mutex
	last   capturedRequest
}

func startUpstream(t *testing.T, addr string) *upstreamServer {
	t.Helper()
	u := &upstreamServer{}
	u.server = &http.Server{
		Addr: addr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u.mu.Lock()
			u.last = capturedRequest{
				called:     true,
				header:     r.Header.Clone(),
				remoteAddr: r.RemoteAddr,
				path:       r.URL.RequestURI(),
			}
			u.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	go func() { _ = u.server.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = u.server.Shutdown(ctx)
	})
	return u
}

func (u *upstreamServer) do(t *testing.T, method, rawURL, headerName, headerValue string) capturedRequest {
	t.Helper()
	u.mu.Lock()
	u.last = capturedRequest{}
	u.mu.Unlock()

	req, err := http.NewRequest(method, rawURL, nil)
	require.NoError(t, err)
	req.Header.Set(headerName, headerValue)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

func startNginx(t *testing.T, bin, configPath string) func() {
	t.Helper()
	waitUntil(t, 5*time.Second, func() bool {
		return !portOpen("127.0.0.1:8090")
	})

	prefix := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(prefix, "logs"), 0o755))
	var stderr bytes.Buffer
	cmd := exec.Command(bin, "-p", prefix, "-c", configPath, "-g", "daemon off; error_log stderr notice;")
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Start())

	stopped := false
	stop := func() {
		if stopped || cmd.Process == nil {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			_, _ = cmd.Process.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}

	ok := waitUntilQuiet(5*time.Second, func() bool {
		return portOpen("127.0.0.1:8090")
	})
	if !ok {
		stop()
		t.Fatalf("nginx did not listen using %s: %s", configPath, stderr.String())
	}
	return stop
}

func portOpen(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func waitUntil(t *testing.T, d time.Duration, ready func() bool) {
	t.Helper()
	require.True(t, waitUntilQuiet(d, ready))
}

func waitUntilQuiet(d time.Duration, ready func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ready() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return ready()
}

func ensureHostDockerInternal(t *testing.T) {
	t.Helper()
	body, err := os.ReadFile("/etc/hosts")
	require.NoError(t, err)
	if strings.Contains(string(body), "host.docker.internal") {
		return
	}
	line := "127.0.0.1 host.docker.internal\n"
	if err := appendFile("/etc/hosts", line); err != nil {
		cmd := exec.Command("sudo", "tee", "-a", "/etc/hosts")
		cmd.Stdin = strings.NewReader(line)
		out, serr := cmd.CombinedOutput()
		require.NoError(t, serr, string(out))
	}
}

func installBlockHtpasswd(t *testing.T, src string) {
	t.Helper()
	const dst = "/etc/nginx/htpasswd"
	if _, err := os.Stat(dst); err == nil {
		return
	}
	if err := os.MkdirAll("/etc/nginx", 0o755); err != nil {
		out, serr := exec.Command("sudo", "mkdir", "-p", "/etc/nginx").CombinedOutput()
		require.NoError(t, serr, string(out))
	}
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		cmd := exec.Command("sudo", "cp", src, dst)
		out, serr := cmd.CombinedOutput()
		require.NoError(t, serr, string(out))
	}
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(text)
	return err
}
