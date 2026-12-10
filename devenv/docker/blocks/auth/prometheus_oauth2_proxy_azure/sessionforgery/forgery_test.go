// Tests for the Azure Prometheus oauth2-proxy devenv block.
//
// They follow the block readme: copy the example config, fill in only the Azure
// client id, client secret, and tenant id, and start oauth2-proxy v7.4.0 (the
// image tag in docker-compose.yaml) with that file. A session cookie is then
// built with oauth2-proxy's own cookie session store from the cookie_secret
// value that remains in the shipped file.
//
// The tests fail while that shipped secret still authenticates a request to the
// Prometheus query API. They pass once the example and the compose command no
// longer contain a usable secret, so the proxy refuses to start from the copied
// file, or a cookie built from a shipped value is not forwarded upstream.
package sessionforgery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	sessionstore "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions"
)

const queryPath = "/api/v1/query"

func TestMain(m *testing.M) {
	if os.Getenv("OAUTH2_PROXY_TEST_BIN") == "" {
		cacheOut, err := exec.Command("go", "env", "GOMODCACHE").Output()
		if err != nil {
			fmt.Fprintf(os.Stderr, "go env GOMODCACHE: %v\n", err)
			os.Exit(1)
		}
		src := filepath.Join(strings.TrimSpace(string(cacheOut)), "github.com/oauth2-proxy/oauth2-proxy/v7@v7.4.0")
		bin := filepath.Join(os.TempDir(), "oauth2-proxy-v7.4.0-sessionforgery")
		cmd := exec.Command("go", "build", "-o", bin, ".")
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GOWORK=off")
		out, err := cmd.CombinedOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "building oauth2-proxy v7.4.0 from %s: %v\n%s", src, err, out)
			os.Exit(1)
		}
		os.Setenv("OAUTH2_PROXY_TEST_BIN", bin)
	}
	os.Exit(m.Run())
}

func TestCopiedExampleDoesNotAcceptShippedSession(t *testing.T) {
	blockDir := blockDir()
	example := filepath.Join(blockDir, "oauth2-proxy.example.cfg")
	runShippedSecretCase(t, "example-config", example, func(prepared string) string {
		return prepared
	})
}

func TestComposeCommandDoesNotAcceptShippedSession(t *testing.T) {
	blockDir := blockDir()
	compose := filepath.Join(blockDir, "docker-compose.yaml")
	body, err := os.ReadFile(compose)
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	secrets := composeCookieSecrets(string(body))
	if len(secrets) == 0 {
		return
	}
	example := filepath.Join(blockDir, "oauth2-proxy.example.cfg")
	for i := range secrets {
		secret := secrets[i]
		runShippedSecretCase(t, "compose-command", example, func(prepared string) string {
			return setCookieSecretLine(prepared, secret)
		})
	}
}

// runShippedSecretCase starts the real oauth2-proxy binary the way the devenv
// block does, then posts to the Prometheus query path. prepared is the example
// config after the readme's Azure field substitution and harness-only rewrites
// of the issuer, listen address, and upstream URL.
func runShippedSecretCase(t *testing.T, name, examplePath string, rewrite func(prepared string) string) {
	t.Helper()

	issuer := startDiscovery(t)
	upstream, hits := startUpstream(t)
	httpAddr := freeAddr(t)

	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read example config: %v", err)
	}
	originalSecretLine := cookieSecretLine(string(raw))
	prepared := applyReadmeSubstitutions(string(raw), issuer, upstream, httpAddr)
	if cookieSecretLine(prepared) != originalSecretLine {
		t.Fatal("test harness changed the cookie_secret line in the example config")
	}
	if rewrite != nil {
		prepared = rewrite(prepared)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "oauth2-proxy.cfg")
	if err := os.WriteFile(cfgPath, []byte(prepared), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	opts, err := loadLegacyOptions(cfgPath)
	if err != nil {
		t.Fatalf("load config the way oauth2-proxy loads it: %v", err)
	}

	base, logs, stop, running := startProxy(t, cfgPath, opts.Cookie.Secret)
	defer stop()
	if !running {
		if cookieSecretRejected(logs) {
			return
		}
		t.Fatalf("oauth2-proxy exited before serving and the failure was not a rejected cookie secret:\n%s", redact(logs, opts.Cookie.Secret))
	}

	clearHits(hits)
	status := postQuery(t, base, nil)
	if paths := snapshotHits(hits); len(paths) != 0 {
		t.Fatalf("query with no session cookie was forwarded to the upstream (status %d, paths %v); auth is not enforced", status, paths)
	}

	clearHits(hits)
	wrong := *opts
	wrong.Cookie.Secret = strings.Repeat("x", 32)
	postQuery(t, base, sessionCookies(t, &wrong))
	if paths := snapshotHits(hits); len(paths) != 0 {
		t.Fatalf("query signed with a placeholder secret was forwarded (paths %v)", paths)
	}

	clearHits(hits)
	status = postQuery(t, base, sessionCookies(t, opts))
	paths := snapshotHits(hits)
	if len(paths) != 0 {
		t.Fatalf("%s: session cookie built from the shipped cookie_secret was accepted and %s was forwarded to the Prometheus upstream (status %d)", name, paths, status)
	}
}

func applyReadmeSubstitutions(cfg, issuer, upstream, httpAddr string) string {
	// The readme tells the developer to copy the example and fill in only these
	// three Azure fields. The cookie_secret line is left as shipped.
	cfg = strings.ReplaceAll(cfg, "<azure client id>", "devenv-test-client")
	cfg = strings.ReplaceAll(cfg, "<azure client secret>", "devenv-test-client-secret")
	cfg = strings.ReplaceAll(cfg, "<azure tenant id>", "devenv-test-tenant")
	// The issuer and extra JWT issuer are the Azure fields after that
	// substitution. Point them at the local discovery document so startup can
	// finish without a live tenant. The cookie secret is not part of this rewrite.
	cfg = strings.ReplaceAll(cfg, "https://login.microsoftonline.com/devenv-test-tenant/v2.0", issuer)
	cfg = strings.ReplaceAll(cfg, "https://sts.windows.net/devenv-test-tenant/=https://prometheus.monitor.azure.com", issuer+"/=devenv-test-audience")
	cfg = strings.ReplaceAll(cfg, "http://local-prometheus:9090/", upstream)
	cfg = strings.ReplaceAll(cfg, "0.0.0.0:4180", httpAddr)
	return cfg
}

func setCookieSecretLine(cfg, secret string) string {
	line := `cookie_secret="` + secret + `"`
	re := regexp.MustCompile(`(?m)^cookie_secret=.*$`)
	if re.MatchString(cfg) {
		return re.ReplaceAllString(cfg, line)
	}
	return line + "\n" + cfg
}

func cookieSecretLine(cfg string) string {
	re := regexp.MustCompile(`(?m)^cookie_secret=.*$`)
	return re.FindString(cfg)
}

func composeCookieSecrets(compose string) []string {
	re := regexp.MustCompile(`--cookie-secret=([^"\s]+)`)
	matches := re.FindAllStringSubmatch(compose, -1)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, m := range matches {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	return out
}

func loadLegacyOptions(path string) (*options.Options, error) {
	// Same sequence as oauth2-proxy v7.4.0 main.loadLegacyOptions.
	flagSet := options.NewLegacyFlagSet()
	if err := flagSet.Parse([]string{}); err != nil {
		return nil, err
	}
	legacy := options.NewLegacyOptions()
	if err := options.Load(path, flagSet, legacy); err != nil {
		return nil, err
	}
	return legacy.ToOptions()
}

func sessionCookies(t *testing.T, opts *options.Options) []*http.Cookie {
	t.Helper()
	store, err := sessionstore.NewSessionStore(&opts.Session, &opts.Cookie)
	if err != nil {
		t.Fatalf("session store: %v", err)
	}
	session := &sessionsapi.SessionState{
		Email: "forged@example.test",
		User:  "forged",
	}
	session.CreatedAtNow()
	session.ExpiresIn(time.Hour)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://"+opts.Server.BindAddress+"/", nil)
	if err := store.Save(rr, req, session); err != nil {
		t.Fatalf("encode session cookie: %v", err)
	}
	cookies := rr.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("session store did not set a cookie")
	}
	return cookies
}

func postQuery(t *testing.T, base string, cookies []*http.Cookie) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+queryPath, strings.NewReader("query=up"))
	if err != nil {
		t.Fatalf("build query request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("query request: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

type hitList struct {
	mu    sync.Mutex
	paths []string
}

func (h *hitList) add(path string) {
	h.mu.Lock()
	h.paths = append(h.paths, path)
	h.mu.Unlock()
}

func clearHits(h *hitList) {
	h.mu.Lock()
	h.paths = nil
	h.mu.Unlock()
}

func snapshotHits(h *hitList) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.paths))
	copy(out, h.paths)
	return out
}

func startUpstream(t *testing.T) (string, *hitList) {
	t.Helper()
	hits := &hitList{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-reached"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/", hits
}

func startDiscovery(t *testing.T) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"authorization_endpoint":                srv.URL + "/auth",
			"token_endpoint":                        srv.URL + "/token",
			"jwks_uri":                              srv.URL + "/keys",
			"userinfo_endpoint":                     srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func startProxy(t *testing.T, cfgPath, secret string) (base, logs string, stop func(), running bool) {
	t.Helper()
	bin := os.Getenv("OAUTH2_PROXY_TEST_BIN")
	cmd := exec.Command(bin, "--config", cfgPath)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start oauth2-proxy: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	stop = func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-exited
	}

	opts, err := loadLegacyOptions(cfgPath)
	if err != nil {
		stop()
		t.Fatalf("reload config for listen address: %v", err)
	}
	base = "http://" + opts.Server.BindAddress
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return base, buf.String(), func() {}, false
		default:
		}
		resp, err := http.Get(base + "/ping")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return base, buf.String(), stop, true
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	stop()
	t.Fatalf("oauth2-proxy did not become ready:\n%s", redact(buf.String(), secret))
	return "", "", func() {}, false
}

func cookieSecretRejected(logs string) bool {
	return strings.Contains(logs, "missing setting: cookie-secret") ||
		strings.Contains(logs, "cookie_secret must be 16, 24, or 32 bytes")
}

func redact(logs, secret string) string {
	if secret == "" {
		return logs
	}
	return strings.ReplaceAll(logs, secret, "[cookie_secret]")
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return addr
}

func blockDir() string {
	// go test runs with the working directory set to this package.
	return filepath.Clean("..")
}
