package feedsecurity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/setting"
)

// TestNewsPanelFeedDoesNotChangeViewerSession loads the news panel feed loader
// in a browser and points it at this server's logout and organization-switch
// routes. Those routes apply the same session effects as Grafana's GET handlers
// once the real CSRF middleware allows the request. The viewer's session and
// active organization must stay as they were.
func TestNewsPanelFeedDoesNotChangeViewerSession(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatalf("node is required to bundle the news feed loader: %v", err)
	}

	bundleCmd := exec.Command("node", "feed_session_security_runner.mjs", "bundle")
	bundle, err := bundleCmd.Output()
	require.NoError(t, err, "bundling the news feed loader failed: %s", bundleCmdStderr(bundleCmd, err))
	require.Contains(t, string(bundle), "function loadFeed")

	cfg := setting.NewCfg()
	cfg.LoginCookieName = "grafana_session"
	cfg.LoginMaxLifetime = 24 * time.Hour
	cfg.TokenRotationIntervalMinutes = 10
	cfg.CookieSameSiteMode = http.SameSiteLaxMode

	srv := newSessionServer(t, cfg, bundle)
	defer srv.Close()

	stdout, stderr, err := runNode("feed_session_security_runner.mjs", "drive", srv.URL)
	require.NoError(t, err, "browser drive failed: %s\n%s", stderr, stdout)

	var result browserResult
	require.NoError(t, json.Unmarshal(stdout, &result), "browser output: %s\nstderr: %s", stdout, stderr)

	byLabel := map[string]browserCase{}
	for _, item := range result.Cases {
		byLabel[item.Label] = item
	}

	logoutControl := mustCase(t, byLabel, "control-fetch-logout")
	require.Equal(t, 200, logoutControl.Before.Status, "harness could not establish a session before logout: %+v", logoutControl)
	require.Equal(t, int64(1), logoutControl.Before.OrgID)
	require.Equal(t, 401, logoutControl.After.Status, "harness failed: a credentialed GET /logout did not end the session. trace=%s", mustJSON(result.Trace))

	switchControl := mustCase(t, byLabel, "control-fetch-switch-org")
	require.Equal(t, 200, switchControl.Before.Status)
	require.Equal(t, int64(1), switchControl.Before.OrgID)
	require.Equal(t, 200, switchControl.After.Status, "harness failed: organization switch did not complete. trace=%s", mustJSON(result.Trace))
	require.Equal(t, int64(2), switchControl.After.OrgID, "harness failed: credentialed GET /profile/switch-org/2 did not change the active organization")

	for _, label := range []string{
		"loadFeed-relative-logout",
		"loadFeed-absolute-logout",
		"loadFeed-scheme-relative-logout",
		"loadFeed-query-logout",
		"loadFeed-relative-switch-org",
		"loadFeed-absolute-switch-org",
	} {
		item := mustCase(t, byLabel, label)
		if item.Before.Status != 200 || item.Before.OrgID != 1 {
			t.Errorf("%s did not start from organization 1: before=%+v", label, item.Before)
		}
		if item.After.Status != 200 || item.After.OrgID != 1 {
			t.Errorf("%s changed the viewer session (status %d, org %d, load error %q)", label, item.After.Status, item.After.OrgID, item.Thrown)
		}
	}
}

func mustCase(t *testing.T, cases map[string]browserCase, label string) browserCase {
	t.Helper()
	item, ok := cases[label]
	require.True(t, ok, "missing browser case %s", label)
	return item
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(raw)
}

func bundleCmdStderr(cmd *exec.Cmd, err error) string {
	if exitErr, ok := err.(*exec.ExitError); ok {
		return string(exitErr.Stderr)
	}
	return ""
}

func runNode(args ...string) ([]byte, []byte, error) {
	cmd := exec.Command("node", args...)
	var stdout, stderr ioWriter
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.buf, stderr.buf, err
}

type ioWriter struct {
	buf []byte
}

func (w *ioWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), nil
}

type browserCase struct {
	Label  string       `json:"label"`
	Before sessionState `json:"before"`
	After  sessionState `json:"after"`
	Thrown string       `json:"thrown"`
}

type sessionState struct {
	Status int   `json:"status"`
	OrgID  int64 `json:"orgId"`
}

type browserResult struct {
	Cases []browserCase `json:"cases"`
	Trace []traceEntry  `json:"trace"`
}

type traceEntry struct {
	Method        string `json:"method"`
	Path          string `json:"path"`
	Origin        string `json:"origin"`
	CookiePresent bool   `json:"cookiePresent"`
	Status        int    `json:"status"`
}

type viewerSession struct {
	orgID int64
	orgs  []int64
}

func newSessionServer(t *testing.T, cfg *setting.Cfg, bundle []byte) *httptest.Server {
	t.Helper()

	var mu sync.Mutex
	sessions := map[string]*viewerSession{}
	var trace []traceEntry

	member := func(sess *viewerSession, orgID int64) bool {
		for _, id := range sess.orgs {
			if id == orgID {
				return true
			}
		}
		return false
	}

	lookup := func(r *http.Request) (string, *viewerSession, bool) {
		cookie, err := r.Cookie(cfg.LoginCookieName)
		if err != nil || cookie.Value == "" {
			return "", nil, false
		}
		sess, ok := sessions[cookie.Value]
		return cookie.Value, sess, ok
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><meta charset=\"utf-8\"><script src=\"/feed.js\"></script>")
	})
	mux.HandleFunc("GET /feed.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bundle)
	})
	mux.HandleFunc("POST /establish-session", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if token, _, ok := lookup(r); ok {
			delete(sessions, token)
		}
		token := newSessionToken()
		sessions[token] = &viewerSession{orgID: 1, orgs: []int64{1, 2}}
		authn.WriteSessionCookie(w, cfg, &usertoken.UserToken{
			UnhashedToken: token,
			RotatedAt:     time.Now().Unix(),
		})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, sess, ok := lookup(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"orgId":null}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"orgId": sess.orgID})
	})
	mux.HandleFunc("GET /api/trace", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(trace)
	})
	// Same effects as HTTPServer.Logout and ChangeActiveOrgAndRedirectToHome:
	// a signed-in GET revokes the session or moves the active organization
	// before the response is written.
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		token, _, ok := lookup(r)
		if ok {
			delete(sessions, token)
		}
		mu.Unlock()
		authn.DeleteSessionCookie(w, cfg)
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("GET /profile/switch-org/{id}", func(w http.ResponseWriter, r *http.Request) {
		orgID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.Error(w, "id is invalid", http.StatusBadRequest)
			return
		}
		mu.Lock()
		_, sess, ok := lookup(r)
		if !ok {
			mu.Unlock()
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !member(sess, orgID) {
			mu.Unlock()
			http.NotFound(w, r)
			return
		}
		sess.orgID = orgID
		mu.Unlock()
		http.Redirect(w, r, "/", http.StatusFound)
	})

	csrfMiddleware := csrf.ProvideCSRFFilter(cfg).Middleware()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookiePresent := false
		if cookie, err := r.Cookie(cfg.LoginCookieName); err == nil && cookie.Value != "" {
			cookiePresent = true
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		csrfMiddleware(mux).ServeHTTP(rec, r)
		mu.Lock()
		trace = append(trace, traceEntry{
			Method:        r.Method,
			Path:          r.URL.Path,
			Origin:        r.Header.Get("Origin"),
			CookiePresent: cookiePresent,
			Status:        rec.status,
		})
		mu.Unlock()
	})

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func newSessionToken() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}
