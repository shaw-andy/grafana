package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// rendererTokenPlaceholder is a stand-in for [rendering] renderer_token.
// It is not a credential from any deployment.
const rendererTokenPlaceholder = "renderer-token-placeholder"

// TestIntegrationRenderPathDoesNotChangeActiveOrg is the spec for the image-render
// callback. It fails while a signed-in GET /render/* can make the remote renderer
// open a URL that stores a new active organization for that user.
func TestIntegrationRenderPathDoesNotChangeActiveOrg(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	renderer := newImageRendererStandIn(t)
	callback := newCallbackProxy(t)

	grafDir, cfgPath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{})
	configureRemoteRenderer(t, cfgPath, renderer.URL()+"/render", callback.URL()+"/")

	addr, env := testinfra.StartGrafanaEnv(t, grafDir, cfgPath)
	callback.Set("http://" + addr)

	// Confirm the rendering service is accepting work before asserting on org changes.
	// A dashboard path is what rendering is for; it must not be required to change orgs.
	session := loginFreshUser(t, env.SQLStore, env.Cfg, addr, "render-prime")
	prime := doRender(t, addr, session, "/render/d/prime/slug?timeout=2")
	require.NotEmpty(t, renderer.matchedPrefix("/d/prime/slug"), "rendering service never called the image renderer; got %d", prime)

	session, homeOrg, otherOrg := userInTwoOrgs(t, env.SQLStore, env.Cfg, addr, "render-switch-org")
	target := fmt.Sprintf("/render/profile/switch-org/%d?timeout=5", otherOrg)
	status := doRender(t, addr, session, target)
	t.Logf("render status %d, renderer urls %v", status, renderer.urls())

	require.Equal(t, homeOrg, signedInOrgID(t, addr, session),
		"GET %s changed the stored active organization through the render callback", target)
}

func configureRemoteRenderer(t *testing.T, cfgPath, serverURL, callbackURL string) {
	t.Helper()

	file, err := ini.Load(cfgPath)
	require.NoError(t, err)

	// Host checks compare the request host to root_url's hostname. The test
	// listener is 127.0.0.1 with an ephemeral port, so the hostname must match.
	_, err = file.Section("server").NewKey("root_url", "http://127.0.0.1:3000/")
	require.NoError(t, err)

	section, err := file.NewSection("rendering")
	require.NoError(t, err)
	_, err = section.NewKey("server_url", serverURL)
	require.NoError(t, err)
	_, err = section.NewKey("callback_url", callbackURL)
	require.NoError(t, err)
	_, err = section.NewKey("renderer_token", rendererTokenPlaceholder)
	require.NoError(t, err)

	require.NoError(t, file.SaveTo(cfgPath))
}

func userInTwoOrgs(t *testing.T, store db.DB, cfg *setting.Cfg, addr, login string) (*http.Cookie, int64, int64) {
	t.Helper()

	created := testinfra.CreateUser(t, store, cfg, user.CreateUserCommand{
		Login:    login,
		Password: "test",
		Email:    login + "@example.com",
	})
	other := addOrgForUser(t, store, cfg, created.ID, login+"-other")
	session := loginUser(t, addr, login, "test")
	require.Equal(t, created.OrgID, signedInOrgID(t, addr, session))
	require.NotEqual(t, created.OrgID, other)
	return session, created.OrgID, other
}

func loginFreshUser(t *testing.T, store db.DB, cfg *setting.Cfg, addr, login string) *http.Cookie {
	t.Helper()
	testinfra.CreateUser(t, store, cfg, user.CreateUserCommand{
		Login:    login,
		Password: "test",
		Email:    login + "@example.com",
	})
	return loginUser(t, addr, login, "test")
}

func addOrgForUser(t *testing.T, store db.DB, cfg *setting.Cfg, userID int64, name string) int64 {
	t.Helper()

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(store), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaService)
	require.NoError(t, err)

	created, err := orgService.CreateWithMember(context.Background(), &org.CreateOrgCommand{
		Name:   name + "-" + fmt.Sprint(time.Now().UnixNano()),
		UserID: userID,
	})
	require.NoError(t, err)
	return created.ID
}

func doRender(t *testing.T, addr string, session *http.Cookie, path string) int {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
	require.NoError(t, err)
	req.AddCookie(session)

	// The render handler blocks until the renderer returns. Do not follow the
	// host redirect, if one happens, or the request never reaches RenderHandler.
	client := &http.Client{
		Timeout: 25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	t.Logf("GET %s -> %d %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	return resp.StatusCode
}

func signedInOrgID(t *testing.T, addr string, session *http.Cookie) int64 {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/user", nil)
	require.NoError(t, err)
	req.AddCookie(session)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

	var profile struct {
		OrgID int64 `json:"orgId"`
	}
	require.NoError(t, json.Unmarshal(body, &profile))
	require.NotZero(t, profile.OrgID)
	return profile.OrgID
}

// imageRendererStandIn performs the steps grafana-image-renderer v5.12.12
// performs on a render request: require the auth token header, read url,
// renderKey, and domain, attach the renderKey cookie when the callback host
// matches that domain, then GET the url. The browser steps are
// HandleGetRender and BrowserService.Render (setCookies, then Navigate).
type imageRendererStandIn struct {
	server *httptest.Server
	client *http.Client

	mu   sync.Mutex
	seen []string
}

func newImageRendererStandIn(t *testing.T) *imageRendererStandIn {
	t.Helper()

	h := &imageRendererStandIn{
		client: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	h.server = httptest.NewServer(h)
	t.Cleanup(h.server.Close)
	return h
}

func (h *imageRendererStandIn) URL() string {
	return h.server.URL
}

func (h *imageRendererStandIn) urls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.seen))
	copy(out, h.seen)
	return out
}

func (h *imageRendererStandIn) matchedPrefix(prefix string) string {
	for _, raw := range h.urls() {
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if strings.HasPrefix(parsed.Path, prefix) {
			return raw
		}
	}
	return ""
}

func (h *imageRendererStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Auth-Token") != rendererTokenPlaceholder {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if strings.HasSuffix(r.URL.Path, "/version") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"5.12.12"}`))
		return
	}

	rawURL := r.URL.Query().Get("url")
	renderKey := r.URL.Query().Get("renderKey")
	domain := r.URL.Query().Get("domain")
	h.mu.Lock()
	h.seen = append(h.seen, rawURL)
	h.mu.Unlock()

	if rawURL == "" {
		http.Error(w, "missing url", http.StatusBadRequest)
		return
	}

	target, err := url.Parse(rawURL)
	if err != nil {
		http.Error(w, "invalid url", http.StatusBadRequest)
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		http.Error(w, "invalid url", http.StatusBadRequest)
		return
	}
	if renderKey != "" && domain != "" && strings.EqualFold(target.Hostname(), domain) {
		req.AddCookie(&http.Cookie{Name: "renderKey", Value: renderKey})
	}

	resp, err := h.client.Do(req)
	if err != nil {
		http.Error(w, "callback failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)

	w.Header().Set("Content-Type", "image/png")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("png"))
}

// callbackProxy forwards the renderer callback to the Grafana listener. The
// listener port is chosen when Grafana starts, which is after rendering's
// callback URL is read from config, so the configured callback URL is this proxy.
type callbackProxy struct {
	server *httptest.Server
	target string
	mu     sync.RWMutex
}

func newCallbackProxy(t *testing.T) *callbackProxy {
	t.Helper()
	p := &callbackProxy{}
	p.server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.server.Close)
	return p
}

func (p *callbackProxy) URL() string {
	return p.server.URL
}

func (p *callbackProxy) Set(target string) {
	p.mu.Lock()
	p.target = target
	p.mu.Unlock()
}

func (p *callbackProxy) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.RLock()
	raw := p.target
	p.mu.RUnlock()
	if raw == "" {
		http.Error(w, "grafana not ready", http.StatusServiceUnavailable)
		return
	}
	target, err := url.Parse(raw)
	if err != nil {
		http.Error(w, "bad target", http.StatusInternalServerError)
		return
	}
	httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
}
