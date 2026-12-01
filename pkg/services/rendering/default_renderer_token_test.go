package rendering

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
)

// TestRenderAuthRejectsDefaultTokenWithoutJWT is the spec for the startup
// check in ProvideService. Production must refuse a configured renderer when
// the renderer token is empty or the shipped default, including when
// renderAuthJWT is disabled. These tests fail while that refusal is skipped.
func TestRenderAuthRejectsDefaultTokenWithoutJWT(t *testing.T) {
	t.Run("production rollback leaves the shipped token and the renderer fetches the caller URL", func(t *testing.T) {
		internalHits := &atomic.Int32{}
		internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			internalHits.Add(1)
			_, _ = io.WriteString(w, "internal-body "+r.URL.Path)
		}))
		t.Cleanup(internal.Close)

		// Expected tokens are the renderer's own default, which is the same
		// value as setting.DefaultRendererAuthToken.
		renderer := newDefaultTokenRenderer(t, []string{setting.DefaultRendererAuthToken})

		cfg := loadRenderingCfg(t, fmt.Sprintf(`
app_mode = production

[rendering]
server_url = %s

[feature_toggles]
renderAuthJWT = false
`, renderer.URL+"/render"))
		require.Equal(t, setting.Prod, cfg.Env)
		requireSameToken(t, setting.DefaultRendererAuthToken, cfg.RendererAuthToken)

		features := mustFeatures(t, cfg)
		require.False(t, features.IsEnabledGlobally(featuremgmt.FlagRenderAuthJWT))

		rs, err := ProvideService(cfg, features, nil)
		if err == nil {
			// The service started, so exercise both render operations and a
			// direct caller. The request must not be authorized.
			for _, path := range []string{"/render", "/render/csv"} {
				status, body := callRenderer(t, renderer.URL+path, cfg.RendererAuthToken, internal.URL+"/from-caller")
				require.NotEqual(t, http.StatusOK, status, "caller request to %s was authorized", path)
				require.NotContains(t, body, "internal-body")

				target, parseErr := url.Parse(renderer.URL + path + "?url=" + url.QueryEscape(internal.URL+"/from-grafana"))
				require.NoError(t, parseErr)
				resp, reqErr := rs.doRequest(t.Context(), target, nil)
				require.NoError(t, reqErr)
				respBody, readErr := io.ReadAll(resp.Body)
				require.NoError(t, resp.Body.Close())
				require.NoError(t, readErr)
				require.NotEqual(t, http.StatusOK, resp.StatusCode, "grafana client request to %s was authorized", path)
				require.NotContains(t, string(respBody), "internal-body")
			}
		}
		require.Zero(t, internalHits.Load(), "a render request fetched the caller-supplied internal URL")
		require.Error(t, err)
		require.Nil(t, rs)
	})

	t.Run("production explicit shipped token is refused when renderAuthJWT is disabled", func(t *testing.T) {
		cfg := loadRenderingCfg(t, fmt.Sprintf(`
app_mode = production

[rendering]
server_url = http://renderer.example/render
renderer_token = %s

[feature_toggles]
renderAuthJWT = false
`, setting.DefaultRendererAuthToken))
		requireSameToken(t, setting.DefaultRendererAuthToken, cfg.RendererAuthToken)
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.Error(t, err)
		require.Nil(t, rs)
	})

	t.Run("blank renderer_token is the shipped default and is refused", func(t *testing.T) {
		// ini.Key.MustString substitutes its default when the stored value is empty,
		// so a blank renderer_token is the shipped default rather than an empty string.
		cfg := loadRenderingCfg(t, `
app_mode = production

[rendering]
server_url = http://renderer.example/render
renderer_token =

[feature_toggles]
renderAuthJWT = false
`)
		requireSameToken(t, setting.DefaultRendererAuthToken, cfg.RendererAuthToken)
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.Error(t, err)
		require.Nil(t, rs)
	})

	t.Run("production whitespace token is refused when renderAuthJWT is disabled", func(t *testing.T) {
		cfg := loadRenderingCfg(t, `
app_mode = production

[rendering]
server_url = http://renderer.example/render
renderer_token = operator-chosen-renderer-token

[feature_toggles]
renderAuthJWT = false
`)
		// A blank ini value collapses to the shipped default. This is the
		// separate empty-token check, which trims the value.
		cfg.RendererAuthToken = "   "
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.Error(t, err)
		require.Nil(t, rs)
	})

	t.Run("production refuses the shipped token when renderAuthJWT stays enabled", func(t *testing.T) {
		cfg := loadRenderingCfg(t, `
app_mode = production

[rendering]
server_url = http://renderer.example/render

[feature_toggles]
renderAuthJWT = true
`)
		requireSameToken(t, setting.DefaultRendererAuthToken, cfg.RendererAuthToken)
		features := mustFeatures(t, cfg)
		require.True(t, features.IsEnabledGlobally(featuremgmt.FlagRenderAuthJWT))
		rs, err := ProvideService(cfg, features, nil)
		require.Error(t, err)
		require.Nil(t, rs)
	})

	t.Run("development still starts with the shipped token", func(t *testing.T) {
		cfg := loadRenderingCfg(t, `
app_mode = development

[rendering]
server_url = http://renderer.example/render

[feature_toggles]
renderAuthJWT = false
`)
		require.Equal(t, setting.Dev, cfg.Env)
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.NoError(t, err)
		require.NotNil(t, rs)
	})

	t.Run("development refuses a whitespace token", func(t *testing.T) {
		cfg := loadRenderingCfg(t, `
app_mode = development

[rendering]
server_url = http://renderer.example/render
renderer_token = operator-chosen-renderer-token

[feature_toggles]
renderAuthJWT = false
`)
		cfg.RendererAuthToken = "   "
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.Error(t, err)
		require.Nil(t, rs)
	})

	t.Run("no renderer URL does not require a token", func(t *testing.T) {
		cfg := loadRenderingCfg(t, `
app_mode = production

[feature_toggles]
renderAuthJWT = false
`)
		require.Empty(t, cfg.RendererServerUrl)
		requireSameToken(t, setting.DefaultRendererAuthToken, cfg.RendererAuthToken)
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.NoError(t, err)
		require.NotNil(t, rs)
	})

	t.Run("placeholder token is accepted and the shipped token is not", func(t *testing.T) {
		const placeholder = "operator-chosen-renderer-token"
		internalHits := &atomic.Int32{}
		internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			internalHits.Add(1)
			_, _ = io.WriteString(w, "internal-body")
		}))
		t.Cleanup(internal.Close)
		renderer := newDefaultTokenRenderer(t, []string{placeholder})

		cfg := loadRenderingCfg(t, fmt.Sprintf(`
app_mode = production

[rendering]
server_url = %s
renderer_token = %s

[feature_toggles]
renderAuthJWT = false
`, renderer.URL+"/render", placeholder))
		rs, err := ProvideService(cfg, mustFeatures(t, cfg), nil)
		require.NoError(t, err)
		require.NotNil(t, rs)

		status, body := callRenderer(t, renderer.URL+"/render", setting.DefaultRendererAuthToken, internal.URL+"/secret")
		require.Equal(t, http.StatusUnauthorized, status)
		require.NotContains(t, body, "internal-body")
		require.Zero(t, internalHits.Load())

		status, body = callRenderer(t, renderer.URL+"/render", placeholder, internal.URL+"/secret")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, "internal-body")
		require.Equal(t, int32(1), internalHits.Load())
	})
}

func requireSameToken(t *testing.T, want, got string) {
	t.Helper()
	if want != got {
		t.Fatalf("renderer token mismatch (want len=%d got len=%d)", len(want), len(got))
	}
}

func loadRenderingCfg(t *testing.T, iniText string) *setting.Cfg {
	t.Helper()
	cfg, err := setting.NewCfgFromBytes([]byte(iniText))
	require.NoError(t, err)
	dir := t.TempDir()
	cfg.DataPath = dir
	cfg.ImagesDir = filepath.Join(dir, "png")
	cfg.CSVsDir = filepath.Join(dir, "csv")
	cfg.PDFsDir = filepath.Join(dir, "pdf")
	return cfg
}

func mustFeatures(t *testing.T, cfg *setting.Cfg) *featuremgmt.FeatureManager {
	t.Helper()
	features, err := featuremgmt.ProvideManagerService(cfg)
	require.NoError(t, err)
	return features
}

func callRenderer(t *testing.T, rawURL, token, target string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL+"?url="+url.QueryEscape(target), nil)
	require.NoError(t, err)
	req.Header.Set(authTokenHeader, token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// newDefaultTokenRenderer is the image renderer front door at grafana-image-renderer
// v5.12.4: RequireAuthToken, then TrustedURL, then the render handler. The default
// rate limit accepts the request while fewer than its minimum of 3 are running.
// The handler reads the url query and returns that URL's body, which is what
// BrowserService.Render does by navigating to the same URL and returning the
// captured page bytes.
func newDefaultTokenRenderer(t *testing.T, acceptedTokens []string) *httptest.Server {
	t.Helper()
	var running atomic.Int32
	const minLimit int32 = 3

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get(authTokenHeader)
		if token == "" {
			http.Error(w, "Missing X-Auth-Token header", http.StatusUnauthorized)
			return
		}
		if slices.Index(acceptedTokens, token) == -1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		if running.Load() >= minLimit {
			http.Error(w, "server is too busy, try again later", http.StatusTooManyRequests)
			return
		}
		running.Add(1)
		defer running.Add(-1)

		rawTarget := r.URL.Query().Get("url")
		if rawTarget != "" {
			parsed, err := url.Parse(rawTarget)
			if err != nil {
				http.Error(w, "Invalid URL in query", http.StatusBadRequest)
				return
			}
			if parsed.Scheme != "http" && parsed.Scheme != "https" {
				http.Error(w, "Forbidden query url protocol", http.StatusForbidden)
				return
			}
		}
		if rawTarget == "" {
			http.Error(w, "missing 'url' query parameter", http.StatusBadRequest)
			return
		}

		upstream, err := http.Get(rawTarget) // #nosec G107 -- test double of the renderer navigation
		if err != nil {
			http.Error(w, "Failed to render", http.StatusInternalServerError)
			return
		}
		defer upstream.Body.Close()
		body, err := io.ReadAll(upstream.Body)
		if err != nil {
			http.Error(w, "Failed to render", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}
