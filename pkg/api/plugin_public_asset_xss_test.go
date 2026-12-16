package api

import (
	"context"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	claims "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/manager/filestore"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/pluginscdn"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// scriptMarker is the inline script a plugin file must not be allowed to run
// on the Grafana origin. It is a placeholder, not a credential.
const scriptMarker = "fetch('/api/user')"

func TestPublicPluginAssetsDoNotRunInlineScript(t *testing.T) {
	const pluginID = "fixture-panel-assets"
	activeBody := "<!DOCTYPE HTML><html><body><script>" + scriptMarker + "</script></body></html>"
	svgBody := `<svg xmlns="http://www.w3.org/2000/svg"><script>` + scriptMarker + `</script></svg>`
	scriptElement := "<script>" + scriptMarker

	// Extensions the standard library file server maps to a document type that
	// runs inline script, plus a file with no extension so the type is sniffed
	// from the body. Paths are relative to the plugin directory recorded at load.
	activeFiles := []namedBody{
		{name: "page.html", body: activeBody},
		{name: "page.htm", body: activeBody},
		{name: "page.shtml", body: activeBody},
		{name: "page.ehtml", body: activeBody},
		{name: "page.xhtml", body: activeBody},
		{name: "page.xht", body: activeBody},
		{name: "PAGE.HTML", body: activeBody},
		{name: "nested/page.html", body: activeBody},
		{name: "image.svg", body: svgBody},
		{name: "sniffed-document", body: activeBody},
	}
	// Passive assets must stay available. Their bytes include the marker so a
	// response that retypes them as an executable document fails too.
	passiveFiles := []namedBody{
		{name: "module.js", body: "/* " + scriptMarker + " */\nexport const plugin = 1;\n"},
		{name: "styles.css", body: "/* " + scriptMarker + " */\nbody{}\n"},
		{name: "data.json", body: `{"note":"` + scriptMarker + `"}` + "\n"},
		{name: "readme.txt", body: scriptMarker + "\n"},
	}

	sourcesUnderTest := []struct {
		name string
		new  func(plugins.Class, []string) *sources.LocalSource
	}{
		{name: "strict local plugin source", new: sources.NewLocalSource},
		{name: "unsafe dev plugin source", new: sources.NewUnsafeLocalSource},
	}

	anonymous := &authn.Identity{ID: "0", Type: claims.TypeAnonymous, SessionToken: &usertoken.UserToken{}}
	signedIn := &authn.Identity{ID: "7", Type: claims.TypeUser, OrgID: 1, Login: "victim"}

	for _, source := range sourcesUnderTest {
		t.Run(source.name, func(t *testing.T) {
			dir := t.TempDir()
			writePluginFixture(t, dir, pluginID, append(append([]namedBody{}, activeFiles...), passiveFiles...))
			plugin := discoverLoadedPlugin(t, source.new, dir)
			cfg := pluginAssetShippingCfg(pluginID)

			callers := []struct {
				name     string
				identity *authn.Identity
				cookie   bool
			}{
				{name: "anonymous", identity: anonymous},
				{name: "signed-in session cookie", identity: signedIn, cookie: true},
			}

			for _, caller := range callers {
				t.Run(caller.name, func(t *testing.T) {
					server := newPluginAssetServer(t, cfg, plugin, caller.identity)
					for _, file := range activeFiles {
						t.Run(file.name, func(t *testing.T) {
							resp := requestPluginAsset(t, server, caller.cookie, cfg.LoginCookieName, pluginID, file.name)
							require.Falsef(t, responseRunsInlineScriptOnGrafanaOrigin(resp, scriptElement),
								"GET /public/plugins/%s/%s returned an executable Grafana-origin document (status=%d content-type=%q content-disposition=%q content-security-policy=%q x-content-type-options=%q x-xss-protection=%q)",
								pluginID, file.name, resp.Code,
								resp.Header().Get("Content-Type"),
								resp.Header().Get("Content-Disposition"),
								resp.Header().Get("Content-Security-Policy"),
								resp.Header().Get("X-Content-Type-Options"),
								resp.Header().Get("X-XSS-Protection"),
							)
						})
					}
				})
			}

			server := newPluginAssetServer(t, cfg, plugin, anonymous)
			for _, file := range passiveFiles {
				t.Run(file.name, func(t *testing.T) {
					resp := requestPluginAsset(t, server, false, cfg.LoginCookieName, pluginID, file.name)
					require.Falsef(t, responseRunsInlineScriptOnGrafanaOrigin(resp, scriptElement),
						"passive asset %s was served as an executable document (status=%d content-type=%q)",
						file.name, resp.Code, resp.Header().Get("Content-Type"))
					require.Equal(t, http.StatusOK, resp.Code)
					require.Contains(t, resp.Body.String(), strings.TrimSpace(file.body))
				})
			}
		})
	}
}

type namedBody struct {
	name string
	body string
}

// pluginAssetShippingCfg matches the security defaults in conf/defaults.ini that
// decide the headers on /public/plugins. The plugin id is listed for the frontend
// sandbox, which does not wrap this route.
func pluginAssetShippingCfg(pluginID string) *setting.Cfg {
	cfg := setting.NewCfg()
	cfg.Env = setting.Prod
	cfg.ContentTypeProtectionHeader = true
	cfg.XSSProtectionHeader = true
	cfg.CSPEnabled = false
	cfg.CSPReportOnlyEnabled = false
	cfg.AllowEmbedding = false
	cfg.CookieSameSiteMode = http.SameSiteLaxMode
	cfg.LoginCookieName = "grafana_session"
	cfg.EnableFrontendSandboxForPlugins = []string{pluginID}
	return cfg
}

func writePluginFixture(t *testing.T, dir, pluginID string, files []namedBody) {
	t.Helper()
	pluginJSON := `{"id":"` + pluginID + `","type":"panel","name":"Fixture panel","info":{"version":"1.0.0"}}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(pluginJSON), 0o644))
	for _, file := range files {
		path := filepath.Join(dir, filepath.FromSlash(file.name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(file.body), 0o644))
	}
}

func discoverLoadedPlugin(t *testing.T, newSource func(plugins.Class, []string) *sources.LocalSource, dir string) *plugins.Plugin {
	t.Helper()
	bundles, err := newSource(plugins.ClassExternal, []string{dir}).Discover(context.Background())
	require.NoError(t, err)
	require.Len(t, bundles, 1)
	primary := bundles[0].Primary
	return createPlugin(primary.JSONData, plugins.ClassExternal, primary.FS)
}

type pluginAssetServer struct {
	mux *web.Mux
}

func newPluginAssetServer(t *testing.T, cfg *setting.Cfg, plugin *plugins.Plugin, identity *authn.Identity) *pluginAssetServer {
	t.Helper()
	registry := &pluginfakes.FakePluginRegistry{
		Store: map[string]*plugins.Plugin{plugin.ID: plugin},
	}
	store, err := pluginstore.NewPluginStoreForTest(registry, &pluginfakes.FakeLoader{}, &pluginfakes.FakeSourceRegistry{})
	require.NoError(t, err)

	hs := &HTTPServer{
		Cfg:             cfg,
		pluginStore:     store,
		pluginFileStore: filestore.ProvideService(registry),
		log:             log.NewNopLogger(),
		pluginsCDNService: pluginscdn.ProvideService(&config.PluginManagementCfg{
			PluginsCDNURLTemplate: cfg.PluginsCDNURLTemplate,
			PluginSettings:        cfg.PluginSettings,
		}),
	}

	// Same security middleware HTTPServer.addMiddlewaresAndStaticRoutes installs
	// ahead of routes. The route matches registerRoutes: no authentication wrapper.
	ctx := contexthandler.ProvideService(cfg, &authntest.FakeService{ExpectedIdentity: identity}, featuremgmt.WithFeatures())
	mux := web.New()
	mux.Use(middleware.AddDefaultResponseHeaders(cfg))
	mux.Use(ctx.Middleware)
	if cfg.CSPEnabled || cfg.CSPReportOnlyEnabled {
		mux.UseMiddleware(middleware.ContentSecurityPolicy(cfg, log.NewNopLogger()))
	}
	mux.Get("/public/plugins/:pluginId/*", func(c *contextmodel.ReqContext) {
		hs.getPluginAssets(c)
	})

	return &pluginAssetServer{mux: mux}
}

func requestPluginAsset(t *testing.T, server *pluginAssetServer, withSessionCookie bool, cookieName, pluginID, asset string) *httptest.ResponseRecorder {
	t.Helper()
	resp := httptest.NewRecorder()
	req, err := http.NewRequest(http.MethodGet, "/public/plugins/"+pluginID+"/"+asset, nil)
	require.NoError(t, err)
	if withSessionCookie {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: "session-cookie-placeholder"})
	}
	server.mux.ServeHTTP(resp, req)
	return resp
}

// responseRunsInlineScriptOnGrafanaOrigin reports whether a browser would run the
// inline script marker in this response with the Grafana origin's credentials.
// A download, a non-document content type, or a content security policy that
// blocks that inline script (or puts it on a unique origin) is not exploitable.
func responseRunsInlineScriptOnGrafanaOrigin(resp *httptest.ResponseRecorder, scriptElement string) bool {
	if resp.Code < 200 || resp.Code >= 300 {
		return false
	}
	if !strings.Contains(resp.Body.String(), scriptElement) {
		return false
	}
	if contentDispositionPreventsRendering(resp.Header().Get("Content-Disposition")) {
		return false
	}
	if !contentTypeRunsInlineScript(resp.Header().Get("Content-Type")) {
		return false
	}
	if contentSecurityPolicyBlocksInlineScript(resp.Header()) {
		return false
	}
	return true
}

func contentDispositionPreventsRendering(value string) bool {
	if value == "" {
		return false
	}
	kind, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	return strings.EqualFold(kind, "attachment")
}

func contentTypeRunsInlineScript(value string) bool {
	if value == "" {
		// No advertised type. The response body is then subject to sniffing.
		return true
	}
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return true
	}
	switch strings.ToLower(mediaType) {
	case "text/html", "application/xhtml+xml", "image/svg+xml":
		return true
	default:
		return false
	}
}

func contentSecurityPolicyBlocksInlineScript(header http.Header) bool {
	policies := header.Values("Content-Security-Policy")
	for _, policy := range policies {
		if policyBlocksInlineScript(policy) {
			return true
		}
	}
	return false
}

func policyBlocksInlineScript(policy string) bool {
	directives := map[string][]string{}
	for _, part := range strings.Split(policy, ";") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, exists := directives[name]; exists {
			continue
		}
		directives[name] = fields[1:]
	}

	if tokens, ok := directives["sandbox"]; ok {
		allowScripts := false
		allowSameOrigin := false
		for _, token := range tokens {
			switch strings.ToLower(token) {
			case "allow-scripts":
				allowScripts = true
			case "allow-same-origin":
				allowSameOrigin = true
			}
		}
		if !allowScripts || !allowSameOrigin {
			return true
		}
	}

	source, ok := firstDirective(directives, "script-src-elem", "script-src", "default-src")
	if !ok {
		return false
	}
	return sourceListBlocksInlineScript(source)
}

func firstDirective(directives map[string][]string, names ...string) ([]string, bool) {
	for _, name := range names {
		if tokens, ok := directives[name]; ok {
			return tokens, true
		}
	}
	return nil, false
}

func sourceListBlocksInlineScript(tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	lower := make([]string, len(tokens))
	for i, token := range tokens {
		lower[i] = strings.ToLower(token)
	}
	for _, token := range lower {
		if token == "'none'" {
			return len(lower) == 1
		}
	}
	hasUnsafeInline := false
	hasStrictDynamic := false
	hasNonceOrHash := false
	for _, token := range lower {
		switch {
		case token == "'unsafe-inline'":
			hasUnsafeInline = true
		case token == "'strict-dynamic'":
			hasStrictDynamic = true
		case strings.HasPrefix(token, "'nonce-"),
			strings.HasPrefix(token, "'sha256-"),
			strings.HasPrefix(token, "'sha384-"),
			strings.HasPrefix(token, "'sha512-"):
			hasNonceOrHash = true
		}
	}
	if hasStrictDynamic || hasNonceOrHash {
		return true
	}
	return !hasUnsafeInline
}
