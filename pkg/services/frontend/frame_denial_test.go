package frontend

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/setting"
)

// framingDecision is what a browser uses to decide whether another origin can
// embed the response. Content-Security-Policy frame-ancestors wins over
// X-Frame-Options when the directive is present.
type framingDecision struct {
	denied bool
	why    string
}

func framingDecisionFor(header http.Header) framingDecision {
	ancestors, hasAncestors := frameAncestorsValue(header.Get("Content-Security-Policy"))
	if hasAncestors {
		if ancestors == "'none'" {
			return framingDecision{denied: true, why: "Content-Security-Policy frame-ancestors 'none'"}
		}
		return framingDecision{denied: false, why: "Content-Security-Policy frame-ancestors " + ancestors}
	}

	xfo := header.Get("X-Frame-Options")
	if strings.EqualFold(xfo, "deny") {
		return framingDecision{denied: true, why: "X-Frame-Options deny"}
	}
	if xfo == "" {
		return framingDecision{denied: false, why: "no X-Frame-Options and no frame-ancestors directive"}
	}
	return framingDecision{denied: false, why: "X-Frame-Options " + xfo}
}

func frameAncestorsValue(policy string) (string, bool) {
	for part := range strings.SplitSeq(policy, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Fields(part)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "frame-ancestors") {
			continue
		}
		return strings.Join(fields[1:], " "), true
	}
	return "", false
}

func assertFramingDenied(t *testing.T, header http.Header) {
	t.Helper()
	decision := framingDecisionFor(header)
	assert.Truef(t, decision.denied, "response can be embedded (%s); X-Frame-Options=%q Content-Security-Policy=%q",
		decision.why, header.Get("X-Frame-Options"), header.Get("Content-Security-Policy"))
}

func assertFramingAllowed(t *testing.T, header http.Header) {
	t.Helper()
	decision := framingDecisionFor(header)
	assert.Falsef(t, decision.denied, "embedding is blocked (%s) while allow_embedding is enabled", decision.why)
	assert.Empty(t, header.Get("X-Frame-Options"))
}

func serveFrontend(t *testing.T, cfg *setting.Cfg, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	service := createTestService(t, cfg)
	server := service.newFrontendServer(context.Background())

	req := httptest.NewRequest(http.MethodGet, target, nil)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, req)
	return recorder
}

func frontendCfg(t *testing.T, allowEmbedding bool, cspEnabled bool, cspTemplate string) *setting.Cfg {
	t.Helper()

	raw := ini.Empty()
	security := raw.Section("security")
	security.Key("allow_embedding").SetValue(strconvBool(allowEmbedding))
	security.Key("content_security_policy").SetValue(strconvBool(cspEnabled))
	if cspTemplate != "" {
		security.Key("content_security_policy_template").SetValue(cspTemplate)
	}

	publicDir := setupTestWebAssets(t)
	return &setting.Cfg{
		Raw:            raw,
		HTTPPort:       "3000",
		StaticRootPath: publicDir,
		BuildVersion:   "10.3.0",
		AppURL:         "http://localhost:3000/",
		AllowEmbedding: allowEmbedding,
		CSPEnabled:     cspEnabled,
		CSPTemplate:    cspTemplate,
	}
}

func strconvBool(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func loadShippedSecurityDefaults(t *testing.T) (allowEmbedding bool, cspEnabled bool, cspTemplate string) {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	defaultsPath := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "conf", "defaults.ini")

	file, err := ini.Load(defaultsPath)
	require.NoError(t, err)
	security := file.Section("security")
	return security.Key("allow_embedding").MustBool(true),
		security.Key("content_security_policy").MustBool(true),
		security.Key("content_security_policy_template").String()
}

// UI documents the frontend server returns for every unmatched path, including
// dashboard and organization settings screens. Public dashboards use the same
// index handler. The other routes are every other handler registered on this
// server, which shares the missing response-header middleware.
func TestFrontendServer_DeniesFramingWhenEmbeddingDisabled(t *testing.T) {
	allowEmbedding, _, _ := loadShippedSecurityDefaults(t)
	require.False(t, allowEmbedding, "shipped allow_embedding default")

	cfg := frontendCfg(t, false, false, "")

	uiPaths := []string{
		"/",
		"/login",
		"/dashboards",
		"/d/de773f33s8qgwf/fep-homepage",
		"/org/users",
		"/admin/settings",
		"/public-dashboards/pub-token",
	}
	for _, path := range uiPaths {
		t.Run("ui "+path, func(t *testing.T) {
			recorder := serveFrontend(t, cfg, path, nil)
			require.Equal(t, http.StatusOK, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "<div id=\"reactRoot\"></div>")
			assertFramingDenied(t, recorder.Header())
		})
	}

	otherPaths := []struct {
		path   string
		status int
	}{
		{path: "/-/health", status: http.StatusOK},
		{path: "/-/fe-boot-error", status: http.StatusOK},
		{path: "/public/build/app.js", status: http.StatusNotFound},
		{path: "/metrics", status: http.StatusOK},
	}
	for _, tc := range otherPaths {
		t.Run("route "+tc.path, func(t *testing.T) {
			recorder := serveFrontend(t, cfg, tc.path, nil)
			require.Equal(t, tc.status, recorder.Code)
			assertFramingDenied(t, recorder.Header())
		})
	}
}

func TestFrontendServer_DeniesFramingWhenCSPUsesShippedTemplate(t *testing.T) {
	_, _, shippedTemplate := loadShippedSecurityDefaults(t)
	require.NotEmpty(t, shippedTemplate)

	// CSP is on, allow_embedding is still false, and the policy is the one shipped
	// in conf/defaults.ini. A template with no frame-ancestors directive must not
	// leave the UI frameable.
	cfg := frontendCfg(t, false, true, shippedTemplate)

	for _, path := range []string{"/", "/dashboards", "/org/users", "/public-dashboards/pub-token"} {
		t.Run(path, func(t *testing.T) {
			recorder := serveFrontend(t, cfg, path, nil)
			require.Equal(t, http.StatusOK, recorder.Code)
			assert.Contains(t, recorder.Body.String(), "<div id=\"reactRoot\"></div>")
			assertFramingDenied(t, recorder.Header())
		})
	}
}

func TestFrontendServer_AllowsFramingWhenEmbeddingEnabled(t *testing.T) {
	cfg := frontendCfg(t, true, false, "")

	for _, path := range []string{"/", "/dashboards", "/d/abc/name", "/public-dashboards/pub-token", "/-/health"} {
		t.Run(path, func(t *testing.T) {
			recorder := serveFrontend(t, cfg, path, nil)
			assertFramingAllowed(t, recorder.Header())
		})
	}
}

func TestFrontendServer_PreviewConfirmationPageDeniesFraming(t *testing.T) {
	raw := ini.Empty()
	raw.Section("security").Key("allow_embedding").SetValue("false")
	raw.Section("frontend_service").Key("preview_assets_base_url").SetValue("http://preview-assets.example")
	raw.Section("frontend_service").Key("preview_assets_allowed_namespaces").SetValue(previewTestNamespace)

	cfg := &setting.Cfg{
		Raw:            raw,
		HTTPPort:       "3000",
		StaticRootPath: setupTestWebAssets(t),
		BuildVersion:   "10.3.0",
		AppURL:         "http://localhost:3000/",
		AllowEmbedding: false,
		CSPEnabled:     false,
		Env:            setting.Dev,
	}

	recorder := serveFrontend(t, cfg, "/-/set-preview-assets?assets=pr_grafana_1", map[string]string{
		"baggage": "namespace=" + previewTestNamespace,
	})
	require.Equal(t, http.StatusOK, recorder.Code)
	assert.Contains(t, recorder.Header().Get("Content-Type"), "text/html")
	assertFramingDenied(t, recorder.Header())
}
