package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/middleware/requestmeta"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// placeholderGrafanaComToken is an obvious stand-in for the configured
// Grafana.com proxy token. It is not a real credential.
const placeholderGrafanaComToken = "placeholder-token"

const upstreamPrivateBody = "private-upstream-body"

// strictCatalogRoutes are the Grafana.com catalog paths that may carry the
// proxy token after dot segments have been removed. A segment of "." or ".."
// is never a catalog id.
var strictCatalogRoutes = []*regexp.Regexp{
	regexp.MustCompile(`^plugins$`),
	regexp.MustCompile(`^plugins/[^/]+$`),
	regexp.MustCompile(`^plugins/[^/]+/entitlement$`),
	regexp.MustCompile(`^plugins/[^/]+/versions$`),
	regexp.MustCompile(`^plugins/[^/]+/versions/[^/]+$`),
	regexp.MustCompile(`^plugins/[^/]+/versions/[^/]+/logos/[^/]+$`),
	regexp.MustCompile(`^plugins/[^/]+/versions/[^/]+/images/.+$`),
	regexp.MustCompile(`^plugins/[^/]+/versions/[^/]+/insights$`),
	regexp.MustCompile(`^dashboards$`),
	regexp.MustCompile(`^dashboards/[^/]+$`),
}

func TestGrafanaComProxyDotSegmentsDoNotCarryToken(t *testing.T) {
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var mu sync.Mutex
	var upstreamHits []upstreamHit

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		upstreamHits = append(upstreamHits, upstreamHit{
			method:     r.Method,
			requestURI: r.RequestURI,
			hasAuth:    r.Header.Get("Authorization") != "",
			authMatch:  r.Header.Get("Authorization") == "Bearer "+placeholderGrafanaComToken,
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, upstreamPrivateBody)
	}))
	t.Cleanup(upstream.Close)

	apiPrefix := "/api"
	cfg := setting.NewCfg()
	cfg.GrafanaComAPIURL = upstream.URL + apiPrefix
	cfg.GrafanaComProxyAPIToken = placeholderGrafanaComToken
	cfg.BuildVersion = "test"

	hs := &HTTPServer{Cfg: cfg}
	grafana := newGnetProxyTestServer(t, hs)
	client := grafana.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	tests := []struct {
		name          string
		method        string
		requestPath   string
		signedIn      bool
		wantForwarded bool
	}{
		{name: "viewer plugin id dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/..", signedIn: true},
		{name: "viewer plugin entitlement dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/../entitlement", signedIn: true},
		{name: "viewer plugin versions dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/../versions", signedIn: true},
		{name: "viewer plugin version dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/../versions/1", signedIn: true},
		{name: "viewer plugin logo dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/example/versions/1/logos/..", signedIn: true},
		{name: "viewer plugin image traversal", method: http.MethodGet, requestPath: "/api/gnet/plugins/example/versions/1/images/../../../instances", signedIn: true},
		{name: "viewer plugin insights dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/../versions/1/insights", signedIn: true},
		{name: "viewer dashboard id dot-dot", method: http.MethodGet, requestPath: "/api/gnet/dashboards/..", signedIn: true},
		{name: "viewer encoded plugin id dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/%2e%2e", signedIn: true},
		{name: "viewer single dot plugin id", method: http.MethodGet, requestPath: "/api/gnet/plugins/.", signedIn: true},
		{name: "viewer post image traversal", method: http.MethodPost, requestPath: "/api/gnet/plugins/example/versions/1/images/../../../instances", signedIn: true},
		{name: "viewer head plugin id dot-dot", method: http.MethodHead, requestPath: "/api/gnet/plugins/..", signedIn: true},
		{name: "unsigned plugin id dot-dot", method: http.MethodGet, requestPath: "/api/gnet/plugins/..", signedIn: false},
		{name: "viewer catalog plugin", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel", signedIn: true, wantForwarded: true},
		{name: "viewer catalog entitlement", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel/entitlement", signedIn: true, wantForwarded: true},
		{name: "viewer catalog versions", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel/versions", signedIn: true, wantForwarded: true},
		{name: "viewer catalog version", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel/versions/1.0.0", signedIn: true, wantForwarded: true},
		{name: "viewer catalog logo", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel/versions/1.0.0/logos/small", signedIn: true, wantForwarded: true},
		{name: "viewer catalog image", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel/versions/1.0.0/images/screenshot.png", signedIn: true, wantForwarded: true},
		{name: "viewer catalog insights", method: http.MethodGet, requestPath: "/api/gnet/plugins/grafana-clock-panel/versions/1.0.0/insights", signedIn: true, wantForwarded: true},
		{name: "viewer catalog dashboards", method: http.MethodGet, requestPath: "/api/gnet/dashboards", signedIn: true, wantForwarded: true},
		{name: "viewer catalog dashboard", method: http.MethodGet, requestPath: "/api/gnet/dashboards/123", signedIn: true, wantForwarded: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu.Lock()
			upstreamHits = nil
			mu.Unlock()

			req, err := http.NewRequest(tt.method, grafana.URL+tt.requestPath, nil)
			require.NoError(t, err)
			if tt.signedIn {
				req.Header.Set("X-Test-Signed-In", "viewer")
			}

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			mu.Lock()
			hits := append([]upstreamHit(nil), upstreamHits...)
			mu.Unlock()

			if !tt.wantForwarded {
				if len(hits) != 0 {
					t.Errorf("proxy forwarded %s %s before refusing: upstream request-target %q credentialAttached=%v", tt.method, tt.requestPath, hits[0].requestURI, hits[0].hasAuth)
				}
				if strings.Contains(string(body), upstreamPrivateBody) {
					t.Errorf("viewer received upstream body for %s %s", tt.method, tt.requestPath)
				}
				if tt.signedIn {
					if resp.StatusCode < 400 || resp.StatusCode > 499 {
						t.Errorf("signed-in dot-segment request status = %d, want 4xx", resp.StatusCode)
					}
				} else if resp.StatusCode != http.StatusUnauthorized {
					t.Errorf("unsigned request status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
				}
				return
			}

			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, upstreamPrivateBody, string(body))
			require.Len(t, hits, 1)
			hit := hits[0]
			if !hit.authMatch {
				t.Errorf("catalog request %s did not carry the configured Grafana.com proxy token", tt.requestPath)
			}
			requestPath := hit.requestURI
			if i := strings.Index(requestPath, "?"); i >= 0 {
				requestPath = requestPath[:i]
			}
			if hasDotSegment(requestPath) || path.Clean(requestPath) != requestPath {
				t.Errorf("catalog request forwarded unresolved path %q", hit.requestURI)
			}
			rel := strings.TrimPrefix(requestPath, apiPrefix)
			rel = strings.TrimPrefix(rel, "/")
			if !strictCatalog(rel) {
				t.Errorf("token attached to non-catalog path %q", hit.requestURI)
			}
			wantPath := apiPrefix + strings.TrimPrefix(tt.requestPath, "/api/gnet")
			if requestPath != wantPath {
				t.Errorf("upstream path = %q, want %q", requestPath, wantPath)
			}
		})
	}
}

type upstreamHit struct {
	method     string
	requestURI string
	hasAuth    bool
	authMatch  bool
}

func newGnetProxyTestServer(t *testing.T, hs *HTTPServer) *httptest.Server {
	t.Helper()

	m := web.New()
	m.Use(func(c *web.Context) {
		signedIn := c.Req.Header.Get("X-Test-Signed-In") == "viewer"
		reqCtx := &contextmodel.ReqContext{
			Context:    c,
			Logger:     log.New("gnet-proxy-test"),
			IsSignedIn: signedIn,
		}
		if signedIn {
			reqCtx.SignedInUser = &user.SignedInUser{
				UserID:  2,
				OrgID:   1,
				OrgRole: org.RoleViewer,
			}
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})

	rr := routing.NewRouteRegister()
	rr.Any("/api/gnet/*", requestmeta.SetSLOGroup(requestmeta.SLOGroupHighSlow), middleware.ReqSignedIn, hs.ProxyGnetRequest)
	rr.Register(m.Router)

	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return srv
}

func hasDotSegment(requestPath string) bool {
	for seg := range strings.SplitSeq(strings.Trim(requestPath, "/"), "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func strictCatalog(rel string) bool {
	if rel == "" || hasDotSegment(rel) {
		return false
	}
	for _, re := range strictCatalogRoutes {
		if re.MatchString(rel) {
			return true
		}
	}
	return false
}
