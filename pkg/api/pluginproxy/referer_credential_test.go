package pluginproxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// credentialQueries are query parameters Grafana already treats as credentials.
// The values are obvious placeholders, not usable secrets.
var credentialQueries = []struct {
	name   string
	query  string
	secret string
}{
	{
		name:   "auth_token",
		query:  "orgId=1&auth_token=placeholder-login-token&from=now-6h",
		secret: "placeholder-login-token",
	},
	{
		name:   "x-amz-signature",
		query:  "orgId=1&X-Amz-Signature=placeholder-amz-signature",
		secret: "placeholder-amz-signature",
	},
	{
		name:   "x-goog-signature",
		query:  "orgId=1&X-Goog-Signature=placeholder-goog-signature",
		secret: "placeholder-goog-signature",
	},
	{
		name:   "azure sig",
		query:  "orgId=1&sig=placeholder-azure-sig&sv=2024-01-01",
		secret: "placeholder-azure-sig",
	},
}

func pageURL(query string) string {
	return "https://grafana.example/d/abc/overview?" + query
}

func proxiedRequestContains(r *http.Request, secret string) (bool, error) {
	if strings.Contains(r.URL.String(), secret) || strings.Contains(r.RequestURI, secret) || strings.Contains(r.Host, secret) {
		return true, nil
	}
	for name, values := range r.Header {
		if strings.Contains(name, secret) {
			return true, nil
		}
		for _, value := range values {
			if strings.Contains(value, secret) {
				return true, nil
			}
		}
	}
	dump, err := httputil.DumpRequest(r, true)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(dump), secret), nil
}

func withProductionAuthHeaderStripping(t *testing.T, req *http.Request) *http.Request {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.JWTAuth.Enabled = true
	cfg.JWTAuth.URLLogin = true
	cfg.JWTAuth.HeaderName = "X-JWT-Assertion"
	req = req.WithContext(contexthandler.WithAuthHTTPHeaders(req.Context(), cfg))
	// Distinct from the page URL credential so header stripping cannot hide a Referer leak.
	req.Header.Set(cfg.JWTAuth.HeaderName, "header-credential-placeholder")
	return req
}

func TestDataSourceProxyDoesNotForwardPageCredentials(t *testing.T) {
	for _, tc := range credentialQueries {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamReq *http.Request
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamReq = r.Clone(r.Context())
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "ok")
			}))
			t.Cleanup(backend.Close)

			req := httptest.NewRequest(http.MethodGet, "/api/datasources/proxy/uid/abc/render", nil)
			req.Header.Set("Referer", pageURL(tc.query))
			req.RemoteAddr = "203.0.113.8:4242"
			req = withProductionAuthHeaderStripping(t, req)

			ctx := &contextmodel.ReqContext{
				SignedInUser: &user.SignedInUser{},
				Context: &web.Context{
					Req:  req,
					Resp: web.NewResponseWriter(http.MethodGet, httptest.NewRecorder()),
				},
			}
			ds := &datasources.DataSource{URL: backend.URL, Type: datasources.DS_GRAPHITE}
			proxy, err := setupDSProxyTest(t, ctx, ds, nil, "/render")
			require.NoError(t, err)

			proxy.HandleRequest()

			require.NotNil(t, upstreamReq, "datasource host must still receive the proxied request")
			exposed, err := proxiedRequestContains(upstreamReq, tc.secret)
			require.NoError(t, err)
			require.False(t, exposed, "datasource host received the page URL credential")
		})
	}
}

func TestPluginProxyDoesNotForwardPageCredentials(t *testing.T) {
	for _, tc := range credentialQueries {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamReq *http.Request
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamReq = r.Clone(r.Context())
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(backend.Close)

			req := httptest.NewRequest(http.MethodGet, "/api/plugin-proxy/example/api", nil)
			req.Header.Set("Referer", pageURL(tc.query))
			req.RemoteAddr = "203.0.113.8:4242"
			req = withProductionAuthHeaderStripping(t, req)

			routes := []*plugins.Route{{
				Path: "/",
				URL:  backend.URL,
			}}
			proxy, err := NewPluginProxy(
				&pluginsettings.DTO{},
				routes,
				req,
				web.NewResponseWriter(http.MethodGet, httptest.NewRecorder()),
				&user.SignedInUser{},
				"",
				false,
				false,
				func(context.Context) (map[string]string, error) {
					return map[string]string{}, nil
				},
				tracing.InitializeTracerForTest(),
				&http.Transport{},
				acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
				featuremgmt.WithFeatures(),
			)
			require.NoError(t, err)

			proxy.HandleRequest()

			require.NotNil(t, upstreamReq, "plugin route host must still receive the proxied request")
			exposed, err := proxiedRequestContains(upstreamReq, tc.secret)
			require.NoError(t, err)
			require.False(t, exposed, "plugin route host received the page URL credential")
		})
	}
}
