package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/resource/httpadapter"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/web"
)

func TestGrafanaComProxyDoesNotForwardPageCredentials(t *testing.T) {
	for _, tc := range pageCredentialQueries {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamReq *http.Request
			backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamReq = r.Clone(r.Context())
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(backendSrv.Close)

			proxy := ReverseProxyGnetReq(log.NewNopLogger(), "plugins", "test", backendSrv.URL, "")
			req := httptest.NewRequest(http.MethodGet, "/api/gnet/plugins", nil)
			req.Header.Set("Referer", pageURLWithCredential(tc.query))
			req.RemoteAddr = "203.0.113.8:4242"
			proxy.ServeHTTP(httptest.NewRecorder(), req)

			require.NotNil(t, upstreamReq, "grafana.com proxy host must still receive the proxied request")
			exposed, err := requestCarriesSecret(upstreamReq, tc.secret)
			require.NoError(t, err)
			require.False(t, exposed, "grafana.com proxy host received the page URL credential")
		})
	}
}

func TestPluginResourceDoesNotForwardPageCredentials(t *testing.T) {
	for _, tc := range pageCredentialQueries {
		t.Run(tc.name, func(t *testing.T) {
			var pluginReq *http.Request
			client := &pageCredentialPluginClient{
				handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					pluginReq = r.Clone(r.Context())
					w.WriteHeader(http.StatusNoContent)
				}),
			}
			hs := &HTTPServer{pluginClient: client}

			req := httptest.NewRequest(http.MethodGet, "/api/plugins/example/resources/query?expr=up", nil)
			req = web.SetURLParams(req, map[string]string{"*": "query"})
			req.Header.Set("Referer", pageURLWithCredential(tc.query))
			req.Body = http.NoBody
			req.RemoteAddr = "203.0.113.8:4242"

			c := &contextmodel.ReqContext{Context: &web.Context{Req: req}}
			shaped, err := hs.pluginResourceRequest(c)
			require.NoError(t, err)
			require.NoError(t, hs.makePluginResourceRequest(httptest.NewRecorder(), shaped, backend.PluginContext{PluginID: "example"}))

			require.NotNil(t, pluginReq, "plugin resource handler must still receive the resource call")
			exposed, err := requestCarriesSecret(pluginReq, tc.secret)
			require.NoError(t, err)
			require.False(t, exposed, "plugin resource call received the page URL credential")
		})
	}
}

type pageCredentialPluginClient struct {
	plugins.Client
	handler http.Handler
}

func (c *pageCredentialPluginClient) CallResource(ctx context.Context, req *backend.CallResourceRequest, sender backend.CallResourceResponseSender) error {
	return httpadapter.New(c.handler).CallResource(ctx, req, sender)
}

type pageCredentialQuery struct {
	name   string
	query  string
	secret string
}

var pageCredentialQueries = []pageCredentialQuery{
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

func pageURLWithCredential(query string) string {
	return "https://grafana.example/d/abc/overview?" + query
}

func requestCarriesSecret(r *http.Request, secret string) (bool, error) {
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
	if r.Body == nil {
		r.Body = http.NoBody
	}
	dump, err := httputil.DumpRequest(r, true)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(dump), secret), nil
}
