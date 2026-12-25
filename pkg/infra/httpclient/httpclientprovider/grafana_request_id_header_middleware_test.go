package httpclientprovider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/handlertest"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
	"github.com/stretchr/testify/require"
)

func TestGrafanaRequestIDHeaderMiddleware(t *testing.T) {
	testCases := []struct {
		description                   string
		allowedURLs                   []*url.URL
		requestURL                    string
		remoteAddress                 string
		existingHeaders               map[string]string
		expectGrafanaRequestIDHeaders bool
		expectPrivateRequestHeader    bool
	}{
		{
			description: "With target URL in the allowed URL list and remote address specified, should add headers to the request but the request should not be marked as private",
			allowedURLs: []*url.URL{{
				Scheme: "https",
				Host:   "grafana.com",
			}},
			requestURL:                    "https://grafana.com/api/some/path",
			remoteAddress:                 "1.2.3.4",
			expectGrafanaRequestIDHeaders: true,
			expectPrivateRequestHeader:    false,
		},
		{
			description: "With target URL in the allowed URL list and remote address not specified, should add headers to the request and the request should be marked as private",
			allowedURLs: []*url.URL{{
				Scheme: "https",
				Host:   "grafana.com",
			}},
			requestURL:                    "https://grafana.com/api/some/path",
			expectGrafanaRequestIDHeaders: true,
			expectPrivateRequestHeader:    true,
		},
		{
			description: "With target URL not in the allowed URL list, should not add headers to the request",
			allowedURLs: []*url.URL{{
				Scheme: "https",
				Host:   "grafana.com",
			}},
			requestURL:                    "https://fake-grafana.com/api/some/path",
			expectGrafanaRequestIDHeaders: false,
		},
		{
			description: "With target URL not in the allowed URL list and headers already set, should remove the request ID headers",
			allowedURLs: []*url.URL{{
				Scheme: "https",
				Host:   "grafana.com",
			}},
			requestURL: "https://fake-grafana.com/api/some/path",
			existingHeaders: map[string]string{
				clientmiddleware.GrafanaRequestID:       "existing-id",
				clientmiddleware.GrafanaSignedRequestID: "existing-signature",
			},
			expectGrafanaRequestIDHeaders: false,
		},
		{
			description: "With target URL in the allowed URL list and headers already set, should replace them with freshly signed headers",
			allowedURLs: []*url.URL{{
				Scheme: "https",
				Host:   "grafana.com",
			}},
			requestURL:    "https://grafana.com/api/some/path",
			remoteAddress: "1.2.3.4",
			existingHeaders: map[string]string{
				clientmiddleware.GrafanaRequestID:       "existing-id",
				clientmiddleware.GrafanaSignedRequestID: "existing-signature",
				clientmiddleware.XRealIPHeader:          "5.6.7.8",
				clientmiddleware.GrafanaInternalRequest: "true",
			},
			expectGrafanaRequestIDHeaders: true,
			expectPrivateRequestHeader:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			ctx := &testContext{}
			finalRoundTripper := ctx.createRoundTripper("final")
			cfg := setting.NewCfg()
			cfg.IPRangeACEnabled = false
			cfg.IPRangeACAllowedURLs = tc.allowedURLs
			cfg.IPRangeACSecretKey = "secret"
			mw := GrafanaRequestIDHeaderMiddleware(cfg, log.New("test"))
			rt := mw.CreateMiddleware(httpclient.Options{}, finalRoundTripper)
			require.NotNil(t, rt)
			middlewareName, ok := mw.(httpclient.MiddlewareName)
			require.True(t, ok)
			require.Equal(t, GrafanaRequestIDHeaderMiddlewareName, middlewareName.MiddlewareName())

			reqCtx := context.Background()
			if tc.remoteAddress != "" {
				incoming := httptest.NewRequest(http.MethodPost, "/api/ds/query", nil)
				incoming.RemoteAddr = tc.remoteAddress + ":1234"
				reqCtx = ctxkey.Set(reqCtx, &contextmodel.ReqContext{Context: &web.Context{Req: incoming}})
			}
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, tc.requestURL, nil)
			require.NoError(t, err)
			for k, v := range tc.existingHeaders {
				req.Header.Set(k, v)
			}
			res, err := rt.RoundTrip(req)
			require.NoError(t, err)
			require.NotNil(t, res)
			if res.Body != nil {
				require.NoError(t, res.Body.Close())
			}
			require.Len(t, ctx.callChain, 1)
			require.ElementsMatch(t, []string{"final"}, ctx.callChain)

			if !tc.expectGrafanaRequestIDHeaders {
				require.Len(t, req.Header.Values(clientmiddleware.GrafanaRequestID), 0)
				require.Len(t, req.Header.Values(clientmiddleware.GrafanaSignedRequestID), 0)
			} else {
				require.Len(t, req.Header.Values(clientmiddleware.GrafanaRequestID), 1)
				require.Len(t, req.Header.Values(clientmiddleware.GrafanaSignedRequestID), 1)
				requestID := req.Header.Get(clientmiddleware.GrafanaRequestID)
				require.NotEqual(t, "existing-id", requestID)

				instance := hmac.New(sha256.New, []byte(cfg.IPRangeACSecretKey))
				_, err = instance.Write([]byte(requestID))
				require.NoError(t, err)
				computed := hex.EncodeToString(instance.Sum(nil))

				require.Equal(t, req.Header.Get(clientmiddleware.GrafanaSignedRequestID), computed)

				if tc.remoteAddress == "" {
					require.Equal(t, req.Header.Get(clientmiddleware.GrafanaInternalRequest), "true")
				} else {
					require.Len(t, req.Header.Values(clientmiddleware.XRealIPHeader), 1)
					require.Equal(t, req.Header.Get(clientmiddleware.XRealIPHeader), tc.remoteAddress)

					// Internal header should not be set
					require.Len(t, req.Header.Values(clientmiddleware.GrafanaInternalRequest), 0)
				}
			}
		})
	}
}

func TestGrafanaRequestIDHeadersFromPluginRequestAreNotForwarded(t *testing.T) {
	const clientAddress = "198.51.100.23"

	var mu sync.Mutex
	received := map[string]http.Header{}
	newServer := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			received[name] = r.Header.Clone()
			mu.Unlock()
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	allowedSrv := newServer("allowed")
	otherSrv := newServer("other")

	allowedURL, err := url.Parse(allowedSrv.URL)
	require.NoError(t, err)
	cfg := setting.NewCfg()
	cfg.IPRangeACEnabled = true
	cfg.IPRangeACSecretKey = "secret"
	cfg.IPRangeACAllowedURLs = []*url.URL{allowedURL}

	provider := New(cfg, &validations.OSSDataSourceRequestURLValidator{}, tracing.InitializeTracerForTest())
	plugin := handlertest.Handler{
		QueryDataFunc: func(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
			require.NotEmpty(t, req.GetHTTPHeader(clientmiddleware.GrafanaSignedRequestID))

			client, err := provider.New()
			require.NoError(t, err)
			for _, u := range []string{otherSrv.URL, allowedSrv.URL} {
				outReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
				require.NoError(t, err)
				res, err := client.Do(outReq)
				require.NoError(t, err)
				require.NoError(t, res.Body.Close())
			}
			return &backend.QueryDataResponse{}, nil
		},
	}

	// Same relative order as pluginsintegration.CreateMiddlewares.
	handler, err := backend.HandlerFromMiddlewares(plugin,
		clientmiddleware.NewHostedGrafanaACHeaderMiddleware(cfg),
		clientmiddleware.NewHTTPClientMiddleware(),
	)
	require.NoError(t, err)

	incoming := httptest.NewRequest(http.MethodPost, "/api/ds/query", nil)
	incoming.RemoteAddr = clientAddress + ":4242"
	ctx := ctxkey.Set(incoming.Context(), &contextmodel.ReqContext{
		Context:      &web.Context{Req: incoming},
		SignedInUser: &user.SignedInUser{OrgID: 1},
	})

	_, err = handler.QueryData(ctx, &backend.QueryDataRequest{
		PluginContext: backend.PluginContext{
			DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{URL: allowedSrv.URL},
		},
	})
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()

	other := received["other"]
	require.NotNil(t, other)
	for _, h := range []string{
		clientmiddleware.GrafanaRequestID,
		clientmiddleware.GrafanaSignedRequestID,
		clientmiddleware.XRealIPHeader,
		clientmiddleware.GrafanaInternalRequest,
	} {
		require.Empty(t, other.Values(h), "header %s sent to a host that is not allow-listed", h)
	}

	allowed := received["allowed"]
	require.NotNil(t, allowed)
	requestID := allowed.Get(clientmiddleware.GrafanaRequestID)
	require.NotEmpty(t, requestID)
	instance := hmac.New(sha256.New, []byte(cfg.IPRangeACSecretKey))
	_, err = instance.Write([]byte(requestID))
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(instance.Sum(nil)), allowed.Get(clientmiddleware.GrafanaSignedRequestID))
	require.Equal(t, clientAddress, allowed.Get(clientmiddleware.XRealIPHeader))
	require.Empty(t, allowed.Values(clientmiddleware.GrafanaInternalRequest))
}
