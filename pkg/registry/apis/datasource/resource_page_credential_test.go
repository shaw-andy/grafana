package datasource

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	sdkconfig "github.com/grafana/grafana-plugin-sdk-go/config"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
	"github.com/grafana/grafana/pkg/web"
)

// placeholderLoginToken stands in for the JWT URL-login credential a browser
// would still be carrying in the page address. It is not a real credential.
const placeholderLoginToken = "placeholder-login-token"

// placeholderClientSecret is the datasource secure field Azure Monitor requires
// before it will build a client. It is not a real credential.
const placeholderClientSecret = "placeholder-client-secret"

// TestResourceCallDoesNotDisclosePageLoginToken drives the datasource resource
// endpoint through the auth-header middleware and the Azure Monitor resource
// proxy. The route host is the one stored on the datasource. The page address,
// including the URL-login credential, arrives on Referer the way a browser
// sends it for a later same-origin call.
func TestResourceCallDoesNotDisclosePageLoginToken(t *testing.T) {
	pageURL := "https://grafana.example/d/overview?orgId=1&auth_token=" + placeholderLoginToken

	cases := []struct {
		name string
		path string
	}{
		{
			name: "azure monitor resource proxy",
			path: "/azuremonitor/subscriptions/example",
		},
		{
			name: "azure log analytics metadata proxy",
			path: "/loganalytics/v1/workspaces/example/metadata",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var got *http.Request
			var gotBody string

			routeHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				cloned := r.Clone(r.Context())
				cloned.Body = io.NopCloser(strings.NewReader(string(body)))
				mu.Lock()
				got = cloned
				gotBody = string(body)
				mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			}))
			t.Cleanup(routeHost.Close)

			handler := resourceHandlerWithAzureRoute(t, routeHost.URL)
			req := httptest.NewRequest(
				http.MethodGet,
				"http://grafana.example/apis/grafana-azure-monitor-datasource.datasource.grafana.app/v0alpha1/namespaces/default/datasources/azure-ds/resources"+tc.path,
				nil,
			)
			req.Header.Set("Referer", pageURL)
			req.Header.Set("Authorization", "Bearer placeholder-session")
			req.Header.Set("X-JWT-Assertion", placeholderLoginToken)

			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)

			require.Equal(t, http.StatusOK, recorder.Code, "resource call failed: %s", recorder.Body.String())

			mu.Lock()
			defer mu.Unlock()
			require.NotNil(t, got, "datasource route host received no request")

			disclosed := outboundMaterial(got, gotBody)
			require.NotContains(t, disclosed, placeholderLoginToken,
				"route host received the page login credential: %s", disclosed)
		})
	}
}

func outboundMaterial(r *http.Request, body string) string {
	var b strings.Builder
	b.WriteString(r.URL.String())
	b.WriteString("\n")
	b.WriteString(body)
	b.WriteString("\n")
	for name, values := range r.Header {
		for _, value := range values {
			b.WriteString(name)
			b.WriteString(": ")
			b.WriteString(value)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func resourceHandlerWithAzureRoute(t *testing.T, routeURL string) http.Handler {
	t.Helper()

	routes := map[string]any{}
	for _, name := range []string{
		types.RouteAzureMonitor,
		types.RouteAzureLogAnalytics,
		types.RouteAzureResourceGraph,
		types.RouteAzureTraces,
		types.RouteTraceExemplar,
	} {
		routes[name] = map[string]any{"URL": routeURL}
	}
	jsonData, err := json.Marshal(map[string]any{
		"cloudName":        "customizedazuremonitor",
		"azureAuthType":    "clientsecret",
		"customizedRoutes": routes,
	})
	require.NoError(t, err)

	settings := &backend.DataSourceInstanceSettings{
		ID:   42,
		UID:  "azure-ds",
		Name: "Azure",
		Type: "grafana-azure-monitor-datasource",
		JSONData: jsonData,
		DecryptedSecureJSONData: map[string]string{
			"clientSecret": placeholderClientSecret,
		},
	}
	pluginCtx := backend.PluginContext{
		PluginID:                   settings.Type,
		DataSourceInstanceSettings: settings,
		GrafanaConfig:              sdkconfig.NewGrafanaCfg(map[string]string{}),
	}

	svc := azuremonitor.ProvideService(httpclient.NewProvider(httpclient.ProviderOptions{
		Timeout: &httpclient.DefaultTimeoutOptions,
	}))
	next, err := backend.HandlerFromMiddlewares(
		azureCallResourceHandler{svc: svc},
		clientmiddleware.NewClearAuthHeadersMiddleware(
			&setting.AuthJWTSettings{
				Enabled:    true,
				URLLogin:   true,
				HeaderName: "X-JWT-Assertion",
			},
			&setting.AuthProxySettings{},
		),
	)
	require.NoError(t, err)

	builder := &DataSourceAPIBuilder{
		client: &azureRouteClient{next: next},
		datasources: &resourceMockDatasourceProvider{
			instanceSettings: settings,
		},
		contextProvider: &resourceMockContextProvider{pluginCtx: pluginCtx},
	}

	gateReq := httptest.NewRequest(http.MethodGet, "https://grafana.example/", nil)
	ctx := ctxkey.Set(context.Background(), &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  gateReq,
			Resp: web.NewResponseWriter(http.MethodGet, httptest.NewRecorder()),
		},
		SignedInUser: &user.SignedInUser{UserID: 7, Login: "victim"},
		IsSignedIn:   true,
	})

	handler, err := (&subResourceREST{builder: builder}).Connect(ctx, "azure-ds", nil, &resourceMockResponder{})
	require.NoError(t, err)
	return handler
}

// azureRouteClient is the datasource API plugin client. CallResource is the
// production middleware chain in front of Azure Monitor; other methods are unused.
type azureRouteClient struct {
	resourceMockClient
	next backend.Handler
}

func (c *azureRouteClient) CallResource(ctx context.Context, req *backend.CallResourceRequest, sender backend.CallResourceResponseSender) error {
	return c.next.CallResource(ctx, req, sender)
}

// azureCallResourceHandler forwards resource calls to the real Azure Monitor
// service and satisfies the middleware handler interface for the other methods.
type azureCallResourceHandler struct {
	svc *azuremonitor.Service
}

func (h azureCallResourceHandler) QueryData(context.Context, *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	return nil, nil
}

func (h azureCallResourceHandler) QueryChunkedData(context.Context, *backend.QueryChunkedDataRequest, backend.ChunkedDataWriter) error {
	return nil
}

func (h azureCallResourceHandler) CheckHealth(context.Context, *backend.CheckHealthRequest) (*backend.CheckHealthResult, error) {
	return nil, nil
}

func (h azureCallResourceHandler) CallResource(ctx context.Context, req *backend.CallResourceRequest, sender backend.CallResourceResponseSender) error {
	return h.svc.CallResource(ctx, req, sender)
}

func (h azureCallResourceHandler) CollectMetrics(context.Context, *backend.CollectMetricsRequest) (*backend.CollectMetricsResult, error) {
	return nil, nil
}

func (h azureCallResourceHandler) SubscribeStream(context.Context, *backend.SubscribeStreamRequest) (*backend.SubscribeStreamResponse, error) {
	return nil, nil
}

func (h azureCallResourceHandler) PublishStream(context.Context, *backend.PublishStreamRequest) (*backend.PublishStreamResponse, error) {
	return nil, nil
}

func (h azureCallResourceHandler) RunStream(context.Context, *backend.RunStreamRequest, *backend.StreamSender) error {
	return nil
}

func (h azureCallResourceHandler) ValidateAdmission(context.Context, *backend.AdmissionRequest) (*backend.ValidationResponse, error) {
	return nil, nil
}

func (h azureCallResourceHandler) MutateAdmission(context.Context, *backend.AdmissionRequest) (*backend.MutationResponse, error) {
	return nil, nil
}

func (h azureCallResourceHandler) ConvertObjects(context.Context, *backend.ConversionRequest) (*backend.ConversionResponse, error) {
	return nil, nil
}
