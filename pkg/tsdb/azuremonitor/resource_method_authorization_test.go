package azuremonitor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-azure-sdk-go/v2/azcredentials"
	"github.com/grafana/grafana-azure-sdk-go/v2/azhttpclient"
	"github.com/grafana/grafana-azure-sdk-go/v2/azsettings"
	"github.com/grafana/grafana-azure-sdk-go/v2/aztokenprovider"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

// datasourceToken is an obvious placeholder. The Azure auth middleware replaces
// the caller's Authorization header with a bearer token from the data source
// credential before the request is sent.
const datasourceToken = "placeholder"

type capturedUpstreamRequest struct {
	method       string
	path         string
	rawQuery     string
	body         string
	authAttached bool
}

type upstream struct {
	server *httptest.Server
	mu     sync.Mutex
	hits   []capturedUpstreamRequest
}

func (u *upstream) reset() {
	u.mu.Lock()
	u.hits = nil
	u.mu.Unlock()
}

func (u *upstream) all() []capturedUpstreamRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]capturedUpstreamRequest, len(u.hits))
	copy(out, u.hits)
	return out
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		header := r.Header.Get("Authorization")
		token := strings.TrimPrefix(header, "Bearer ")
		u.mu.Lock()
		u.hits = append(u.hits, capturedUpstreamRequest{
			method:       r.Method,
			path:         r.URL.Path,
			rawQuery:     r.URL.RawQuery,
			body:         string(body),
			authAttached: token != "" && token != header,
		})
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tables":[]}`))
	}))
	t.Cleanup(u.server.Close)
	return u
}

// datasourceHTTPClient builds the same Azure-authenticated client the resource
// proxy stores on the data source. Token retrieval returns a placeholder so
// the test does not contact Azure; the auth middleware still attaches that
// bearer token on every method before the request is forwarded.
func datasourceHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	settings := &azsettings.AzureSettings{}
	authOpts := azhttpclient.NewAuthOptions(settings)
	authOpts.Scopes([]string{"https://management.azure.com/.default"})
	authOpts.AllowUserIdentity()
	authOpts.AddRateLimitSession(true)
	authOpts.AddTokenProvider(azcredentials.AzureAuthClientSecret, func(*azsettings.AzureSettings, azcredentials.AzureCredentials) (aztokenprovider.AzureTokenProvider, error) {
		return staticTokenProvider{}, nil
	})
	clientOpts := httpclient.Options{}
	azhttpclient.AddAzureAuthentication(&clientOpts, authOpts, &azcredentials.AzureClientSecretCredentials{
		ClientSecret: datasourceToken,
	})
	client, err := httpclient.NewProvider().New(clientOpts)
	require.NoError(t, err)
	return client
}

type staticTokenProvider struct{}

func (staticTokenProvider) GetAccessToken(context.Context, []string) (string, error) {
	return datasourceToken, nil
}

type resourceProxyFixture struct {
	service      *Service
	monitor      *upstream
	logAnalytics *upstream
	graph        *upstream
}

func newResourceProxyFixture(t *testing.T) *resourceProxyFixture {
	t.Helper()
	monitor := newUpstream(t)
	logs := newUpstream(t)
	graph := newUpstream(t)
	client := datasourceHTTPClient(t)
	svc := ProvideService(httpclient.NewProvider())
	svc.im = &fakeInstance{
		services: map[string]types.DatasourceService{
			azureMonitor:       {URL: monitor.server.URL, HTTPClient: client},
			azureLogAnalytics:  {URL: logs.server.URL, HTTPClient: client},
			azureResourceGraph: {URL: graph.server.URL, HTTPClient: client},
		},
	}
	return &resourceProxyFixture{service: svc, monitor: monitor, logAnalytics: logs, graph: graph}
}

func (f *resourceProxyFixture) reset() {
	f.monitor.reset()
	f.logAnalytics.reset()
	f.graph.reset()
}

func (f *resourceProxyFixture) allHits() []capturedUpstreamRequest {
	hits := append([]capturedUpstreamRequest{}, f.monitor.all()...)
	hits = append(hits, f.logAnalytics.all()...)
	return append(hits, f.graph.all()...)
}

type responseCapture struct {
	status int
	body   []byte
}

func (c *responseCapture) Send(resp *backend.CallResourceResponse) error {
	if resp == nil {
		return nil
	}
	if resp.Status != 0 {
		c.status = resp.Status
	}
	c.body = append(c.body, resp.Body...)
	return nil
}

func (f *resourceProxyFixture) call(t *testing.T, method, resourcePath, rawQuery string, body []byte) *responseCapture {
	t.Helper()
	f.reset()
	url := resourcePath
	if rawQuery != "" {
		url += "?" + rawQuery
	}
	sender := &responseCapture{}
	err := f.service.CallResource(context.Background(), &backend.CallResourceRequest{
		PluginContext: backend.PluginContext{
			OrgID:    1,
			PluginID: "grafana-azure-monitor-datasource",
			User:     &backend.User{Login: "viewer", Role: "Viewer"},
			DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{
				UID: "azure-ds",
			},
		},
		Path:   resourcePath,
		Method: method,
		URL:    url,
		Body:   body,
	}, sender)
	require.NoError(t, err)
	return sender
}

func TestCallResourceDoesNotForwardMutatingMethods(t *testing.T) {
	f := newResourceProxyFixture(t)
	body := []byte(`{"tags":{"env":"test"}}`)

	cases := []struct {
		name   string
		method string
		path   string
	}{
		{"azure monitor delete", http.MethodDelete, "azuremonitor/subscriptions/sub/resourceGroups/rg"},
		{"azure monitor put", http.MethodPut, "azuremonitor/subscriptions/sub/resourceGroups/rg"},
		{"azure monitor patch", http.MethodPatch, "azuremonitor/subscriptions/sub/resourceGroups/rg"},
		{"azure monitor post", http.MethodPost, "azuremonitor/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm/restart"},
		{"log analytics delete", http.MethodDelete, "loganalytics/v1/workspaces/ws/query"},
		{"log analytics put", http.MethodPut, "loganalytics/v1/workspaces/ws/savedSearches/search"},
		{"log analytics patch", http.MethodPatch, "loganalytics/v1/workspaces/ws/savedSearches/search"},
		{"log analytics metadata delete", http.MethodDelete, "loganalytics/v1/workspaces/ws/metadata"},
		{"log analytics metadata put", http.MethodPut, "loganalytics/v1/workspaces/ws/metadata"},
		{"log analytics metadata patch", http.MethodPatch, "loganalytics/v1/workspaces/ws/metadata"},
		{"resource graph delete", http.MethodDelete, "resourcegraph/providers/Microsoft.ResourceGraph/resources"},
		{"resource graph put", http.MethodPut, "resourcegraph/providers/Microsoft.ResourceGraph/resources"},
		{"resource graph patch", http.MethodPatch, "resourcegraph/providers/Microsoft.ResourceGraph/resources"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.call(t, tc.method, tc.path, "api-version=2021-04-01", body)
			hits := f.allHits()
			require.Empty(t, hits, "mutating %s %s was forwarded to the data source Azure host", tc.method, tc.path)
		})
	}
}

func TestCallResourceForwardsPluginReadAndQueryMethods(t *testing.T) {
	f := newResourceProxyFixture(t)

	t.Run("azure monitor get", func(t *testing.T) {
		const rawQuery = "api-version=2019-03-01"
		f.call(t, http.MethodGet, "azuremonitor/subscriptions/sub/resourceGroups", rawQuery, nil)
		hits := f.monitor.all()
		require.Len(t, hits, 1)
		require.Empty(t, f.logAnalytics.all())
		require.Empty(t, f.graph.all())
		require.Equal(t, http.MethodGet, hits[0].method)
		require.Equal(t, "/subscriptions/sub/resourceGroups", hits[0].path)
		require.Equal(t, rawQuery, hits[0].rawQuery)
		require.True(t, hits[0].authAttached)
	})

	t.Run("log analytics metadata get", func(t *testing.T) {
		f.call(t, http.MethodGet, "loganalytics/v1/workspaces/ws/metadata", "", nil)
		hits := f.logAnalytics.all()
		require.Len(t, hits, 1)
		require.Empty(t, f.monitor.all())
		require.Empty(t, f.graph.all())
		require.Equal(t, http.MethodGet, hits[0].method)
		require.Contains(t, hits[0].path, "/metadata")
		require.True(t, hits[0].authAttached)
	})

	t.Run("log analytics query post", func(t *testing.T) {
		body := []byte(`{"query":"AzureActivity | take 1"}`)
		f.call(t, http.MethodPost, "loganalytics/v1/workspaces/ws/query", "api-version=2021-05-19", body)
		hits := f.logAnalytics.all()
		require.Len(t, hits, 1)
		require.Empty(t, f.monitor.all())
		require.Empty(t, f.graph.all())
		require.Equal(t, http.MethodPost, hits[0].method)
		require.Equal(t, "/v1/workspaces/ws/query", hits[0].path)
		require.Equal(t, string(body), hits[0].body)
		require.True(t, hits[0].authAttached)
	})

	t.Run("resource graph query post", func(t *testing.T) {
		body := []byte(`{"query":"Resources | limit 1"}`)
		const rawQuery = "api-version=2021-03-01"
		f.call(t, http.MethodPost, "resourcegraph/providers/Microsoft.ResourceGraph/resources", rawQuery, body)
		hits := f.graph.all()
		require.Len(t, hits, 1)
		require.Empty(t, f.monitor.all())
		require.Empty(t, f.logAnalytics.all())
		require.Equal(t, http.MethodPost, hits[0].method)
		require.Equal(t, "/providers/Microsoft.ResourceGraph/resources", hits[0].path)
		require.Equal(t, rawQuery, hits[0].rawQuery)
		require.Equal(t, string(body), hits[0].body)
		require.True(t, hits[0].authAttached)
	})
}
