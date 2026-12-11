package azuremonitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/datasource"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

// maxHealthCheckErrorBodyBytes is the most a metrics, logs, or resource-graph
// health check may read from a non-success response. One extra byte is allowed
// so a limited reader can detect that the cap was exceeded. The default
// dataproxy response_limit is 0, which disables the HTTP client limit, so this
// cap has to be enforced by the health checks themselves.
const maxHealthCheckErrorBodyBytes = 64 * 1024

// maxHealthCheckErrorMessageBytes is how long the combined health result may
// be. A non-success body must not be copied into the returned message.
const maxHealthCheckErrorMessageBytes = 4096

const healthErrorBodySentinel = "AZURE_HEALTH_ERROR_BODY_PAST_CAP"

// TestCheckHealthErrorBodyIsBounded drives CheckHealth through customized-cloud
// routes and the real HTTP client. Each subtest answers one of the three
// health calls with a non-success body larger than the cap.
func TestCheckHealthErrorBodyIsBounded(t *testing.T) {
	t.Parallel()

	for _, endpoint := range []string{"metrics", "logs", "graph"} {
		t.Run(endpoint, func(t *testing.T) {
			t.Parallel()

			var counters sync.Map
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				kind := healthRequestKind(r.URL.Path)
				switch {
				case kind == "workspaces":
					writeWorkspaceList(t, w)
				case kind == endpoint:
					writeOversizedError(w)
				case kind == "metrics" || kind == "logs" || kind == "graph":
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"value":[{"subscriptionId":"sub-1"}]}`)
				default:
					http.Error(w, "unexpected health request", http.StatusInternalServerError)
				}
			}))
			t.Cleanup(server.Close)

			counting := httpclient.NamedMiddlewareFunc("test-count-health-body", func(_ httpclient.Options, next http.RoundTripper) http.RoundTripper {
				return httpclient.RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
					res, err := next.RoundTrip(req)
					if err != nil || res == nil || res.Body == nil {
						return res, err
					}
					counter := &atomic.Int64{}
					counters.Store(req.URL.Path, counter)
					res.Body = &countingReadCloser{ReadCloser: res.Body, n: counter}
					return res, nil
				})
			})
			middlewares := append([]httpclient.Middleware{counting}, httpclient.DefaultMiddlewares()...)
			provider := httpclient.NewProvider(httpclient.ProviderOptions{Middlewares: middlewares})

			settings := customizedCloudSettings(t, server.URL)
			factory := NewInstanceSettings(provider, map[string]azDatasourceExecutor{
				azureMonitor:       nil,
				azureLogAnalytics:  nil,
				azureResourceGraph: nil,
			}, log.DefaultLogger)
			svc := &Service{
				im:     datasource.NewInstanceManager(factory),
				logger: log.DefaultLogger,
			}

			res, err := svc.CheckHealth(context.Background(), &backend.CheckHealthRequest{
				PluginContext: backend.PluginContext{
					DataSourceInstanceSettings: &settings,
				},
				Headers: map[string]string{},
			})

			var read int64
			var sawEndpoint bool
			counters.Range(func(key, value any) bool {
				if healthRequestKind(key.(string)) != endpoint {
					return true
				}
				sawEndpoint = true
				read += value.(*atomic.Int64).Load()
				return true
			})
			require.Truef(t, sawEndpoint, "CheckHealth did not call the customized %s route; requests: %v", endpoint, requestPaths(&counters))
			require.LessOrEqualf(t, read, int64(maxHealthCheckErrorBodyBytes+1),
				"CheckHealth read %d bytes from the %s error body; cap is %d", read, endpoint, maxHealthCheckErrorBodyBytes)

			text := ""
			if err != nil {
				text += err.Error()
			}
			if res != nil {
				text += res.Message
				text += string(res.JSONDetails)
			}
			require.NotContains(t, text, healthErrorBodySentinel)
			require.LessOrEqualf(t, len(text), maxHealthCheckErrorMessageBytes,
				"health result is %d bytes; error bodies must not be copied into it", len(text))
		})
	}
}

func customizedCloudSettings(t *testing.T, routeURL string) backend.DataSourceInstanceSettings {
	t.Helper()
	route := map[string]any{"URL": routeURL}
	payload := map[string]any{
		"cloudName":      "customizedazuremonitor",
		"azureAuthType":  "clientsecret",
		"tenantId":       "tenant-placeholder",
		"clientId":       "client-placeholder",
		"subscriptionId": "sub-1",
		"customizedRoutes": map[string]any{
			types.RouteAzureMonitor:       route,
			types.RouteAzureLogAnalytics:  route,
			types.RouteAzureResourceGraph: route,
		},
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	return backend.DataSourceInstanceSettings{
		UID:                     "azure-health-body",
		Name:                    "azure-health-body",
		Type:                    "grafana-azure-monitor-datasource",
		JSONData:                raw,
		DecryptedSecureJSONData: map[string]string{"clientSecret": "placeholder-client-secret"},
	}
}

func healthRequestKind(path string) string {
	switch {
	case strings.Contains(path, "Microsoft.OperationalInsights/workspaces"):
		return "workspaces"
	case strings.Contains(path, "/v1/workspaces/"):
		return "logs"
	case strings.Contains(path, "Microsoft.ResourceGraph"):
		return "graph"
	case strings.Contains(path, "/subscriptions"):
		return "metrics"
	default:
		return "other"
	}
}

func writeWorkspaceList(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	body := struct {
		Value []types.LogAnalyticsWorkspaceResponse
	}{Value: []types.LogAnalyticsWorkspaceResponse{{
		Id:   "abcd-1234",
		Name: "test-workspace",
		Properties: types.LogAnalyticsWorkspaceProperties{
			CustomerId: "abcd-1234",
		},
	}}}
	raw, err := json.Marshal(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func writeOversizedError(w http.ResponseWriter) {
	// The sentinel sits after the cap and the single probe byte, so a limited
	// reader stops before it. io.ReadAll copies both into the health result.
	payload := append(bytesRepeat(maxHealthCheckErrorBodyBytes+1), []byte(healthErrorBodySentinel)...)
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write(payload)
}

func bytesRepeat(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = 'E'
	}
	return out
}

func requestPaths(counters *sync.Map) []string {
	var paths []string
	counters.Range(func(key, _ any) bool {
		paths = append(paths, key.(string))
		return true
	})
	return paths
}

type countingReadCloser struct {
	io.ReadCloser
	n *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}
