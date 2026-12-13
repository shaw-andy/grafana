package loganalytics

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"
	sdkconfig "github.com/grafana/grafana-plugin-sdk-go/config"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/kinds/dataquery"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

// configuredAzureMonitorURL matches the public-cloud resourceManager address the
// datasource concatenates the query resource id onto.
const configuredAzureMonitorURL = "https://management.azure.com"

// correlationMustReturnBefore is how long the test waits for the query to give
// up on its own. It is not a product page limit: an unbounded loop against a
// server that answers immediately does not return in this window.
const correlationMustReturnBefore = time.Second

func TestAzureTraceCorrelationCompletesWhenNextLinkIsOmitted(t *testing.T) {
	var hits atomic.Int32
	azure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(AzureCorrelationAPIResponse{
			Properties: AzureCorrelationAPIResponseProperties{
				Resources: []string{"/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Insights/components/r1"},
			},
		}))
	}))
	t.Cleanup(azure.Close)

	for _, queryType := range []string{string(dataquery.AzureQueryTypeAzureTraces), string(dataquery.AzureQueryTypeTraceExemplar)} {
		t.Run(queryType, func(t *testing.T) {
			before := hits.Load()
			err := runTracesQuery(t, azure.Client(), azure.URL, "/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Insights/components/r1", queryType)
			require.NoError(t, err)
			require.Equal(t, int32(1), hits.Load()-before, "a response with no next page link must not be requested again")
		})
	}
}

func TestAzureTraceCorrelationStopsWhileNextLinkContinues(t *testing.T) {
	t.Run("azure traces", func(t *testing.T) {
		testCorrelationStopsWhileNextLinkContinues(t, string(dataquery.AzureQueryTypeAzureTraces))
	})
	t.Run("trace exemplar", func(t *testing.T) {
		testCorrelationStopsWhileNextLinkContinues(t, string(dataquery.AzureQueryTypeTraceExemplar))
	})
}

func testCorrelationStopsWhileNextLinkContinues(t *testing.T, queryType string) {
	t.Helper()

	cases := []struct {
		name         string
		sameHostLink bool
		nextLink     string
	}{
		{
			name:         "non-empty next page link",
			sameHostLink: true,
		},
		{
			name:     "empty next page link",
			nextLink: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var azure *httptest.Server
			azure = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				link := tc.nextLink
				if tc.sameHostLink {
					link = azure.URL + "/continued"
				}
				writeCorrelationPage(t, w, link)
			}))
			t.Cleanup(azure.Close)

			// The configured address is the cloud resource manager host. The test
			// server is that host for this case: responses that keep a next page
			// link must not pin the query open.
			err := runTracesQuery(t, azure.Client(), azure.URL, "/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Insights/components/r1", queryType)
			if errors.Is(err, errCorrelationStillRunning) {
				t.Fatalf("correlation still running after %s with %d responses that included a next page link", correlationMustReturnBefore, hits.Load())
			}
			require.NoError(t, err)
			require.GreaterOrEqual(t, hits.Load(), int32(1), "correlation request never reached the Azure Monitor host")

			settled := hits.Load()
			time.Sleep(200 * time.Millisecond)
			require.Equal(t, settled, hits.Load(), "correlation requests continued after the query returned")
		})
	}
}

func TestAzureTraceCorrelationDoesNotFollowNextLinkToAnotherHost(t *testing.T) {
	t.Run("azure traces", func(t *testing.T) {
		testCorrelationDoesNotFollowNextLinkToAnotherHost(t, string(dataquery.AzureQueryTypeAzureTraces))
	})
	t.Run("trace exemplar", func(t *testing.T) {
		testCorrelationDoesNotFollowNextLinkToAnotherHost(t, string(dataquery.AzureQueryTypeTraceExemplar))
	})
}

func testCorrelationDoesNotFollowNextLinkToAnotherHost(t *testing.T, queryType string) {
	t.Helper()

	var otherHits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		writeCorrelationPage(t, w, r.URL.String())
	}))
	t.Cleanup(other.Close)

	var azureHits atomic.Int32
	azure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		azureHits.Add(1)
		// A page link whose host is not the configured Azure Monitor host.
		writeCorrelationPage(t, w, other.URL+"/next")
	}))
	t.Cleanup(azure.Close)

	err := runTracesQuery(t, azure.Client(), azure.URL, "/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Insights/components/r1", queryType)
	if errors.Is(err, errCorrelationStillRunning) {
		t.Fatalf("correlation still running after %s; configured host responses=%d other host responses=%d", correlationMustReturnBefore, azureHits.Load(), otherHits.Load())
	}
	require.NoError(t, err)
	require.GreaterOrEqual(t, azureHits.Load(), int32(1))
	require.Zero(t, otherHits.Load(), "correlation followed a next page link onto a different host")

	settled := azureHits.Load()
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, settled, azureHits.Load(), "correlation requests continued after the query returned")
	require.Zero(t, otherHits.Load())
}

func TestAzureTraceCorrelationIgnoresResourceIDThatRetargetsHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	connections := &countingListener{Listener: ln}

	var attackerHits atomic.Int32
	attacker := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		writeCorrelationPage(t, w, attackerNextLink(r))
	}))
	attacker.Listener = connections
	attacker.StartTLS()
	t.Cleanup(attacker.Close)

	// Resource id is attacker-controlled query input. A leading '@' puts the
	// configured Azure host in the URL userinfo and this server in the host.
	resource := "@" + attacker.Listener.Addr().String()
	queryErr := runTracesQuery(t, attacker.Client(), configuredAzureMonitorURL, resource, string(dataquery.AzureQueryTypeAzureTraces))

	if errors.Is(queryErr, errCorrelationStillRunning) {
		t.Fatalf("correlation still running after %s; attacker connections=%d attacker responses=%d", correlationMustReturnBefore, connections.accepts.Load(), attackerHits.Load())
	}
	require.Zero(t, connections.accepts.Load(), "traces query opened a connection to %s via resource id %q (query result: %v)", attacker.Listener.Addr().String(), resource, queryErr)
	require.Zero(t, attackerHits.Load(), "traces query sent correlation requests to %s via resource id %q (query result: %v)", attacker.Listener.Addr().String(), resource, queryErr)
}

func attackerNextLink(r *http.Request) string {
	link := *r.URL
	link.Path = "/next"
	link.RawQuery = ""
	return link.String()
}

func writeCorrelationPage(t *testing.T, w http.ResponseWriter, nextLink string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	link := nextLink
	payload := AzureCorrelationAPIResponse{
		Properties: AzureCorrelationAPIResponseProperties{
			Resources: []string{"/subscriptions/test-sub/resourceGroups/test-rg/providers/Microsoft.Insights/components/r1"},
			NextLink:  &link,
		},
	}
	require.NoError(t, json.NewEncoder(w).Encode(payload))
}

var errCorrelationStillRunning = errors.New("traces correlation still running")

func runTracesQuery(t *testing.T, client *http.Client, azureMonitorURL, resource, queryType string) error {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = sdkconfig.WithGrafanaConfig(ctx, sdkconfig.NewGrafanaCfg(map[string]string{
		"GF_INSTANCE_FEATURE_TOGGLES_ENABLE": "azureMonitorPrometheusExemplars",
	}))

	body, err := json.Marshal(map[string]any{
		"queryType": queryType,
		"azureTraces": map[string]any{
			"resources":    []string{resource},
			"operationId":  "operation-1",
			"resultFormat": "table",
			"traceTypes":   []string{"trace"},
		},
	})
	require.NoError(t, err)

	ds := AzureLogAnalyticsDatasource{Logger: log.NewNullLogger()}
	dsInfo := types.DatasourceInfo{
		Services: map[string]types.DatasourceService{
			"Azure Monitor": {
				URL:        azureMonitorURL,
				HTTPClient: client,
				Logger:     log.NewNullLogger(),
			},
		},
		Settings: types.AzureMonitorSettings{SubscriptionId: "test-sub"},
		Routes: map[string]types.AzRoute{
			"Azure Portal": {URL: "https://portal.azure.com"},
		},
	}
	query := backend.DataQuery{
		RefID:     "A",
		QueryType: queryType,
		TimeRange: backend.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now()},
		JSON:      body,
	}

	done := make(chan error, 1)
	go func() {
		_, queryErr := ds.buildQuery(ctx, query, dsInfo, false)
		done <- queryErr
	}()

	select {
	case queryErr := <-done:
		if ctx.Err() != nil {
			return errCorrelationStillRunning
		}
		return queryErr
	case <-time.After(correlationMustReturnBefore):
		return errCorrelationStillRunning
	}
}

// countingListener records accepted connections, including attempts that never
// produce an HTTP request the handler observes.
type countingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return conn, err
}
