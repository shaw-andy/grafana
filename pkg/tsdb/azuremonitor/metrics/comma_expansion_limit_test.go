package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/kinds/dataquery"
)

// maxAzureCallsPerExpansion matches the frontend comma-expansion tests and the
// cap already used for Grafana SQL resource discovery
// (azureMonitorSQLMaxResourcesPerQuery). One dashboard query must not start
// more upstream Azure calls than this, and batch calls must not run more than
// maxConcurrentAzureCalls at once.
const (
	maxAzureCallsPerExpansion = 20
	maxConcurrentAzureCalls   = 5
)

func resources(n int) []dataquery.AzureMonitorResource {
	out := make([]dataquery.AzureMonitorResource, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("vm-%d", i)
		out[i] = dataquery.AzureMonitorResource{
			Subscription:  strPtr("sub-123"),
			ResourceGroup: strPtr("rg"),
			ResourceName:  &name,
			Region:        strPtr("eastus"),
		}
	}
	return out
}

type callCounter struct {
	mu          sync.Mutex
	total       int
	inFlight    int
	maxInFlight int
	paths       []string
}

func (c *callCounter) handler(body string, release <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.total++
		c.paths = append(c.paths, r.URL.Path)
		c.inFlight++
		if c.inFlight > c.maxInFlight {
			c.maxInFlight = c.inFlight
		}
		c.mu.Unlock()

		if release != nil {
			<-release
		}

		c.mu.Lock()
		c.inFlight--
		c.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func (c *callCounter) snapshot() (total, maxInFlight int, paths []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total, c.maxInFlight, append([]string(nil), c.paths...)
}

func metricCalls(paths []string) int {
	n := 0
	for _, path := range paths {
		if strings.Contains(path, "metrics") {
			n++
		}
	}
	return n
}

func TestCustomNamespaceFanOutIsCapped(t *testing.T) {
	counter := &callCounter{}
	srv := httptest.NewServer(counter.handler(`{"value":[]}`, nil))
	t.Cleanup(srv.Close)

	ds := &AzureMonitorDatasource{Logger: log.NewNullLogger()}
	// More resources than the cap. Each non-batchable resource becomes its own metrics call.
	query := makeBatchQuery("A", "sub-123", "eastus", resources(maxAzureCallsPerExpansion+20))
	var model dataquery.AzureMonitorQuery
	require.NoError(t, json.Unmarshal(query.JSON, &model))
	custom := "custom/namespace"
	model.AzureMonitor.CustomNamespace = &custom
	raw, err := json.Marshal(model)
	require.NoError(t, err)
	query.JSON = raw

	_, err = ds.ExecuteTimeSeriesQuery(stubBatchFlag(t, true), []backend.DataQuery{query}, makeBatchDsInfo(srv), http.DefaultClient, srv.URL, false)

	_, _, paths := counter.snapshot()
	total := metricCalls(paths)
	require.Greaterf(t, total, 0, "expected Azure metrics calls, query err=%v", err)
	require.LessOrEqualf(t, total, maxAzureCallsPerExpansion, "issued %d metrics calls, query err=%v", total, err)
}

func TestMetricsBatchCallsAreCapped(t *testing.T) {
	counter := &callCounter{}
	release := make(chan struct{})
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(finish)
	srv := httptest.NewServer(counter.handler(`{"values":[]}`, release))
	t.Cleanup(srv.Close)

	ds := &AzureMonitorDatasource{Logger: log.NewNullLogger()}
	// One more batch than the call cap once requests are split at maxBatchSize.
	resourceCount := maxAzureCallsPerExpansion*maxBatchSize + 1
	query := makeBatchQuery("A", "sub-123", "eastus", resources(resourceCount))

	ctx := stubBatchFlag(t, true)
	done := make(chan error, 1)
	go func() {
		_, err := ds.ExecuteTimeSeriesQuery(ctx, []backend.DataQuery{query}, makeBatchDsInfo(srv), http.DefaultClient, srv.URL, false)
		done <- err
	}()

	// Hold requests open until more than the concurrency cap have started, or
	// until the implementation is not going to start another one.
	deadline := time.After(2 * time.Second)
	for {
		_, _, paths := counter.snapshot()
		if metricCalls(paths) > maxConcurrentAzureCalls {
			break
		}
		select {
		case <-deadline:
			goto released
		case <-time.After(5 * time.Millisecond):
		}
	}
released:
	finish()

	var err error
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for the metrics query")
	}

	_, maxInFlight, paths := counter.snapshot()
	total := metricCalls(paths)
	require.Greaterf(t, total, 0, "expected Azure batch calls, query err=%v", err)
	require.LessOrEqualf(t, maxInFlight, maxConcurrentAzureCalls, "peak in-flight batch calls was %d", maxInFlight)
	require.LessOrEqualf(t, total, maxAzureCallsPerExpansion, "issued %d batch calls, query err=%v", total, err)
}
