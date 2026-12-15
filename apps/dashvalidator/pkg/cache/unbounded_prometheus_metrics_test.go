package cache_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/dashvalidator/pkg/cache"
	"github.com/grafana/grafana/apps/dashvalidator/pkg/validator/prometheus"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/services/datasources"
)

// hostileMetricCount is large enough that holding the whole list, and a second
// copy of it, is the exhaustion the compatibility check must refuse.
// A correct fix stops before this list is materialized; the exact cap may be lower.
const hostileMetricCount = 60000

func TestMetricsCache_DoesNotRetainUnboundedPrometheusLabelList(t *testing.T) {
	// Shipped dataproxy response_limit is 0, which disables response limiting.
	t.Setenv("GF_DATAPROXY_RESPONSE_LIMIT", "")

	upstream := newLabelValuesUpstream(t, hostileMetricCount)
	client := newDefaultLimitedClient(t)

	metricsCache := cache.NewMetricsCache()
	metricsCache.RegisterProvider(datasources.DS_PROMETHEUS, prometheus.NewPrometheusProvider(cache.DefaultMetricsCacheTTL))

	ctx := context.Background()
	const orgID int64 = 1
	const uid = "promds"

	set, setErr := metricsCache.GetMetricsSet(ctx, orgID, datasources.DS_PROMETHEUS, uid, upstream.URL, client)
	names, namesErr := metricsCache.GetMetrics(ctx, orgID, datasources.DS_PROMETHEUS, uid, upstream.URL, client)

	require.GreaterOrEqual(t, upstream.Requests(), 1, "label-values endpoint was not requested")
	if upstream.MaxWritten() >= upstream.FullSize() {
		t.Errorf("compatibility check read the entire Prometheus label-values body (%d bytes)", upstream.FullSize())
	}
	if setErr == nil && len(set) >= hostileMetricCount {
		t.Errorf("cached metric set retained all %d upstream names", len(set))
	}
	if namesErr == nil && len(names) >= hostileMetricCount {
		t.Errorf("cached metric slice retained all %d upstream names", len(names))
	}
}

func TestMetricsCache_SmallPrometheusLabelListStillCached(t *testing.T) {
	t.Setenv("GF_DATAPROXY_RESPONSE_LIMIT", "")

	const n = 3
	upstream := newLabelValuesUpstream(t, n)
	client := newDefaultLimitedClient(t)

	metricsCache := cache.NewMetricsCache()
	metricsCache.RegisterProvider(datasources.DS_PROMETHEUS, prometheus.NewPrometheusProvider(cache.DefaultMetricsCacheTTL))

	set, err := metricsCache.GetMetricsSet(context.Background(), 1, datasources.DS_PROMETHEUS, "promds", upstream.URL, client)
	require.NoError(t, err)
	require.Len(t, set, n)
	require.Equal(t, upstream.FullSize(), upstream.MaxWritten())
}

// newDefaultLimitedClient matches the client the check handler builds from the
// datasource transport: Grafana's provider applies ResponseLimitMiddleware, and
// the default limit of 0 leaves the body unlimited.
func newDefaultLimitedClient(t *testing.T) *http.Client {
	t.Helper()
	provider := httpclient.NewProvider()
	transport, err := provider.GetTransport()
	require.NoError(t, err)
	return &http.Client{Transport: transport}
}

type labelValuesUpstream struct {
	URL string

	mu         sync.Mutex
	requests   int
	maxWritten int
	fullSize   int
}

func (u *labelValuesUpstream) Requests() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.requests
}

func (u *labelValuesUpstream) MaxWritten() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.maxWritten
}

func (u *labelValuesUpstream) FullSize() int { return u.fullSize }

func newLabelValuesUpstream(t *testing.T, names int) *labelValuesUpstream {
	t.Helper()

	full, err := writeLabelValues(io.Discard, names)
	require.NoError(t, err)

	up := &labelValuesUpstream{fullSize: full}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "api/v1/label/__name__/values") {
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		n, _ := writeLabelValues(w, names)
		up.mu.Lock()
		up.requests++
		if n > up.maxWritten {
			up.maxWritten = n
		}
		up.mu.Unlock()
	}))
	t.Cleanup(server.Close)
	up.URL = server.URL
	return up
}

func writeLabelValues(w io.Writer, n int) (int, error) {
	total := 0
	write := func(s string) error {
		k, err := io.WriteString(w, s)
		total += k
		return err
	}
	if err := write(`{"status":"success","data":[`); err != nil {
		return total, err
	}
	for i := 0; i < n; i++ {
		if i > 0 {
			if err := write(","); err != nil {
				return total, err
			}
		}
		if err := write(`"` + metricName(i) + `"`); err != nil {
			return total, err
		}
	}
	err := write(`]}`)
	return total, err
}

func metricName(i int) string {
	return fmt.Sprintf("metric_%040d", i)
}
