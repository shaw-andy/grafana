package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/dashvalidator/pkg/cache"
	"github.com/grafana/grafana/apps/dashvalidator/pkg/validator"
	"github.com/grafana/grafana/apps/dashvalidator/pkg/validator/prometheus"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourcesfake "github.com/grafana/grafana/pkg/services/datasources/fakes"
)

// hostileMetricCount matches the cache test: a list this size must not be read
// in full or kept in the metrics cache for the cache lifetime.
const hostileMetricCount = 60000

func TestHandleCheck_OversizedPrometheusMetricListIsNotRetained(t *testing.T) {
	t.Setenv("GF_DATAPROXY_RESPONSE_LIMIT", "")

	upstream := newLabelValuesUpstream(t, hostileMetricCount)
	metricsCache, handler := newCheckHandler(t, upstream.URL)

	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		OrgRole: identity.RoleEditor,
		UserID:  1,
		OrgID:   1,
		Permissions: map[int64]map[string][]string{
			1: {
				datasources.ActionRead:  {"datasources:uid:promds"},
				datasources.ActionQuery: {"datasources:uid:promds"},
			},
		},
	})

	recorder := httptest.NewRecorder()
	err := handler(ctx, recorder, checkRequestFor(t, "promds"))
	require.NoError(t, err)

	require.Equal(t, 1, upstream.Requests(), "check route did not fetch Prometheus label values")
	if upstream.MaxWritten() >= upstream.FullSize() {
		t.Errorf("check route read the entire Prometheus label-values body (%d bytes) into the Grafana process", upstream.FullSize())
	}

	// Cache hit: a retained list must not be the full upstream list or its set copy.
	// A miss refetches through the same provider and must also stop short of the body.
	names, namesErr := metricsCache.GetMetrics(context.Background(), 1, datasources.DS_PROMETHEUS, "promds", upstream.URL, newDefaultLimitedClient(t))
	set, setErr := metricsCache.GetMetricsSet(context.Background(), 1, datasources.DS_PROMETHEUS, "promds", upstream.URL, newDefaultLimitedClient(t))
	if namesErr == nil && len(names) >= hostileMetricCount {
		t.Errorf("metrics cache slice kept all %d upstream names", len(names))
	}
	if setErr == nil && len(set) >= hostileMetricCount {
		t.Errorf("metrics cache set kept all %d upstream names", len(set))
	}
	if upstream.Requests() != 1 && upstream.MaxWritten() >= upstream.FullSize() {
		t.Errorf("follow-up cache read consumed the entire upstream body")
	}
}

func newCheckHandler(t *testing.T, datasourceURL string) (*cache.MetricsCache, func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error) {
	t.Helper()

	metricsCache := cache.NewMetricsCache()
	metricsCache.RegisterProvider(datasources.DS_PROMETHEUS, prometheus.NewPrometheusProvider(cache.DefaultMetricsCacheTTL))
	validators := map[string]validator.DatasourceValidator{
		datasources.DS_PROMETHEUS: prometheus.NewValidator(metricsCache),
	}

	dsSvc := &datasourcesfake.FakeDataSourceService{
		DataSources: []*datasources.DataSource{{
			ID:    1,
			OrgID: 1,
			UID:   "promds",
			Name:  "Prometheus",
			Type:  datasources.DS_PROMETHEUS,
			URL:   datasourceURL,
		}},
	}

	// Same provider the data proxy uses: default response limit is 0 (unlimited).
	provider := httpclient.NewProvider()

	handler := handleCheckRoute(
		logging.DefaultLogger,
		dsSvc,
		provider,
		validators,
		acimpl.ProvideAccessControl(nil),
	)
	return metricsCache, handler
}

func checkRequestFor(t *testing.T, uid string) *app.CustomRouteRequest {
	t.Helper()
	body := checkRequest{
		DashboardJSON: map[string]interface{}{
			"title": "Imported",
			"panels": []interface{}{
				map[string]interface{}{
					"id":    1,
					"title": "Up",
					"targets": []interface{}{
						map[string]interface{}{
							"refId": "A",
							"expr":  "up",
							"datasource": map[string]interface{}{
								"type": "prometheus",
								"uid":  uid,
							},
						},
					},
				},
			},
		},
		DatasourceMappings: []datasourceMapping{{
			UID:  uid,
			Type: datasources.DS_PROMETHEUS,
		}},
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)

	// "default" is org 1. "org-1" is rejected by the namespace parser.
	return &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: "default"},
		Path:               "check",
		Method:             "POST",
		Headers:            http.Header{"Content-Type": []string{"application/json"}},
		Body:               io.NopCloser(bytes.NewReader(raw)),
	}
}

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
		if err := write(`"` + fmt.Sprintf("metric_%040d", i) + `"`); err != nil {
			return total, err
		}
	}
	err := write(`]}`)
	return total, err
}
