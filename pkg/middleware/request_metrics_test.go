package middleware

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/middleware/requestmeta"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// allowedMethodLabels is the only set of method label values the HTTP
// histograms may expose. Anything else, including a token an unauthenticated
// client invents, has to collapse into other.
var allowedMethodLabels = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodPost:    {},
	http.MethodPut:     {},
	http.MethodPatch:   {},
	http.MethodDelete:  {},
	http.MethodHead:    {},
	http.MethodOptions: {},
	"other":            {},
}

func TestRequestMetricsMethodLabelIsBounded(t *testing.T) {
	// Same registration order as HTTPServer.addMiddlewaresAndStaticRoutes and
	// frontendService.addMiddlewares: RequestMetrics is global middleware, so
	// the router's not-found chain still runs it for a method that matches no
	// route. The handler answers without credentials.
	reg := prometheus.NewPedanticRegistry()
	cfg := &setting.Cfg{ClassicHTTPHistogramEnabled: true}
	m := web.New()
	m.Use(requestmeta.SetupRequestMetadata())
	m.Use(RequestMetrics(featuremgmt.WithFeatures(), cfg, reg))
	m.Get("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	client := srv.Client()

	require.Equal(t, http.StatusOK, doMethod(t, client, http.MethodGet, srv.URL+"/api/health"))
	require.Equal(t, http.StatusOK, doMethod(t, client, http.MethodHead, srv.URL+"/api/health"))

	// Allowlisted methods with no matching route still fall through to not-found.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		require.Equal(t, http.StatusNotFound, doMethod(t, client, method, srv.URL+"/no-such-route"), method)
	}

	// Tokens that are valid HTTP methods and match no route. Each one is a
	// distinct label value while the raw method is recorded.
	const attackerMethods = 25
	for i := 0; i < attackerMethods; i++ {
		method := fmt.Sprintf("M%06d", i)
		status := doMethod(t, client, method, srv.URL+"/no-such-route")
		require.Equalf(t, http.StatusNotFound, status, "method %s was refused before the handler", method)
	}
	require.Equal(t, http.StatusNotFound, doMethod(t, client, "get", srv.URL+"/no-such-route"))
	require.Equal(t, http.StatusNotFound, doMethod(t, client, http.MethodTrace, srv.URL+"/no-such-route"))

	for _, name := range []string{
		"grafana_http_request_duration_seconds",
		"grafana_http_response_size_bytes",
	} {
		t.Run(name, func(t *testing.T) {
			got := methodLabelValues(t, reg, name)
			require.NotEmpty(t, got, "histogram %s recorded no series", name)

			var unexpected []string
			for method := range got {
				if _, ok := allowedMethodLabels[method]; !ok {
					unexpected = append(unexpected, method)
				}
			}
			require.Emptyf(t, unexpected, "histogram %s kept raw request methods as label values: %v (full set %v)", name, unexpected, keys(got))

			_, hasOther := got["other"]
			require.Truef(t, hasOther, "histogram %s did not collapse unknown methods into the single other bucket (full set %v)", name, keys(got))

			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions} {
				_, ok := got[method]
				require.Truef(t, ok, "histogram %s dropped allowlisted method %s (full set %v)", name, method, keys(got))
			}

			require.LessOrEqualf(t, len(got), len(allowedMethodLabels),
				"histogram %s method cardinality %d is not capped by the allowlist (full set %v)", name, len(got), keys(got))
		})
	}
}

func doMethod(t *testing.T, client *http.Client, method, url string) int {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	return resp.StatusCode
}

func methodLabelValues(t *testing.T, g prometheus.Gatherer, name string) map[string]struct{} {
	t.Helper()
	families, err := g.Gather()
	require.NoError(t, err)

	got := map[string]struct{}{}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			method, ok := labelValue(metric, "method")
			require.Truef(t, ok, "series in %s is missing the method label", name)
			got[method] = struct{}{}
		}
	}
	return got
}

func labelValue(metric *dto.Metric, name string) (string, bool) {
	for _, label := range metric.GetLabel() {
		if label.GetName() == name {
			return label.GetValue(), true
		}
	}
	return "", false
}

func keys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	return out
}
