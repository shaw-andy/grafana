package frontend

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/metrics"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/hooks"
	"github.com/grafana/grafana/pkg/services/licensing"
	"github.com/grafana/grafana/pkg/setting"
)

// Names the frontend /metrics response must not reveal unless the same metrics
// access settings the main server uses have accepted the request.
const (
	frontendBootErrorMetric = "grafana_frontend_boot_errors_total"
	frontendDurationMetric  = "grafana_http_request_duration_seconds"
	frontendSizeMetric      = "grafana_http_response_size_bytes"
	frontendInFlightMetric  = "grafana_http_request_in_flight"
	frontendProbeMetric     = "grafana_frontend_metrics_exposure_probe"

	// Obvious placeholders. These are not credentials.
	metricsUserPlaceholder = "placeholder-user"
	metricsPassPlaceholder = "placeholder-pass"
)

// TestFrontendServerMetricsAreNotServedWithoutMainServerAccessCheck requests the
// listener ProvideFrontendService starts for the frontend-server module. The
// assertions are the access check pkg/api/http_server.go metricsEndpoint applies
// to GET /metrics, plus the requirement that an unset basic-auth pair does not
// leave the registry on this UI port.
func TestFrontendServerMetricsAreNotServedWithoutMainServerAccessCheck(t *testing.T) {
	t.Run("basic auth configured rejects missing credentials", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, nil)
		assertRegistryHidden(t, resp, body)
	})

	t.Run("basic auth configured rejects wrong credentials", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, func(r *http.Request) {
			r.SetBasicAuth(metricsUserPlaceholder, "placeholder-wrong")
		})
		assertRegistryHidden(t, resp, body)
	})

	t.Run("basic auth configured rejects session cookie", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "grafana_session", Value: "placeholder-session"})
		})
		assertRegistryHidden(t, resp, body)
	})

	t.Run("basic auth configured rejects filtered scrape", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetricsPath(t, base, "/metrics?name[]="+frontendBootErrorMetric+"&name[]="+frontendProbeMetric, nil)
		assertRegistryHidden(t, resp, body)
	})

	t.Run("basic auth configured rejects HEAD", func(t *testing.T) {
		base, handler := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)

		// http.Server drops the HEAD body. Content-Type is still the promhttp
		// negotiation result when the registry handler runs.
		t.Run("listener", func(t *testing.T) {
			resp, body := requestMetrics(t, base, http.MethodHead, "/metrics", nil)
			assertRegistryHidden(t, resp, body)
		})

		// web.Mux registers GET and HEAD on the same handlers, so the handler
		// ListenAndServe dispatches still writes the registry for HEAD.
		t.Run("handler", func(t *testing.T) {
			req := httptest.NewRequest(http.MethodHead, "/metrics", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assertRegistryHidden(t, rec.Result(), rec.Body.String())
		})
	})

	t.Run("basic auth configured serves the gatherer that was authorized", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, func(r *http.Request) {
			r.SetBasicAuth(metricsUserPlaceholder, metricsPassPlaceholder)
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assertRegistryVisible(t, body)
	})

	t.Run("metrics endpoint disabled rejects scrape", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, false, "", ""))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, nil)
		assertRegistryHidden(t, resp, body)
	})

	t.Run("metrics endpoint disabled rejects scrape even with basic auth configured", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, false, metricsUserPlaceholder, metricsPassPlaceholder))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, func(r *http.Request) {
			r.SetBasicAuth(metricsUserPlaceholder, metricsPassPlaceholder)
		})
		assertRegistryHidden(t, resp, body)
	})

	t.Run("basic auth unset does not serve the registry on the ui port", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, "", ""))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, nil)
		assertRegistryHidden(t, resp, body)
	})

	t.Run("partial basic auth does not serve the registry on the ui port", func(t *testing.T) {
		base, _ := startFrontendServer(t, metricsCfg(t, true, metricsUserPlaceholder, ""))
		primeFrontendMetrics(t, base, nil)
		resp, body := getMetrics(t, base, func(r *http.Request) {
			r.SetBasicAuth(metricsUserPlaceholder, metricsPassPlaceholder)
		})
		assertRegistryHidden(t, resp, body)
	})
}

func metricsCfg(t *testing.T, enabled bool, user, pass string) *setting.Cfg {
	t.Helper()
	return &setting.Cfg{
		Raw:                              ini.Empty(),
		StaticRootPath:                   setupTestWebAssets(t),
		BuildVersion:                     "10.3.0",
		Env:                              setting.Dev,
		MetricsEndpointEnabled:           enabled,
		MetricsEndpointBasicAuthUsername: user,
		MetricsEndpointBasicAuthPassword: pass,
		ClassicHTTPHistogramEnabled:      true,
	}
}

func startFrontendServer(t *testing.T, cfg *setting.Cfg) (string, http.Handler) {
	t.Helper()

	reg := prometheus.NewRegistry()
	probe := prometheus.NewCounter(prometheus.CounterOpts{Name: frontendProbeMetric})
	require.NoError(t, reg.Register(probe))
	probe.Inc()

	// Same combination ProvideGatherer uses: the process default registry
	// (promauto boot-error counter) plus the registerer RequestMetrics writes to.
	gatherer := metrics.NewMultiRegistry(reg, prometheus.DefaultGatherer)

	svc, err := ProvideFrontendService(
		cfg,
		featuremgmt.WithFeatures(),
		gatherer,
		reg,
		&licensing.OSSLicensingService{},
		hooks.ProvideService(),
	)
	require.NoError(t, err)

	cfg.HTTPPort = freeTCPPort(t)
	require.NoError(t, svc.start(context.Background()))
	t.Cleanup(func() {
		_ = svc.stop(nil)
	})

	base := "http://127.0.0.1:" + cfg.HTTPPort
	waitForFrontend(t, base)
	return base, svc.httpServ.Handler
}

func primeFrontendMetrics(t *testing.T, base string, mutate func(*http.Request)) {
	t.Helper()
	resp, body := getPath(t, base, "/-/health", mutate)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	resp, body = getPath(t, base, "/-/fe-boot-error", mutate)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
}

func getMetrics(t *testing.T, base string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	return getMetricsPath(t, base, "/metrics", mutate)
}

func getMetricsPath(t *testing.T, base, path string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	return requestMetrics(t, base, http.MethodGet, path, mutate)
}

func getPath(t *testing.T, base, path string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	return requestMetrics(t, base, http.MethodGet, path, mutate)
}

func requestMetrics(t *testing.T, base, method, path string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, base+path, nil)
	require.NoError(t, err)
	if mutate != nil {
		mutate(req)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, string(body)
}

func assertRegistryHidden(t *testing.T, resp *http.Response, body string) {
	t.Helper()
	for _, name := range []string{
		frontendBootErrorMetric,
		frontendDurationMetric,
		frontendSizeMetric,
		frontendInFlightMetric,
		frontendProbeMetric,
	} {
		if strings.Contains(body, name) {
			t.Fatalf("GET/HEAD response disclosed %s (%d bytes, status %d)", name, len(body), resp.StatusCode)
		}
	}
	if resp.StatusCode == http.StatusOK {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "openmetrics") || strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("registry content-type %q returned with status %d (%d bytes)", ct, resp.StatusCode, len(body))
		}
	}
}

func assertRegistryVisible(t *testing.T, body string) {
	t.Helper()
	for _, name := range []string{
		frontendBootErrorMetric,
		frontendDurationMetric,
		frontendSizeMetric,
		frontendInFlightMetric,
		frontendProbeMetric,
	} {
		require.Contains(t, body, name)
	}
	require.Contains(t, body, "\n"+frontendProbeMetric+" 1\n")
}

func freeTCPPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return strconv.Itoa(port)
}

func waitForFrontend(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/-/health")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		last = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("frontend server did not accept connections: %v", last)
}
