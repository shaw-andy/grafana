package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/grafana/dskit/services"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/metrics"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	instrumentationProbeMetric     = "grafana_instrumentation_metrics_exposure_probe"
	instrumentationBootMetric      = "grafana_frontend_boot_errors_total"
	instrumentationUserPlaceholder = "placeholder-user"
	instrumentationPassPlaceholder = "placeholder-pass"
)

// TestInstrumentationServerMetricsHonorMainServerAccessCheck covers the other
// listener that mounts promhttp on the configured HTTP port. The frontend-server
// module replaces this listener; every other module target uses it.
func TestInstrumentationServerMetricsHonorMainServerAccessCheck(t *testing.T) {
	t.Run("basic auth configured rejects missing credentials", func(t *testing.T) {
		base := startInstrumentationServer(t, true, instrumentationUserPlaceholder, instrumentationPassPlaceholder)
		resp, body := scrapeInstrumentation(t, base, nil)
		assertInstrumentationHidden(t, resp, body)
	})

	t.Run("basic auth configured rejects wrong credentials", func(t *testing.T) {
		base := startInstrumentationServer(t, true, instrumentationUserPlaceholder, instrumentationPassPlaceholder)
		resp, body := scrapeInstrumentation(t, base, func(r *http.Request) {
			r.SetBasicAuth(instrumentationUserPlaceholder, "placeholder-wrong")
		})
		assertInstrumentationHidden(t, resp, body)
	})

	t.Run("basic auth configured serves the gatherer that was authorized", func(t *testing.T) {
		base := startInstrumentationServer(t, true, instrumentationUserPlaceholder, instrumentationPassPlaceholder)
		resp, body := scrapeInstrumentation(t, base, func(r *http.Request) {
			r.SetBasicAuth(instrumentationUserPlaceholder, instrumentationPassPlaceholder)
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Contains(t, body, instrumentationProbeMetric)
		require.Contains(t, body, "\n"+instrumentationProbeMetric+" 1\n")
		require.Contains(t, body, instrumentationBootMetric)
	})

	t.Run("metrics endpoint disabled rejects scrape", func(t *testing.T) {
		base := startInstrumentationServer(t, false, "", "")
		resp, body := scrapeInstrumentation(t, base, nil)
		assertInstrumentationHidden(t, resp, body)
	})
}

func startInstrumentationServer(t *testing.T, enabled bool, user, pass string) string {
	t.Helper()

	reg := prometheus.NewRegistry()
	probe := prometheus.NewCounter(prometheus.CounterOpts{Name: instrumentationProbeMetric})
	require.NoError(t, reg.Register(probe))
	probe.Inc()

	cfg := setting.NewCfg()
	cfg.HTTPAddr = "127.0.0.1"
	cfg.HTTPPort = freeInstrumentationPort(t)
	cfg.MetricsEndpointEnabled = enabled
	cfg.MetricsEndpointBasicAuthUsername = user
	cfg.MetricsEndpointBasicAuthPassword = pass

	ms := ModuleServer{
		log:          log.New("test-logger"),
		cfg:          cfg,
		promGatherer: metrics.NewMultiRegistry(reg, prometheus.DefaultGatherer),
	}
	svc, err := ms.initInstrumentationServer()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, services.StartAndAwaitRunning(ctx, svc))
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = services.StopAndAwaitTerminated(stopCtx, svc)
	})

	base := "http://" + net.JoinHostPort(cfg.HTTPAddr, cfg.HTTPPort)
	waitForInstrumentation(t, base)
	return base
}

func waitForInstrumentation(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := http.Get(base + "/livez")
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
	t.Fatalf("instrumentation server did not accept connections: %v", last)
}

func scrapeInstrumentation(t *testing.T, base string, mutate func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/metrics", nil)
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

func assertInstrumentationHidden(t *testing.T, resp *http.Response, body string) {
	t.Helper()
	for _, name := range []string{instrumentationProbeMetric, instrumentationBootMetric} {
		if strings.Contains(body, name) {
			t.Fatalf("response disclosed %s (%d bytes, status %d)", name, len(body), resp.StatusCode)
		}
	}
	if resp.StatusCode == http.StatusOK {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "openmetrics") || strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("registry content-type %q returned with status %d (%d bytes)", ct, resp.StatusCode, len(body))
		}
	}
}

func freeInstrumentationPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return strconv.Itoa(port)
}
