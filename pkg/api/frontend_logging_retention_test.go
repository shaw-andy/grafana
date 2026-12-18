package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-kit/log/level"

	"github.com/grafana/grafana/pkg/api/frontendlogging"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// TestFrontendLogEndpointDoesNotRetainEveryFilename drives the shipping path:
// CSRF (skipped when the login cookie is absent), then the frontend log
// middleware mounted ahead of authentication, with the rate limit from
// defaults.ini. One request carries every frame, so the per-request limiter
// does not bound how many filenames are kept.
func TestFrontendLogEndpointDoesNotRetainEveryFilename(t *testing.T) {
	// The handler logs the whole stack. Drop those lines so the test measures
	// the source-map cache rather than a log buffer.
	orig := frontendLogger.GetLogger()
	frontendLogger.Swap(level.NewFilter(log.NewNopLogger(), level.AllowError()))
	t.Cleanup(func() { frontendLogger.Swap(orig) })

	// A login cookie puts the request through the CSRF origin check. No cookie skips it.
	if status := postFrontendLog(t, 1, 8, true).status; status != http.StatusForbidden {
		t.Fatalf("CSRF status = %d, want %d when a login cookie is sent with a foreign Origin", status, http.StatusForbidden)
	}

	small := postFrontendLog(t, 100, 2048, false)
	large := postFrontendLog(t, 2000, 2048, false)

	t.Logf("small status=%d growth=%d; large status=%d growth=%d", small.status, small.growth, large.status, large.growth)

	// A cap, or a rejection of the body, stays flat between these sizes.
	// Keeping every filename grows with the batch.
	const headroom = 1 << 20
	if large.growth > small.growth*4+headroom {
		t.Fatalf("POST /log-grafana-javascript-agent without a login cookie retained %d extra heap bytes for 2000 filenames after %d bytes for 100 filenames (statuses %d, %d); the source-map cache keeps every frame filename",
			large.growth, small.growth, large.status, small.status)
	}
}

type logPostResult struct {
	growth int64
	status int
}

func postFrontendLog(t *testing.T, frames, width int, withCookie bool) logPostResult {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.LoginCookieName = "grafana_session"
	// Shipped defaults once an administrator enables the feature.
	cfg.GrafanaJavascriptAgent.Enabled = true
	cfg.GrafanaJavascriptAgent.EndpointRPS = 3
	cfg.GrafanaJavascriptAgent.EndpointBurst = 15
	cfg.StaticRootPath = t.TempDir()

	hs := &HTTPServer{
		log:                       log.NewNopLogger(),
		Cfg:                       cfg,
		pluginStaticRouteResolver: &fakePluginStaticRouteResolver{},
		Csrf:                      csrf.ProvideCSRFFilter(cfg),
	}

	m := web.New()
	// Same order as HTTPServer.addMiddlewaresAndStaticRoutes: CSRF, then the
	// log endpoint, and only afterwards a handler that requires a session.
	m.UseMiddleware(hs.Csrf.Middleware())
	m.Use(hs.frontendLogEndpoints())
	m.NotFound(func(ctx *web.Context) {
		ctx.Resp.WriteHeader(http.StatusUnauthorized)
	})

	before := heapAlloc()
	status := serveFrontendLog(t, m, frames, width, withCookie)
	after := heapAlloc()
	// The server closure owns the source-map cache. Keep it reachable until the
	// heap read above has run, or the collector drops the evidence first.
	runtime.KeepAlive(m)
	runtime.KeepAlive(hs)

	growth := int64(after) - int64(before)
	if growth < 0 {
		growth = 0
	}
	return logPostResult{growth: growth, status: status}
}

// serveFrontendLog builds the JSON inside the call so those buffers can be
// collected before the caller samples the heap. Only the source-map cache
// should remain reachable, via the server.
func serveFrontendLog(t *testing.T, m *web.Mux, frames, width int, withCookie bool) int {
	t.Helper()

	pad := strings.Repeat("b", width)
	event := frontendlogging.FrontendGrafanaJavascriptAgentEvent{
		Exceptions: []frontendlogging.Exception{{
			Type:      "Error",
			Value:     "boom",
			Timestamp: time.Date(2020, 10, 22, 6, 29, 29, 0, time.UTC),
			Stacktrace: &frontendlogging.Stacktrace{
				Frames: make([]frontendlogging.Frame, frames),
			},
		}},
	}
	for i := range event.Exceptions[0].Stacktrace.Frames {
		event.Exceptions[0].Stacktrace.Frames[i] = frontendlogging.Frame{
			Filename: "https://browser.example/stack/" + strconv.Itoa(i) + "/" + pad,
			Function: "fn",
			Lineno:   1,
			Colno:    1,
		}
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal log event: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/log-grafana-javascript-agent", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if withCookie {
		req.AddCookie(&http.Cookie{Name: "grafana_session", Value: "present"})
		req.Header.Set("Origin", "https://evil.example")
	}
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	return rec.Code
}

func heapAlloc() uint64 {
	debug.FreeOSMemory()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}
