package pluginproxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"github.com/go-kit/log"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// TestDataSourceProxy_UnauthorizedUpstreamBodyStaysBounded checks that a
// datasource answering 401 cannot force the proxy to retain the response
// body. Every caller of HandleRequest shares this hook: the UID and legacy
// ID proxy routes, the datasource apiserver proxy, and alerting's datasource
// proxy client. The client is the one built from conf/defaults.ini, including
// its response-limit middleware.
func TestDataSourceProxy_UnauthorizedUpstreamBodyStaysBounded(t *testing.T) {
	const (
		smallBody = 1 << 20
		largeBody = 8 << 20
	)

	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: "../../..",
		Config:   "../../../conf/defaults.ini",
	}))

	provider := httpclientprovider.New(cfg, validations.ProvideURLValidator(), tracing.InitializeTracerForTest())

	// Loading defaults.ini attaches the process log handler. ConcreteLogger.New
	// ignores a replacement logger whose context is empty and keeps using the
	// root handler, so swap this logger's sink instead. The body string is
	// still allocated at the call site before the sink runs.
	logger.Swap(log.NewNopLogger())
	t.Cleanup(func() {
		_ = cfg.Load(setting.CommandLineArgs{
			HomePath: "../../..",
			Config:   "../../../conf/defaults.ini",
		})
	})

	// Warm the proxy, logger, and HTTP stack so the comparison below is the
	// body itself rather than one-time initialization.
	_, _ = proxyUnauthorizedBodyAlloc(t, provider, smallBody)
	smallAlloc, smallStatus := proxyUnauthorizedBodyAlloc(t, provider, smallBody)
	largeAlloc, largeStatus := proxyUnauthorizedBodyAlloc(t, provider, largeBody)

	t.Logf("401 body %d bytes: alloc=%d status=%d; 401 body %d bytes: alloc=%d status=%d",
		smallBody, smallAlloc, smallStatus, largeBody, largeAlloc, largeStatus)

	extraUpstream := uint64(largeBody - smallBody)
	var growth uint64
	if largeAlloc > smallAlloc {
		growth = largeAlloc - smallAlloc
	}

	// A bounded read keeps the same small buffer for both sizes. Retaining
	// the upstream body makes the larger response allocate about as many
	// extra bytes as it added to the body (and usually more, once the body
	// is copied into the log line).
	require.Less(t, growth, extraUpstream/2,
		"datasource proxy retained an unauthorized upstream body: %d additional bytes allocated for %d additional upstream bytes",
		growth, extraUpstream)
}

// proxyUnauthorizedBodyAlloc runs one proxied GET whose upstream answers 401
// with bodyBytes of generated content, and returns heap bytes allocated
// during HandleRequest plus the status written to the client.
func proxyUnauthorizedBodyAlloc(t *testing.T, provider httpclient.Provider, bodyBytes int) (uint64, int) {
	t.Helper()

	chunk := bytes.Repeat([]byte("x"), 32<<10)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusUnauthorized)
		remaining := bodyBytes
		for remaining > 0 {
			n := len(chunk)
			if n > remaining {
				n = remaining
			}
			written, err := w.Write(chunk[:n])
			if err != nil {
				return
			}
			remaining -= written
		}
	}))
	t.Cleanup(backend.Close)

	ds := &datasources.DataSource{
		UID:      "unbounded-auth",
		Name:     "unbounded-auth",
		Type:     datasources.DS_GRAPHITE,
		URL:      backend.URL,
		JsonData: simplejson.New(),
	}
	recorder := httptest.NewRecorder()
	reqCtx := &contextmodel.ReqContext{
		SignedInUser: &user.SignedInUser{OrgRole: org.RoleViewer, Login: "viewer"},
		Context: &web.Context{
			Req:  httptest.NewRequest(http.MethodGet, "/api/datasources/proxy/uid/unbounded-auth/render", nil),
			Resp: web.NewResponseWriter(http.MethodGet, recorder),
		},
	}

	proxy, err := setupDSProxyTest(t, reqCtx, ds, nil, "/render")
	require.NoError(t, err)
	proxy.clientProvider = provider

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	proxy.HandleRequest()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	status := 0
	if rw, ok := proxy.ctx.Resp.(web.ResponseWriter); ok {
		status = rw.Status()
	}
	return after.TotalAlloc - before.TotalAlloc, status
}
