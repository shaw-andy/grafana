package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/router"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
)

const stackNamespacePath = "/apis/not-a-group/v1/namespaces/stacks-12345/dashboards"

// recordedSink is an HTTP server the cloud router must not contact on behalf of
// an unauthenticated caller. The response body is a marker the caller must not receive.
type recordedSink struct {
	body string
	srv  *httptest.Server

	mu   sync.Mutex
	hits []string
}

func newRecordedSink(t *testing.T, body string) *recordedSink {
	t.Helper()
	sink := &recordedSink{body: body}
	sink.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read %s: %v", body, err)
		}
		sink.mu.Lock()
		sink.hits = append(sink.hits, r.Method+" "+r.URL.RequestURI()+" body="+string(payload))
		sink.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(sink.srv.Close)
	return sink
}

func (s *recordedSink) requireUntouched(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Empty(t, s.hits, "router contacted %s", s.srv.URL)
}

// cloudRouterHarness is the router module's instrumentation listener with
// single-tenant discovery configured. stackA is the first URL Grafana.com
// returns for the stack id; stackB is the URL returned if that lookup is
// repeated. Neither may be dialed, including when a check uses one result
// and the proxy uses another.
type cloudRouterHarness struct {
	entry     string
	stackA    *recordedSink
	stackB    *recordedSink
	discovery *recordedSink
	client    *http.Client
}

func newCloudRouterHarness(t *testing.T) *cloudRouterHarness {
	t.Helper()
	stackA := newRecordedSink(t, "stack-a-private-response")
	stackB := newRecordedSink(t, "stack-b-private-response")
	discovery := newRecordedSink(t, "discovery-private-response")

	var lookups atomic.Int32
	gcom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/instances/12345" {
			http.Error(w, "unexpected lookup", http.StatusNotFound)
			return
		}
		target := stackA.srv.URL
		if lookups.Add(1) > 1 {
			target = stackB.srv.URL
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":12345,"slug":"stack","name":"stack","url":"`+target+`"}`)
	}))
	t.Cleanup(gcom.Close)

	cfg := setting.NewCfg()
	cfg.Target = []string{"router"}
	cfg.GrafanaComAPIURL = gcom.URL + "/api"
	// Operator credential for the Grafana.com lookup. Placeholder only.
	cfg.GrafanaComSSOAPIToken = "placeholder-token"
	section, err := cfg.Raw.NewSection("cloud_router")
	require.NoError(t, err)
	_, err = section.NewKey("st_discovery_url", discovery.srv.URL)
	require.NoError(t, err)

	loader, err := router.ProvideRoutesLoader(cfg, router.PluginLoaderDependencies{})
	require.NoError(t, err)
	require.NotNil(t, loader)
	svc, err := router.ProvideService(cfg, featuremgmt.WithFeatures(), loader, prometheus.NewRegistry())
	require.NoError(t, err)

	instrumentation := &instrumentationService{
		cfg:            cfg,
		promGatherer:   prometheus.NewRegistry(),
		healthNotifier: NewHealthNotifier(),
	}
	httpSrv, mux := instrumentation.newInstrumentationServer()
	require.NoError(t, svc.RegisterTargetRoutes(mux, instrumentation.healthNotifier))
	require.Equal(t, http.Handler(mux), httpSrv.Handler)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = httpSrv.Close()
	})

	return &cloudRouterHarness{
		entry:     "http://" + ln.Addr().String(),
		stackA:    stackA,
		stackB:    stackB,
		discovery: discovery,
		client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (h *cloudRouterHarness) request(t *testing.T, method, path, body, authorization string) (int, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, h.entry+path, reader)
	require.NoError(t, err)
	req.Header.Set("X-Caller-Marker", "caller")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(payload)
}

func (h *cloudRouterHarness) requireNoProxy(t *testing.T, status int, body string) {
	t.Helper()
	h.stackA.requireUntouched(t)
	h.stackB.requireUntouched(t)
	h.discovery.requireUntouched(t)
	require.NotContains(t, body, h.stackA.body)
	require.NotContains(t, body, h.stackB.body)
	require.NotContains(t, body, h.discovery.body)
	// A proxied success is the exploit outcome. Other statuses are fine as long as no sink was contacted.
	if status == http.StatusOK {
		require.NotContains(t, body, "private-response")
	}
}

func TestUnauthenticatedCloudRouterDoesNotProxyStackLookup(t *testing.T) {
	for _, tc := range []struct {
		name          string
		method        string
		authorization string
		body          string
	}{
		{name: "get", method: http.MethodGet},
		{name: "post", method: http.MethodPost, body: `{"spec":"mutate"}`},
		{name: "untrusted authorization", method: http.MethodGet, authorization: "Bearer placeholder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCloudRouterHarness(t)
			status, body := h.request(t, tc.method, stackNamespacePath+"?limit=10", tc.body, tc.authorization)
			h.requireNoProxy(t, status, body)
		})
	}
}

func TestUnauthenticatedCloudRouterDoesNotProxyDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		path   string
	}{
		{name: "group version", method: http.MethodGet, path: "/apis/not-a-group/v1"},
		{name: "group", method: http.MethodGet, path: "/apis/not-a-group"},
		{name: "head group version", method: http.MethodHead, path: "/apis/not-a-group/v1"},
		{name: "openapi", method: http.MethodGet, path: "/openapi/v3/apis/not-a-group/v1"},
		{name: "head openapi", method: http.MethodHead, path: "/openapi/v3/apis/not-a-group/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCloudRouterHarness(t)
			status, body := h.request(t, tc.method, tc.path, "", "")
			h.requireNoProxy(t, status, body)
		})
	}
}
