package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/grafana/grafana/pkg/api/pluginproxy"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ngalert/rulesync"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/secrets/kvstore"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
)

// maxAcceptedRulerResponseBytes is the most external ruler sync may read from
// one proxied ruler response. conf/defaults.ini sets dataproxy.response_limit
// to 0, which disables the HTTP client's response-limit middleware.
const maxAcceptedRulerResponseBytes = 1 << 20

// maxRulerFetchWait is the longest a ruler fetch may block when the datasource
// JSON timeout is longer. The extra second is scheduling slack around a 5s
// worker deadline.
const maxRulerFetchWait = 6 * time.Second

func TestExternalRulerSync_ProxiedResponseLimits(t *testing.T) {
	svc, provider := newRulerLimitFixture(t)

	t.Run("small ruler config is fetched", func(t *testing.T) {
		body := []byte("ns:\n- name: g\n  rules:\n  - alert: A\n    expr: up\n")
		cfg, _, err := fetchRuler(t, svc, provider, rulerHandler(body), 0)
		require.NoError(t, err)
		require.Len(t, cfg["ns"], 1)
		require.Equal(t, "A", cfg["ns"][0].Rules[0].Alert)
	})

	t.Run("oversized body is rejected before it is fully read", func(t *testing.T) {
		body := largeRulerYAML(maxAcceptedRulerResponseBytes + 512*1024)
		var sent atomic.Int64
		_, _, err := fetchRuler(t, svc, provider, chunkHandler(body, &sent), 0)
		require.Greater(t, sent.Load(), int64(32*1024), "the worker never started reading the ruler body")
		require.LessOrEqual(t, sent.Load(), int64(maxAcceptedRulerResponseBytes+128*1024))
		require.Error(t, err)
	})

	t.Run("yaml aliases are rejected", func(t *testing.T) {
		body := aliasRulerYAML(300)
		var expanded rulesync.RulerConfig
		require.NoError(t, yaml.Unmarshal(body, &expanded), "the shipped YAML decoder expands this document; the worker must not")
		require.GreaterOrEqual(t, rulerRuleCount(expanded), 300)

		_, _, err := fetchRuler(t, svc, provider, rulerHandler(body), 0)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "returned HTTP")
	})

	t.Run("excessive nesting is rejected", func(t *testing.T) {
		_, _, err := fetchRuler(t, svc, provider, rulerHandler([]byte(nestedYAML(100))), 0)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "returned HTTP")
		require.Contains(t, strings.ToLower(err.Error()), "depth")
	})

	t.Run("datasource timeout does not keep a header stall open", func(t *testing.T) {
		assertRulerFetchBounded(t, svc, provider, func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
	})

	t.Run("datasource timeout does not keep a body stall open", func(t *testing.T) {
		assertRulerFetchBounded(t, svc, provider, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "{")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
		})
	})
}

func assertRulerFetchBounded(t *testing.T, svc *Service, provider httpclient.Provider, stall http.HandlerFunc) {
	t.Helper()

	accepted := make(chan struct{})
	var once atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if once.CompareAndSwap(false, true) {
			close(accepted)
		}
		stall(w, r)
	})

	srv := httptest.NewServer(handler)
	// CloseClientConnections first. Server.Close waits for handlers, and a
	// handler blocked on the request context will not return until the client
	// gives up, which is the datasource timeout this test is measuring.
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, _, err := fetchRulerURL(t, svc, provider, srv.URL, 120)
		done <- err
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("ruler sync never contacted the datasource")
	}

	select {
	case err := <-done:
		require.Error(t, err)
		require.Less(t, time.Since(start), maxRulerFetchWait)
	case <-time.After(maxRulerFetchWait):
		t.Fatal("ruler sync was still blocked after the worker deadline; the datasource json timeout must not extend this fetch")
	}
}

func fetchRuler(t *testing.T, svc *Service, provider httpclient.Provider, handler http.Handler, timeoutSeconds int) (rulesync.RulerConfig, uint64, error) {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return fetchRulerURL(t, svc, provider, srv.URL, timeoutSeconds)
}

func fetchRulerURL(t *testing.T, svc *Service, provider httpclient.Provider, rawURL string, timeoutSeconds int) (rulesync.RulerConfig, uint64, error) {
	t.Helper()

	ds := rulerDatasource(rawURL, timeoutSeconds)
	require.NoError(t, rulesync.IsRulerCandidate(ds))

	proxy := &rulerLiveProxy{ds: ds, svc: svc, provider: provider, tracer: tracing.NewNoopTracerService(), features: featuremgmt.WithFeatures()}
	return rulesync.NewRulerFetcher(proxy, log.NewNopLogger()).Fetch(context.Background(), ds)
}

func rulerDatasource(rawURL string, timeoutSeconds int) *datasources.DataSource {
	return &datasources.DataSource{
		ID:    1,
		UID:   "rulerds1",
		OrgID: 1,
		Name:  "ruler",
		Type:  datasources.DS_PROMETHEUS,
		URL:   rawURL,
		JsonData: simplejson.NewFromAny(map[string]any{
			"prometheusType": "Mimir",
			"timeout":        timeoutSeconds,
		}),
	}
}

// rulerLiveProxy is the datasource proxy the sync worker calls. It runs
// DataSourceProxy.HandleRequest, which is what ProxyDatasourceRequestWithUID
// reaches after the datasource lookup.
type rulerLiveProxy struct {
	ds       *datasources.DataSource
	svc      *Service
	provider httpclient.Provider
	tracer   tracing.Tracer
	features featuremgmt.FeatureToggles
}

func (p *rulerLiveProxy) ProxyDatasourceRequestWithUID(c *contextmodel.ReqContext, dsUID string) {
	if dsUID != p.ds.UID {
		c.JsonApiErr(http.StatusBadRequest, "unexpected datasource uid", nil)
		return
	}
	loader, err := pluginproxy.NewDataSourceLoader(p.ds, p.svc)
	if err != nil {
		c.JsonApiErr(http.StatusInternalServerError, "datasource loader", err)
		return
	}
	prefix := "/api/datasources/proxy/uid/" + p.ds.UID + "/"
	proxyPath := strings.TrimPrefix(c.Req.URL.EscapedPath(), prefix)
	var oauth oauthtoken.OAuthTokenService
	proxy, err := pluginproxy.NewDataSourceProxy(
		loader,
		nil,
		pluginproxy.HTTPContext{Req: c.Req, Resp: c.Resp},
		proxyPath,
		pluginproxy.NewDataSourceProxySettings(p.svc.cfg),
		p.provider,
		oauth,
		p.tracer,
		p.features,
	)
	if err != nil {
		c.JsonApiErr(http.StatusBadGateway, "datasource proxy", err)
		return
	}
	proxy.HandleRequest()
}

func newRulerLimitFixture(t *testing.T) (*Service, httpclient.Provider) {
	t.Helper()
	cfg := &setting.Cfg{
		DataProxyTimeout:               30,
		DataProxyDialTimeout:           10,
		DataProxyKeepAlive:             30,
		DataProxyTLSHandshakeTimeout:   10,
		DataProxyExpectContinueTimeout: 1,
		DataProxyMaxIdleConns:          100,
		DataProxyIdleConnTimeout:       90,
		DataProxyUserAgent:             "Grafana/test",
		ResponseLimit:                  0,
	}
	svc := &Service{
		SecretsStore: kvstore.NewFakeSecretsKVStore(),
		cfg:          cfg,
		logger:       log.New("test.datasources"),
		ptc:          proxyTransportCache{cache: map[int64]cachedRoundTripper{}},
	}
	provider := httpclientprovider.New(cfg, validations.ProvideURLValidator(), tracing.NewNoopTracerService())
	return svc, provider
}

func rulerHandler(body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func chunkHandler(body []byte, sent *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		const chunk = 32 * 1024
		for off := 0; off < len(body); off += chunk {
			end := off + chunk
			if end > len(body) {
				end = len(body)
			}
			n, err := w.Write(body[off:end])
			sent.Add(int64(n))
			if err != nil {
				return
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	})
}

func largeRulerYAML(minBytes int) []byte {
	var b strings.Builder
	b.Grow(minBytes + 64)
	b.WriteString("ns:\n- name: g\n  rules:\n")
	const rule = "  - alert: A\n    expr: up\n"
	for b.Len() < minBytes {
		b.WriteString(rule)
	}
	return []byte(b.String())
}

func aliasRulerYAML(copies int) []byte {
	var b strings.Builder
	b.WriteString("ns:\n- name: g\n  rules:\n  - &rule\n    alert: A\n    expr: up\n")
	for i := 1; i < copies; i++ {
		b.WriteString("  - *rule\n")
	}
	return []byte(b.String())
}

func nestedYAML(depth int) string {
	s := "1"
	for i := 0; i < depth; i++ {
		s = "{a: " + s + "}"
	}
	return s
}

func rulerRuleCount(cfg rulesync.RulerConfig) int {
	n := 0
	for _, groups := range cfg {
		for _, group := range groups {
			n += len(group.Rules)
		}
	}
	return n
}
