package notifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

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
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ngalert/dsproxyclient"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
)

// maxAcceptedAMResponseBytes matches the ruler sync cap. Both workers buffer the
// proxied body in dsproxyclient and yaml-unmarshal it, and the default
// dataproxy response_limit of 0 does not stop either one.
const maxAcceptedAMResponseBytes = 1 << 20

func TestExternalAMSync_ProxiedResponseLimits(t *testing.T) {
	t.Run("small alertmanager config is fetched", func(t *testing.T) {
		body := []byte("alertmanager_config: \"route:\\n  receiver: r\\n\"\ntemplate_files: {}\n")
		cfg, _, err := fetchAM(t, amHandler(body))
		require.NoError(t, err)
		require.NotEmpty(t, cfg.AlertmanagerConfig)
	})

	t.Run("oversized body is rejected before it is fully read", func(t *testing.T) {
		body := largeAMYAML(maxAcceptedAMResponseBytes + 512*1024)
		var sent atomic.Int64
		_, _, err := fetchAM(t, amChunkHandler(body, &sent))
		require.Greater(t, sent.Load(), int64(32*1024), "the worker never started reading the alertmanager body")
		require.LessOrEqual(t, sent.Load(), int64(maxAcceptedAMResponseBytes+128*1024))
		require.Error(t, err)
	})

	t.Run("yaml aliases are rejected", func(t *testing.T) {
		body := []byte("snippet: &snippet \"route:\\n  receiver: r\\n\"\nalertmanager_config: *snippet\ntemplate_files:\n  a: *snippet\n")
		var expanded mimirConfigResponse
		require.NoError(t, yaml.Unmarshal(body, &expanded), "the shipped YAML decoder expands this document; the worker must not")
		require.NotEmpty(t, expanded.AlertmanagerConfig)

		_, _, err := fetchAM(t, amHandler(body))
		require.Error(t, err)
		require.NotContains(t, err.Error(), "unexpected HTTP")
	})

	t.Run("excessive nesting is rejected", func(t *testing.T) {
		_, _, err := fetchAM(t, amHandler([]byte(amNestedYAML(100))))
		require.Error(t, err)
		require.NotContains(t, err.Error(), "unexpected HTTP")
		require.Contains(t, strings.ToLower(err.Error()), "depth")
	})
}

func fetchAM(t *testing.T, handler http.Handler) (*mimirConfigResponse, uint64, error) {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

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
	ds := &datasources.DataSource{
		ID:       1,
		UID:      "amds1",
		OrgID:    1,
		Name:     "am",
		Type:     datasources.DS_PROMETHEUS,
		URL:      srv.URL,
		JsonData: simplejson.NewFromAny(map[string]any{"prometheusType": "Mimir"}),
	}
	proxy := &amLiveProxy{
		ds:       ds,
		svc:      &dsfakes.FakeDataSourceService{},
		provider: httpclientprovider.New(cfg, validations.ProvideURLValidator(), tracing.NewNoopTracerService()),
		settings: pluginproxy.NewDataSourceProxySettings(cfg),
		tracer:   tracing.NewNoopTracerService(),
		features: featuremgmt.WithFeatures(),
	}
	syncer := &ExternalAMSyncer{
		dsProxyClient: dsproxyclient.New(proxy, log.NewNopLogger(), "/api/v1/alerts", "grafana_external_am_sync", ""),
		logger:        log.NewNopLogger(),
	}
	return syncer.fetchMimirConfig(context.Background(), ds)
}

type amLiveProxy struct {
	ds       *datasources.DataSource
	svc      datasources.DataSourceService
	provider httpclient.Provider
	settings *pluginproxy.DataSourceProxySettings
	tracer   tracing.Tracer
	features featuremgmt.FeatureToggles
}

func (p *amLiveProxy) ProxyDatasourceRequestWithUID(c *contextmodel.ReqContext, dsUID string) {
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
		loader, nil, pluginproxy.HTTPContext{Req: c.Req, Resp: c.Resp}, proxyPath,
		p.settings, p.provider, oauth, p.tracer, p.features,
	)
	if err != nil {
		c.JsonApiErr(http.StatusBadGateway, "datasource proxy", err)
		return
	}
	proxy.HandleRequest()
}

func amHandler(body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func amChunkHandler(body []byte, sent *atomic.Int64) http.Handler {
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

func largeAMYAML(minBytes int) []byte {
	var b strings.Builder
	b.Grow(minBytes + 64)
	b.WriteString("alertmanager_config: \"route:\\n  receiver: r\\n\"\ntemplate_files:\n  big: |\n")
	line := strings.Repeat("x", 200)
	for b.Len() < minBytes {
		b.WriteString("    ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func amNestedYAML(depth int) string {
	s := "1"
	for i := 0; i < depth; i++ {
		s = "{a: " + s + "}"
	}
	return s
}
