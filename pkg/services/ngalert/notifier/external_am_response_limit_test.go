package notifier

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/pluginproxy"
	"github.com/grafana/grafana/pkg/infra/tracing"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/web"
)

// maxExternalSyncResponseBytes is the largest external Alertmanager response
// the sync may copy into the Grafana process before refusing the rest. A body
// of exactly this size that is otherwise valid must still be accepted. A
// larger body must be rejected, and the bytes copied into the in-memory proxy
// response must stay within this limit plus one reverse-proxy copy chunk.
//
// The chunk matches net/http/httputil.ReverseProxy.copyBuffer's default
// buffer (32 KiB) so a limited reader that notices the cap on the next read
// still passes, while a fix that buffers the whole body does not.
const maxExternalSyncResponseBytes = 1 << 20

const reverseProxyCopyChunk = 32 << 10

const boundedAMConfig = "route:\n  receiver: bounded-sync-receiver\nreceivers:\n  - name: bounded-sync-receiver\n"

// proxyPathRegexp matches datasourceproxy.extractProxyPath. The sync client
// requests /api/datasources/proxy/uid/<uid>/<upstream path>; the datasource
// proxy strips that prefix before joining it to the datasource URL.
var proxyPathRegexp = regexp.MustCompile(`^\/api\/datasources\/proxy\/([\d]+|uid\/[\w-]+)\/?`)

// TestExternalAMSync_UpstreamResponseSizeLimit drives one multi-org
// Alertmanager sync tick through the real datasource reverse proxy and the
// real YAML parser. The upstream is an HTTP server the test controls, standing
// in for the Alertmanager datasource URL an organization admin configures.
func TestExternalAMSync_UpstreamResponseSizeLimit(t *testing.T) {
	t.Run("accepts a small config", func(t *testing.T) {
		body := []byte(mimirDocument(boundedAMConfig))
		cs, hits, written := runExternalSyncAgainstBody(t, body)
		require.Equal(t, 1, hits, "sync did not reach the upstream server")
		require.LessOrEqual(t, written, int64(len(body)))
		assertSavedBoundedConfig(t, cs)
	})

	t.Run("accepts a body at the limit", func(t *testing.T) {
		body := yamlPaddedTo(t, mimirDocument(boundedAMConfig), maxExternalSyncResponseBytes)
		cs, hits, written := runExternalSyncAgainstBody(t, body)
		require.Equal(t, 1, hits, "sync did not reach the upstream server")
		require.LessOrEqual(t, written, int64(maxExternalSyncResponseBytes+reverseProxyCopyChunk))
		assertSavedBoundedConfig(t, cs)
	})

	t.Run("rejects a body above the limit without retaining it", func(t *testing.T) {
		// The valid document is a prefix. A reader that silently stops at the
		// cap still sees a complete config, so acceptance means the cap was
		// not enforced. Padding is YAML comments after the document, so the
		// full body is also valid and is saved when it is parsed whole.
		body := yamlPaddedTo(t, mimirDocument(boundedAMConfig), maxExternalSyncResponseBytes+(1<<20))
		require.Greater(t, len(body), maxExternalSyncResponseBytes)
		cs, hits, written := runExternalSyncAgainstBody(t, body)
		require.Equal(t, 1, hits, "sync did not reach the upstream server")
		require.LessOrEqual(t, written, int64(maxExternalSyncResponseBytes+reverseProxyCopyChunk),
			"proxied response copied %d bytes into memory; limit is %d", written, maxExternalSyncResponseBytes)
		assertNoExtraConfigSaved(t, cs, 1)
	})
}

func assertSavedBoundedConfig(t *testing.T, cs *fakeConfigStore) {
	t.Helper()
	saved, err := cs.GetLatestAlertmanagerConfiguration(context.Background(), 1)
	require.NoError(t, err)
	cfg, err := Load([]byte(saved.AlertmanagerConfiguration))
	require.NoError(t, err)
	require.Len(t, cfg.ExtraConfigs, 1)
	require.Equal(t, "mimiruid", cfg.ExtraConfigs[0].Identifier)
	require.NotEmpty(t, cfg.ExtraConfigs[0].AlertmanagerConfig)
}

func mimirDocument(alertmanagerConfig string) string {
	var b strings.Builder
	b.WriteString("alertmanager_config: |\n")
	for _, line := range strings.Split(strings.TrimRight(alertmanagerConfig, "\n"), "\n") {
		b.WriteString("  ")
		b.WriteString(line)
		b.WriteString("\n")
	}
	b.WriteString("template_files: {}\n")
	return b.String()
}

// yamlPaddedTo appends YAML comments so the document stays valid and parses
// to the same value, and the encoded body is exactly size bytes.
func yamlPaddedTo(t *testing.T, doc string, size int) []byte {
	t.Helper()
	if !strings.HasSuffix(doc, "\n") {
		doc += "\n"
	}
	if len(doc) > size {
		t.Fatalf("document is %d bytes, larger than requested size %d", len(doc), size)
	}
	gap := size - len(doc)
	var b strings.Builder
	b.Grow(size)
	// Comment lines are 2 bytes ("#\n"). A 3-byte line ("# \n") covers an odd gap.
	if gap%2 == 1 {
		if gap < 3 {
			doc = "\n" + doc
			gap--
		} else {
			b.WriteString("# \n")
			gap -= 3
		}
	}
	for range gap / 2 {
		b.WriteString("#\n")
	}
	b.WriteString(doc)
	out := []byte(b.String())
	if len(out) != size {
		t.Fatalf("padded body is %d bytes, want %d", len(out), size)
	}
	return out
}

// runExternalSyncAgainstBody serves body from an HTTP server and runs one
// multi-org sync tick whose Alertmanager datasource points at that server.
// It returns the config store, how many times the server was hit, and how
// many body bytes the datasource proxy copied into the syncer's response.
func runExternalSyncAgainstBody(t *testing.T, body []byte) (*fakeConfigStore, int, int64) {
	t.Helper()

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, strings.NewReader(string(body)))
	}))
	t.Cleanup(srv.Close)

	const uid = "mimiruid"
	ds := makeMimirDS(uid, 1)
	ds.URL = srv.URL
	ds.Access = datasources.DS_ACCESS_PROXY
	ds.Name = "mimir"
	proxy := newLiveDatasourceProxy(t, ds)
	dsSvc := &dsfakes.FakeDataSourceService{DataSources: []*datasources.DataSource{ds}}

	adminCfg := newFakeConfigClient()
	adminCfg.setUID(1, uid)
	moa, cs := buildSyncTestMOA(t, adminCfg, dsSvc, true, "", []int64{1}, proxy)

	moa.SyncAlertmanagersForOrgs(context.Background(), []int64{1})
	return cs, int(requests.Load()), proxy.written.Load()
}

// liveDatasourceProxy runs DataSourceProxy.HandleRequest, the same reverse
// proxy the datasource proxy service calls, writing into the response buffer
// dsproxyclient installs. The round tripper is http.DefaultTransport.
// Production wraps that transport with datasource auth and egress checks;
// those do not bound or rewrite a 200 response body.
type liveDatasourceProxy struct {
	ds       *datasources.DataSource
	settings *pluginproxy.DataSourceProxySettings
	tracer   tracing.Tracer
	written  atomic.Int64
}

func newLiveDatasourceProxy(t *testing.T, ds *datasources.DataSource) *liveDatasourceProxy {
	t.Helper()
	return &liveDatasourceProxy{
		ds:       ds,
		settings: &pluginproxy.DataSourceProxySettings{},
		tracer:   tracing.InitializeTracerForTest(),
	}
}

func (p *liveDatasourceProxy) ProxyDatasourceRequestWithUID(c *contextmodel.ReqContext, dsUID string) {
	cw := &countingWriter{ResponseWriter: c.Resp, n: &p.written}
	c.Resp = web.NewResponseWriter(c.Req.Method, cw)

	loader, err := pluginproxy.NewDataSourceLoader(p.ds, &dsfakes.FakeDataSourceService{})
	if err != nil {
		c.JsonApiErr(http.StatusInternalServerError, "loader", err)
		return
	}
	px, err := pluginproxy.NewDataSourceProxy(
		loader,
		nil,
		pluginproxy.HTTPContext{Req: c.Req, Resp: c.Resp},
		proxyPathRegexp.ReplaceAllString(c.Req.URL.EscapedPath(), ""),
		p.settings,
		staticTransportProvider{},
		&oauthtoken.Service{},
		p.tracer,
		featuremgmt.WithFeatures(),
	)
	if err != nil {
		c.JsonApiErr(http.StatusBadRequest, "proxy", err)
		return
	}
	px.HandleRequest()
}

type countingWriter struct {
	http.ResponseWriter
	n *atomic.Int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.n.Add(int64(n))
	}
	return n, err
}

func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// staticTransportProvider satisfies httpclient.Provider with the default
// transport so the test does not depend on datasource TLS or auth middleware.
type staticTransportProvider struct{}

func (staticTransportProvider) New(...sdkhttpclient.Options) (*http.Client, error) {
	return &http.Client{Transport: http.DefaultTransport}, nil
}

func (staticTransportProvider) GetTransport(...sdkhttpclient.Options) (http.RoundTripper, error) {
	return http.DefaultTransport, nil
}

func (staticTransportProvider) GetTLSConfig(...sdkhttpclient.Options) (*tls.Config, error) {
	return nil, nil
}
