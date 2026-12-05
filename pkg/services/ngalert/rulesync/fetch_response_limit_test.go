package rulesync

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
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/web"
)

// maxExternalSyncResponseBytes matches the cap enforced for external
// Alertmanager sync. Ruler sync reads the upstream body through the same
// datasource-proxy client and yaml.Unmarshal, so it has the same limit.
const maxExternalSyncResponseBytes = 1 << 20

const reverseProxyCopyChunk = 32 << 10

const rulerDocument = "ns1:\n  - name: group1\n    rules:\n      - alert: A\n        expr: up == 0\n"

var proxyPathRegexp = regexp.MustCompile(`^\/api\/datasources\/proxy\/([\d]+|uid\/[\w-]+)\/?`)

// TestRulerFetch_UpstreamResponseSizeLimit is the ruler-sync copy of the
// external Alertmanager response cap. ExternalRulerSyncer.SyncOrg calls
// RulerFetcher.Fetch, which is what this drives, through the real datasource
// reverse proxy.
func TestRulerFetch_UpstreamResponseSizeLimit(t *testing.T) {
	ctx := context.Background()

	t.Run("accepts a small config", func(t *testing.T) {
		body := []byte(rulerDocument)
		got, hits, written := fetchRulerBody(t, ctx, body)
		require.Equal(t, 1, hits, "fetch did not reach the upstream server")
		require.LessOrEqual(t, written, int64(len(body)))
		require.Len(t, got["ns1"], 1)
		require.Equal(t, "A", got["ns1"][0].Rules[0].Alert)
	})

	t.Run("accepts a body at the limit", func(t *testing.T) {
		body := yamlPaddedTo(t, rulerDocument, maxExternalSyncResponseBytes)
		got, hits, written := fetchRulerBody(t, ctx, body)
		require.Equal(t, 1, hits, "fetch did not reach the upstream server")
		require.LessOrEqual(t, written, int64(maxExternalSyncResponseBytes+reverseProxyCopyChunk))
		require.Equal(t, "A", got["ns1"][0].Rules[0].Alert)
	})

	t.Run("rejects a body above the limit without retaining it", func(t *testing.T) {
		// Valid document first, then comments. Truncating at the cap still
		// yields a complete config, so a successful parse means the cap was
		// not enforced. The full body is valid YAML as well.
		body := yamlPaddedTo(t, rulerDocument, maxExternalSyncResponseBytes+(1<<20))
		require.Greater(t, len(body), maxExternalSyncResponseBytes)
		_, hits, written, err := fetchRulerBodyErr(t, ctx, body)
		require.Equal(t, 1, hits, "fetch did not reach the upstream server")
		require.LessOrEqual(t, written, int64(maxExternalSyncResponseBytes+reverseProxyCopyChunk),
			"proxied response copied %d bytes into memory; limit is %d", written, maxExternalSyncResponseBytes)
		require.Error(t, err)
	})
}

func fetchRulerBody(t *testing.T, ctx context.Context, body []byte) (RulerConfig, int, int64) {
	t.Helper()
	got, hits, written, err := fetchRulerBodyErr(t, ctx, body)
	require.NoError(t, err)
	return got, hits, written
}

func fetchRulerBodyErr(t *testing.T, ctx context.Context, body []byte) (RulerConfig, int, int64, error) {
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

	jd := simplejson.New()
	jd.Set("prometheusType", "Mimir")
	ds := &datasources.DataSource{
		UID:      "ruleruid1",
		OrgID:    1,
		Name:     "mimir",
		Type:     datasources.DS_PROMETHEUS,
		Access:   datasources.DS_ACCESS_PROXY,
		URL:      srv.URL,
		JsonData: jd,
	}
	proxy := newLiveDatasourceProxy(t, ds)
	got, _, err := NewRulerFetcher(proxy, log.NewNopLogger()).Fetch(ctx, ds)
	return got, int(requests.Load()), proxy.written.Load(), err
}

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

type liveDatasourceProxy struct {
	ds      *datasources.DataSource
	tracer  tracing.Tracer
	written atomic.Int64
}

func newLiveDatasourceProxy(t *testing.T, ds *datasources.DataSource) *liveDatasourceProxy {
	t.Helper()
	return &liveDatasourceProxy{ds: ds, tracer: tracing.InitializeTracerForTest()}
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
		&pluginproxy.DataSourceProxySettings{},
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
