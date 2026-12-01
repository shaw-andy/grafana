package datasource

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"k8s.io/apimachinery/pkg/runtime"
	kjson "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	sdkgrpc "github.com/grafana/grafana-plugin-sdk-go/backend/grpcplugin"
	"github.com/grafana/grafana-plugin-sdk-go/config"
	"github.com/grafana/grafana-plugin-sdk-go/genproto/pluginv2"
	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/backendplugin"
	grafanagrpc "github.com/grafana/grafana/pkg/plugins/backendplugin/grpcplugin"
	"github.com/grafana/grafana/pkg/plugins/log"
	pluginclient "github.com/grafana/grafana/pkg/plugins/manager/client"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
)

// backendDialError is the text a plugin returns when the query backend cannot
// be reached. It is not a credential. The query API must keep it in server
// logs and return only the public plugin sentence.
const backendDialError = "dial tcp 10.0.0.8:5432: connect: connection refused"

func TestQuerySubresourceHidesPluginFailureDetails(t *testing.T) {
	publicMessage := plugins.ErrPluginRequestFailureErrorBase.Errorf("hidden").Public().Message

	t.Run("downstream grpc failure", func(t *testing.T) {
		body := postQuery(t, backend.DownstreamError(fmt.Errorf("%s", backendDialError)), false)
		assertPublicQueryResult(t, body, publicMessage)
	})

	t.Run("unmarked grpc failure", func(t *testing.T) {
		body := postQuery(t, fmt.Errorf("%s", backendDialError), false)
		assertPublicQueryResult(t, body, publicMessage)
	})

	t.Run("chunked downstream grpc failure", func(t *testing.T) {
		body := postQuery(t, backend.DownstreamError(fmt.Errorf("%s", backendDialError)), true)
		assertInternalDetailsHidden(t, body, publicMessage)
		// A query-result body must keep the downstream flag. A status body is
		// acceptable only when its message is the public sentence.
		var payload struct {
			Results map[string]struct {
				Error       string `json:"error"`
				ErrorSource string `json:"errorSource"`
			} `json:"results"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &payload))
		if payload.Results != nil {
			require.Equal(t, publicMessage, payload.Results["A"].Error)
			require.Equal(t, string(backend.ErrorSourceDownstream), payload.Results["A"].ErrorSource)
			return
		}
		require.Equal(t, publicMessage, payload.Message)
	})
}

func TestQuerySubresourceHidesPluginProcessDialAddress(t *testing.T) {
	publicMessage := plugins.ErrPluginGrpcConnectionUnavailableBaseFn(context.Background()).Errorf("hidden").Public().Message

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := lis.Addr().String()
	require.NoError(t, lis.Close())

	handler, capture := newQueryHandler(t, newPluginService(t, addr), false)
	req := httptest.NewRequest(http.MethodPost, "/query", bytes.NewBufferString(queryBody))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	body := capture.bytes(t)
	require.NotContains(t, body, addr)
	require.Contains(t, body, publicMessage)
}

func TestLegacyQueryErrorHidesPluginFailureDetails(t *testing.T) {
	publicMessage := plugins.ErrPluginRequestFailureErrorBase.Errorf("hidden").Public().Message
	svc := startPluginBackend(t, backend.DownstreamError(fmt.Errorf("%s", backendDialError)))

	_, err := svc.QueryData(context.Background(), &backend.QueryDataRequest{
		PluginContext: backend.PluginContext{PluginID: disclosurePluginID},
	})
	require.Error(t, err)

	body := string(response.Err(err).Body())
	assertInternalDetailsHidden(t, body, publicMessage)
}

func assertInternalDetailsHidden(t *testing.T, body, publicMessage string) {
	t.Helper()
	require.NotContains(t, body, backendDialError)
	require.NotContains(t, body, "rpc error:")
	require.NotContains(t, body, "client: failed to query data")
	require.Contains(t, body, publicMessage)
}

func assertPublicQueryResult(t *testing.T, body, publicMessage string) {
	t.Helper()
	assertInternalDetailsHidden(t, body, publicMessage)

	var payload struct {
		Results map[string]struct {
			Error       string `json:"error"`
			ErrorSource string `json:"errorSource"`
			Status      int    `json:"status"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &payload))
	got := payload.Results["A"]
	require.Equal(t, publicMessage, got.Error)
	require.Equal(t, string(backend.ErrorSourceDownstream), got.ErrorSource)
	require.Equal(t, int(backend.StatusBadRequest), got.Status)
}

const (
	disclosurePluginID = "disclosure-datasource"
	disclosureDSUID    = "dsname"
	queryBody          = `{"queries":[{"refId":"A","datasource":{"type":"disclosure-datasource","uid":"dsname"}}]}`
)

func startPluginBackend(t *testing.T, pluginErr error) *pluginclient.Service {
	t.Helper()

	opts, err := backend.GRPCServeOpts(backend.ServeOpts{
		QueryDataHandler: backend.QueryDataHandlerFunc(func(context.Context, *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
			return nil, pluginErr
		}),
		QueryChunkedDataHandler: backend.QueryChunkedDataHandlerFunc(func(context.Context, *backend.QueryChunkedDataRequest, backend.ChunkedDataWriter) error {
			return pluginErr
		}),
	})
	require.NoError(t, err)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pluginv2.RegisterDataServer(srv, opts.DataServer)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return newPluginService(t, lis.Addr().String())
}

func postQuery(t *testing.T, pluginErr error, chunked bool) string {
	t.Helper()
	svc := startPluginBackend(t, pluginErr)
	handler, capture := newQueryHandler(t, svc, chunked)
	req := httptest.NewRequest(http.MethodPost, "/query", bytes.NewBufferString(queryBody))
	req.Header.Set("Content-Type", "application/json")
	if chunked {
		req.Header.Set("Accept", "text/jsonl")
	}
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return capture.bytes(t)
}

func newQueryHandler(t *testing.T, svc *pluginclient.Service, chunked bool) (http.Handler, *captureResponder) {
	t.Helper()
	capture := &captureResponder{}
	sqr := subQueryREST{
		builder: &DataSourceAPIBuilder{
			client:          svc,
			datasources:     mockDatasources{},
			contextProvider: disclosureContextProvider{},
			cfg: DataSourceAPIBuilderConfig{
				EnableChunkedQueryStreaming: chunked,
			},
			pluginJSON: plugins.JSONData{ID: disclosurePluginID},
		},
	}
	handler, err := sqr.Connect(context.Background(), disclosureDSUID, nil, capture)
	require.NoError(t, err)
	return handler, capture
}

func newPluginService(t *testing.T, grpcTarget string) *pluginclient.Service {
	t.Helper()
	conn, err := grpc.NewClient(grpcTarget, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	client := &grafanagrpc.ClientV2{}
	client.DataClient = pluginDataClient{DataClient: pluginv2.NewDataClient(conn)}
	plugin := &plugins.Plugin{JSONData: plugins.JSONData{ID: disclosurePluginID}}
	plugin.RegisterClient(&disclosureBackend{client: client})

	reg := registry.NewInMemory()
	require.NoError(t, reg.Add(context.Background(), plugin))
	return pluginclient.ProvideService(reg)
}

// pluginDataClient is the generated data client. It adds no transformation of its own.
type pluginDataClient struct {
	pluginv2.DataClient
}

var _ sdkgrpc.DataClient = pluginDataClient{}

type disclosureContextProvider struct{}

func (disclosureContextProvider) PluginContextForDataSource(context.Context, *backend.DataSourceInstanceSettings) (backend.PluginContext, error) {
	return backend.PluginContext{
		PluginID:      disclosurePluginID,
		GrafanaConfig: config.NewGrafanaCfg(map[string]string{}),
	}, nil
}

// disclosureBackend forwards query calls to the real v2 plugin client.
type disclosureBackend struct {
	client *grafanagrpc.ClientV2
	logger log.Logger
}

func (b *disclosureBackend) PluginID() string             { return disclosurePluginID }
func (b *disclosureBackend) Logger() log.Logger           { return b.logger }
func (b *disclosureBackend) Start(context.Context) error  { return nil }
func (b *disclosureBackend) Stop(context.Context) error   { return nil }
func (b *disclosureBackend) IsManaged() bool              { return true }
func (b *disclosureBackend) Exited() bool                 { return false }
func (b *disclosureBackend) Decommission() error          { return nil }
func (b *disclosureBackend) IsDecommissioned() bool       { return false }
func (b *disclosureBackend) Target() backendplugin.Target { return backendplugin.TargetInMemory }
func (b *disclosureBackend) QueryData(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	return b.client.QueryData(ctx, req)
}
func (b *disclosureBackend) QueryChunkedData(ctx context.Context, req *backend.QueryChunkedDataRequest, w backend.ChunkedDataWriter) error {
	return b.client.QueryChunkedData(ctx, req, w)
}
func (b *disclosureBackend) CollectMetrics(context.Context, *backend.CollectMetricsRequest) (*backend.CollectMetricsResult, error) {
	return nil, plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) CheckHealth(context.Context, *backend.CheckHealthRequest) (*backend.CheckHealthResult, error) {
	return nil, plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) CallResource(context.Context, *backend.CallResourceRequest, backend.CallResourceResponseSender) error {
	return plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) SubscribeStream(context.Context, *backend.SubscribeStreamRequest) (*backend.SubscribeStreamResponse, error) {
	return nil, plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) PublishStream(context.Context, *backend.PublishStreamRequest) (*backend.PublishStreamResponse, error) {
	return nil, plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) RunStream(context.Context, *backend.RunStreamRequest, *backend.StreamSender) error {
	return plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) ValidateAdmission(context.Context, *backend.AdmissionRequest) (*backend.ValidationResponse, error) {
	return nil, plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) MutateAdmission(context.Context, *backend.AdmissionRequest) (*backend.MutationResponse, error) {
	return nil, plugins.ErrMethodNotImplemented
}
func (b *disclosureBackend) ConvertObjects(context.Context, *backend.ConversionRequest) (*backend.ConversionResponse, error) {
	return nil, plugins.ErrMethodNotImplemented
}

type captureResponder struct {
	statusCode int
	obj        runtime.Object
	err        error
}

func (c *captureResponder) Object(statusCode int, obj runtime.Object) {
	c.statusCode = statusCode
	c.obj = obj
}

func (c *captureResponder) Error(err error) {
	c.err = err
}

func (c *captureResponder) bytes(t *testing.T) string {
	t.Helper()
	if c.obj != nil {
		ser := kjson.NewSerializerWithOptions(kjson.DefaultMetaFactory, nil, nil, kjson.SerializerOptions{})
		var buf bytes.Buffer
		require.NoError(t, ser.Encode(c.obj, &buf))
		return buf.String()
	}
	require.Error(t, c.err)
	status := responsewriters.ErrorToAPIStatus(c.err)
	encoded, err := json.Marshal(status)
	require.NoError(t, err)
	return string(encoded)
}
