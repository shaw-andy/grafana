package cloudwatch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cloudwatchlogstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/handlertest"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models"
	"github.com/grafana/grafana/pkg/web"
)

// logsInsightsQueryWithType is a Logs Insights query whose type is already set,
// so the public-dashboard fallback (empty type) does not apply. The synchronous
// poll is then selected only when FromAlert or X-Grafana-From-Expr is present.
const logsInsightsQueryWithType = `{
	"queryMode": "Logs",
	"type": "logAction",
	"subtype": "StartQuery",
	"region": "us-east-1",
	"queryString": "fields @timestamp, @message"
}`

// pollingLogsClient records StartQuery and GetQueryResults. A Running status
// keeps the synchronous poll in log_sync_query.go looping until LogsTimeout.
type pollingLogsClient struct {
	fakeCWLogsClient
	status     cloudwatchlogstypes.QueryStatus
	startQuery atomic.Int32
	getResults atomic.Int32
}

func (c *pollingLogsClient) StartQuery(ctx context.Context, input *cloudwatchlogs.StartQueryInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error) {
	c.startQuery.Add(1)
	return c.fakeCWLogsClient.StartQuery(ctx, input, optFns...)
}

func (c *pollingLogsClient) GetQueryResults(context.Context, *cloudwatchlogs.GetQueryResultsInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error) {
	c.getResults.Add(1)
	return &cloudwatchlogs.GetQueryResultsOutput{Status: c.status}, nil
}

func installPollingLogsClient(t *testing.T, client *pollingLogsClient) {
	t.Helper()
	orig := NewCWLogsClient
	NewCWLogsClient = func(aws.Config) models.CWLogsClient {
		return client
	}
	t.Cleanup(func() {
		NewCWLogsClient = orig
	})
}

func httpQueryContext(headers map[string]string) context.Context {
	req := httptest.NewRequest(http.MethodPost, "/api/ds/query", nil)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(req.Method, httptest.NewRecorder()),
		},
		SignedInUser: &user.SignedInUser{UserID: 2, OrgID: 1},
		IsSignedIn:   true,
	}
	return ctxkey.Set(req.Context(), reqCtx)
}

func logsQueryDataRequest(headers map[string]string) *backend.QueryDataRequest {
	req := &backend.QueryDataRequest{
		Headers: map[string]string{},
		Queries: []backend.DataQuery{{
			RefID: "A",
			TimeRange: backend.TimeRange{
				From: time.Unix(0, 0),
				To:   time.Unix(60, 0),
			},
			JSON: []byte(logsInsightsQueryWithType),
		}},
	}
	for key, value := range headers {
		if key == headerFromExpression {
			req.SetHTTPHeader(key, value)
			continue
		}
		req.Headers[key] = value
	}
	return req
}

// queryThroughAlertHeaderMiddleware runs the same header middlewares mounted in
// pluginsintegration.CreateMiddlewares, then CloudWatch QueryData.
func queryThroughAlertHeaderMiddleware(ctx context.Context, ds *DataSource, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	handler, err := backend.HandlerFromMiddlewares(
		handlertest.Handler{
			QueryDataFunc: func(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
				return ds.QueryData(ctx, req)
			},
		},
		clientmiddleware.NewTracingHeaderMiddleware(),
		clientmiddleware.NewUseAlertHeadersMiddleware(),
	)
	if err != nil {
		return nil, err
	}
	return handler.QueryData(ctx, req)
}

func TestClientSuppliedAlertHeadersDoNotRunSyncLogsPoll(t *testing.T) {
	const logsTimeout = 2 * time.Second

	// Each client-supplied header is copied onto the plugin query by middleware
	// and must not select the synchronous Logs Insights poll. While that poll
	// still runs, GetQueryResults is called about once a second until LogsTimeout
	// and QueryData returns the timeout error.
	clientHeaders := []struct {
		name    string
		headers map[string]string
	}{
		{name: "FromAlert", headers: map[string]string{headerFromAlert: "true"}},
		{name: "FromAlert any non-empty value", headers: map[string]string{headerFromAlert: "yes"}},
		{name: "X-Grafana-From-Expr", headers: map[string]string{headerFromExpression: "true"}},
		{name: "both client headers", headers: map[string]string{headerFromAlert: "true", headerFromExpression: "true"}},
	}

	for _, tc := range clientHeaders {
		t.Run(tc.name, func(t *testing.T) {
			client := &pollingLogsClient{status: cloudwatchlogstypes.QueryStatusRunning}
			installPollingLogsClient(t, client)
			ds := newTestDatasource(func(ds *DataSource) {
				ds.Settings.LogsTimeout.Duration = logsTimeout
			})

			started := time.Now()
			_, err := queryThroughAlertHeaderMiddleware(httpQueryContext(tc.headers), ds, logsQueryDataRequest(nil))
			elapsed := time.Since(started)

			if n := client.getResults.Load(); n != 0 {
				t.Fatalf("HTTP client header %s started the synchronous Logs Insights poll: GetQueryResults called %d times over %s (err=%v). The poll must not run for a header supplied on the incoming request.", tc.name, n, elapsed, err)
			}
			require.NoError(t, err)
			require.Equal(t, int32(1), client.startQuery.Load(), "the async log action still starts the query once")
		})
	}

	t.Run("no client header does not poll", func(t *testing.T) {
		client := &pollingLogsClient{status: cloudwatchlogstypes.QueryStatusRunning}
		installPollingLogsClient(t, client)
		ds := newTestDatasource(func(ds *DataSource) {
			ds.Settings.LogsTimeout.Duration = logsTimeout
		})

		_, err := queryThroughAlertHeaderMiddleware(httpQueryContext(nil), ds, logsQueryDataRequest(nil))
		require.NoError(t, err)
		require.Zero(t, client.getResults.Load())
		require.Equal(t, int32(1), client.startQuery.Load())
	})

	// Alert evaluation puts FromAlert on the plugin request itself. That caller
	// has no browser request, and the synchronous poll has to keep running.
	t.Run("internal FromAlert header still polls", func(t *testing.T) {
		client := &pollingLogsClient{status: cloudwatchlogstypes.QueryStatusComplete}
		installPollingLogsClient(t, client)
		ds := newTestDatasource(func(ds *DataSource) {
			ds.Settings.LogsTimeout.Duration = logsTimeout
		})

		_, err := queryThroughAlertHeaderMiddleware(context.Background(), ds, logsQueryDataRequest(map[string]string{
			headerFromAlert: "true",
		}))
		require.NoError(t, err)
		require.Equal(t, int32(1), client.startQuery.Load())
		require.GreaterOrEqual(t, client.getResults.Load(), int32(1))
	})

	t.Run("internal expression header still polls", func(t *testing.T) {
		client := &pollingLogsClient{status: cloudwatchlogstypes.QueryStatusComplete}
		installPollingLogsClient(t, client)
		ds := newTestDatasource(func(ds *DataSource) {
			ds.Settings.LogsTimeout.Duration = logsTimeout
		})

		_, err := queryThroughAlertHeaderMiddleware(context.Background(), ds, logsQueryDataRequest(map[string]string{
			headerFromExpression: "true",
		}))
		require.NoError(t, err)
		require.Equal(t, int32(1), client.startQuery.Load())
		require.GreaterOrEqual(t, client.getResults.Load(), int32(1))
	})
}
