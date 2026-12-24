package caching

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/web"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
)

func TestWithQueryDataCaching(t *testing.T) {
	t.Run("caching is a no-op when service is nil", func(t *testing.T) {
		var s *CachingServiceClient
		req := backend.QueryDataRequest{}
		fakeResponse := &backend.QueryDataResponse{}
		response, err := s.WithQueryDataCaching(t.Context(), &req, func() (*backend.QueryDataResponse, error) {
			return fakeResponse, nil
		})
		require.NoError(t, err)
		require.Equal(t, fakeResponse, response)
	})

	t.Run("cache status is included in the response if a request context is available", func(t *testing.T) {
		fakeCachingService := NewFakeOSSCachingService()
		fakeCachingService.ReturnStatus = StatusMiss
		client := ProvideCachingServiceClient(fakeCachingService, nil)

		req := backend.QueryDataRequest{}

		reqCtx := &contextmodel.ReqContext{
			Context: &web.Context{
				Resp: web.NewResponseWriter("", httptest.NewRecorder()),
			},
		}
		ctx := context.WithValue(t.Context(), ctxkey.Key{}, reqCtx)
		fakeResponse := &backend.QueryDataResponse{}
		response, err := client.WithQueryDataCaching(ctx, &req, func() (*backend.QueryDataResponse, error) {
			return fakeResponse, nil
		})
		require.NoError(t, err)
		require.Equal(t, fakeResponse, response)
		require.EqualValues(t, StatusMiss, reqCtx.Resp.Header().Get(XCacheHeader))
	})

	t.Run("caching can be used without a request context", func(t *testing.T) {
		fakeCachingService := NewFakeOSSCachingService()
		fakeCachingService.ReturnStatus = StatusMiss
		client := ProvideCachingServiceClient(fakeCachingService, nil)

		req := backend.QueryDataRequest{}

		fakeResponse := &backend.QueryDataResponse{}
		// Using the default test context, no request context.
		response, err := client.WithQueryDataCaching(t.Context(), &req, func() (*backend.QueryDataResponse, error) {
			return fakeResponse, nil
		})
		require.NoError(t, err)
		require.Equal(t, fakeResponse, response)
	})

	t.Run("request duration is labelled by datasource type, not datasource name", func(t *testing.T) {
		fakeCachingService := NewFakeOSSCachingService()
		fakeCachingService.ReturnStatus = StatusMiss
		client := ProvideCachingServiceClient(fakeCachingService, nil)

		reqCtx := &contextmodel.ReqContext{
			Context: &web.Context{
				Resp: web.NewResponseWriter("", httptest.NewRecorder()),
			},
		}
		ctx := context.WithValue(t.Context(), ctxkey.Key{}, reqCtx)

		typeLabels := prometheus.Labels{
			"datasource_type": "prometheus",
			"cache":           string(StatusMiss),
			"query_type":      QueryDashboard,
		}
		sampleCount := func() uint64 {
			var m dto.Metric
			require.NoError(t, QueryCachingRequestHistogram.With(typeLabels).(prometheus.Histogram).Write(&m))
			return m.GetHistogram().GetSampleCount()
		}

		before := testutil.CollectAndCount(QueryCachingRequestHistogram)
		samplesBefore := sampleCount()
		names := []string{"renamed-ds-0", "renamed-ds-1", "renamed-ds-2", "renamed-ds-3", "renamed-ds-4"}
		for _, name := range names {
			req := backend.QueryDataRequest{
				PluginContext: backend.PluginContext{
					PluginID: "prometheus",
					DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{
						UID:  "ds-uid",
						Name: name,
						Type: "prometheus",
					},
				},
			}
			_, err := client.WithQueryDataCaching(ctx, &req, func() (*backend.QueryDataResponse, error) {
				return &backend.QueryDataResponse{}, nil
			})
			require.NoError(t, err)
		}

		require.LessOrEqual(t, testutil.CollectAndCount(QueryCachingRequestHistogram)-before, 1)
		require.Equal(t, uint64(len(names)), sampleCount()-samplesBefore)
		for _, name := range names {
			require.False(t, QueryCachingRequestHistogram.Delete(prometheus.Labels{
				"datasource_type": name,
				"cache":           string(StatusMiss),
				"query_type":      QueryDashboard,
			}), "found a series labelled with datasource name %q", name)
		}
	})
}

func TestWithCallResourceCaching(t *testing.T) {
	t.Run("caching is a no-op when service is nil", func(t *testing.T) {
		var s *CachingServiceClient
		req := backend.CallResourceRequest{}
		fakeErr := errors.New("oops")
		err := s.WithCallResourceCaching(t.Context(), &req, nil, func(backend.CallResourceResponseSender) error {
			return fakeErr
		})
		require.ErrorIs(t, err, fakeErr)
	})

	t.Run("cache status is included in the response if a request context is available", func(t *testing.T) {
		fakeCachingService := NewFakeOSSCachingService()
		fakeCachingService.ReturnStatus = StatusMiss
		client := ProvideCachingServiceClient(fakeCachingService, nil)

		req := backend.CallResourceRequest{}

		reqCtx := &contextmodel.ReqContext{
			Context: &web.Context{
				Resp: web.NewResponseWriter("", httptest.NewRecorder()),
			},
		}
		ctx := context.WithValue(t.Context(), ctxkey.Key{}, reqCtx)
		sender := func(*backend.CallResourceResponse) error {
			return nil
		}
		var fakeErr = errors.New("oops")
		err := client.WithCallResourceCaching(ctx, &req, backend.CallResourceResponseSenderFunc(sender), func(backend.CallResourceResponseSender) error {
			return fakeErr
		})
		require.ErrorIs(t, err, fakeErr)
		require.EqualValues(t, StatusMiss, reqCtx.Resp.Header().Get(XCacheHeader))
	})

	t.Run("caching can be used without a request context", func(t *testing.T) {
		fakeCachingService := NewFakeOSSCachingService()
		fakeCachingService.ReturnStatus = StatusMiss
		client := ProvideCachingServiceClient(fakeCachingService, nil)

		req := backend.CallResourceRequest{}

		sender := func(*backend.CallResourceResponse) error {
			return nil
		}
		var fakeErr = errors.New("oops")
		// Using the default test context, no request context.
		err := client.WithCallResourceCaching(t.Context(), &req, backend.CallResourceResponseSenderFunc(sender), func(_ backend.CallResourceResponseSender) error {
			return fakeErr
		})
		require.ErrorIs(t, err, fakeErr)
	})
}

func TestGetDatasourceType(t *testing.T) {
	t.Parallel()

	require.Equal(t, "unknown", getDatasourceType(backend.PluginContext{}))
	require.Equal(t, "prometheus", getDatasourceType(backend.PluginContext{
		DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{
			Name: "My Prometheus",
			Type: "prometheus",
		},
	}))
}
