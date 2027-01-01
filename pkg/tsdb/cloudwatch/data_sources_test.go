package cloudwatch

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cloudwatchlogstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/mocks"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models/resources"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/services"
)

func TestDataSourcesRoute(t *testing.T) {
	origDataSourcesService := services.NewDataSourcesService
	t.Cleanup(func() {
		services.NewDataSourcesService = origDataSourcesService
	})

	var mockDataSourcesService = mocks.DataSourcesService{}
	services.NewDataSourcesService = func(models.CloudWatchLogsAPIProvider, bool) models.DataSourcesProvider {
		return &mockDataSourcesService
	}

	t.Run("successfully returns data sources", func(t *testing.T) {
		mockDataSourcesService = mocks.DataSourcesService{}
		mockDataSourcesService.On("GetDataSources", mock.Anything).Return([]resources.ResourceResponse[resources.LogDataSource]{{
			Value: resources.LogDataSource{
				Name: "amazon_vpc",
				Type: "flow",
			},
		}}, nil)

		rr := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/data-sources", nil)
		ds := newTestDatasource()
		handler := http.HandlerFunc(ds.resourceRequestMiddleware(ds.DataSourcesHandler))
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.JSONEq(t, `[{"value":{"name":"amazon_vpc","type":"flow"}}]`, rr.Body.String())
	})

	t.Run("passes pattern from query parameter", func(t *testing.T) {
		mockDataSourcesService = mocks.DataSourcesService{}
		mockDataSourcesService.On("GetDataSources", mock.Anything).Return([]resources.ResourceResponse[resources.LogDataSource]{}, nil)

		rr := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/data-sources?pattern=amazon", nil)
		ds := newTestDatasource()
		handler := http.HandlerFunc(ds.resourceRequestMiddleware(ds.DataSourcesHandler))
		handler.ServeHTTP(rr, req)

		mockDataSourcesService.AssertCalled(t, "GetDataSources", resources.DataSourcesRequest{
			Pattern: new("amazon"),
		})
	})

	t.Run("returns error if service returns error", func(t *testing.T) {
		mockDataSourcesService = mocks.DataSourcesService{}
		mockDataSourcesService.On("GetDataSources", mock.Anything).
			Return([]resources.ResourceResponse[resources.LogDataSource]{}, fmt.Errorf("some error"))

		rr := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/data-sources", nil)
		ds := newTestDatasource()
		handler := http.HandlerFunc(ds.resourceRequestMiddleware(ds.DataSourcesHandler))
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.JSONEq(t, `{"Error":"some error","Message":"GetDataSources error: some error","StatusCode":500}`, rr.Body.String())
	})
}

func TestDataSourcesRouteStopsAtPageLimit(t *testing.T) {
	origNewLogsAPI := NewLogsAPI
	t.Cleanup(func() {
		NewLogsAPI = origNewLogsAPI
	})

	mockLogsAPI := &mocks.LogsAPI{}
	mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{
		AggregateLogGroupSummaries: []cloudwatchlogstypes.AggregateLogGroupSummary{{
			GroupingIdentifiers: []cloudwatchlogstypes.GroupingIdentifier{
				{Key: aws.String("DataSource.Name"), Value: aws.String("amazon_vpc")},
				{Key: aws.String("DataSource.Type"), Value: aws.String("flow")},
			},
		}},
		NextToken: aws.String("next"),
	}, nil).Times(501)
	mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{}, nil)
	NewLogsAPI = func(aws.Config) models.CloudWatchLogsAPIProvider {
		return mockLogsAPI
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/data-sources?region=us-east-1", nil)
	ds := newTestDatasource()
	handler := http.HandlerFunc(ds.resourceRequestMiddleware(ds.DataSourcesHandler))
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, `[{"value":{"name":"amazon_vpc","type":"flow"}}]`, rr.Body.String())
	mockLogsAPI.AssertNumberOfCalls(t, "ListAggregateLogGroupSummaries", 500)
}
