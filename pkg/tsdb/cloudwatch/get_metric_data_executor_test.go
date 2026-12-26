package cloudwatch

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cloudwatchtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"

	"github.com/grafana/grafana-aws-sdk/pkg/awsds"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/features"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/mocks"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestGetMetricDataExecutorTestRequest(t *testing.T) {
	t.Run("Should round up end time if cloudWatchRoundUpEndTime is enabled", func(t *testing.T) {
		executor := &DataSource{}
		queryEndTime, _ := time.Parse("2006-01-02T15:04:05Z07:00", "2024-05-01T01:45:04Z")
		inputs := &cloudwatch.GetMetricDataInput{EndTime: &queryEndTime, MetricDataQueries: []cloudwatchtypes.MetricDataQuery{}}
		mockMetricClient := &mocks.MetricsAPI{}
		mockMetricClient.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(
			&cloudwatch.GetMetricDataOutput{
				MetricDataResults: []cloudwatchtypes.MetricDataResult{{Values: []float64{}}},
			}, nil).Once()
		_, err := executor.executeRequest(contextWithFeaturesEnabled(features.FlagCloudWatchRoundUpEndTime), mockMetricClient, inputs)
		require.NoError(t, err)
		expectedTime, _ := time.Parse("2006-01-02T15:04:05Z07:00", "2024-05-01T01:46:00Z")
		expectedInput := &cloudwatch.GetMetricDataInput{EndTime: &expectedTime, MetricDataQueries: []cloudwatchtypes.MetricDataQuery{}}
		mockMetricClient.AssertCalled(t, "GetMetricData", mock.Anything, expectedInput, mock.Anything)
	})
}

func TestGetMetricDataExecutorTestResponse(t *testing.T) {
	executor := &DataSource{}
	inputs := &cloudwatch.GetMetricDataInput{EndTime: aws.Time(time.Now()), MetricDataQueries: []cloudwatchtypes.MetricDataQuery{}}
	mockMetricClient := &mocks.MetricsAPI{}
	mockMetricClient.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(
		&cloudwatch.GetMetricDataOutput{
			MetricDataResults: []cloudwatchtypes.MetricDataResult{{Values: []float64{12.3, 23.5}}},
			NextToken:         aws.String("next"),
		}, nil).Once()
	mockMetricClient.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(
		&cloudwatch.GetMetricDataOutput{
			MetricDataResults: []cloudwatchtypes.MetricDataResult{{Values: []float64{100}}},
		}, nil).Once()
	res, err := executor.executeRequest(context.Background(), mockMetricClient, inputs)
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.Len(t, res[0].MetricDataResults[0].Values, 2)
	assert.Equal(t, 23.5, res[0].MetricDataResults[0].Values[1])
	assert.Equal(t, 100.0, res[1].MetricDataResults[0].Values[0])
}

func TestGetMetricDataExecutorPagination(t *testing.T) {
	newExecutor := func(pageLimit int) *DataSource {
		return &DataSource{Settings: models.CloudWatchSettings{
			GrafanaSettings: awsds.AuthSettings{ListMetricsPageLimit: pageLimit},
		}}
	}
	newInput := func() *cloudwatch.GetMetricDataInput {
		return &cloudwatch.GetMetricDataInput{EndTime: aws.Time(time.Now()), MetricDataQueries: []cloudwatchtypes.MetricDataQuery{}}
	}
	page := func(values []float64, nextToken string) *cloudwatch.GetMetricDataOutput {
		out := &cloudwatch.GetMetricDataOutput{MetricDataResults: []cloudwatchtypes.MetricDataResult{{Values: values}}}
		if nextToken != "" {
			out.NextToken = aws.String(nextToken)
		}
		return out
	}

	t.Run("stops requesting pages after the configured page limit", func(t *testing.T) {
		client := &mocks.MetricsAPI{}
		for i := 1; i <= 8; i++ {
			client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{1}, fmt.Sprintf("page-%d", i+1)), nil).Once()
		}

		_, err := newExecutor(2).executeRequest(context.Background(), client, newInput())

		require.ErrorContains(t, err, "more than 2 pages")
		assert.True(t, backend.IsDownstreamError(err))
		client.AssertNumberOfCalls(t, "GetMetricData", 2)
	})

	t.Run("returns all pages when the last page is within the page limit", func(t *testing.T) {
		client := &mocks.MetricsAPI{}
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{1}, "page-2"), nil).Once()
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{2}, ""), nil).Once()

		res, err := newExecutor(2).executeRequest(context.Background(), client, newInput())

		require.NoError(t, err)
		require.Len(t, res, 2)
	})

	t.Run("stops when the next token repeats", func(t *testing.T) {
		client := &mocks.MetricsAPI{}
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{1}, "same-token"), nil)

		_, err := newExecutor(100).executeRequest(context.Background(), client, newInput())

		require.ErrorContains(t, err, "repeated next token")
		client.AssertNumberOfCalls(t, "GetMetricData", 2)
	})

	t.Run("stops when the data points exceed what the page limit allows", func(t *testing.T) {
		client := &mocks.MetricsAPI{}
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page(make([]float64, maxDataPointsPerMetricDataPage+1), "page-2"), nil)

		_, err := newExecutor(1).executeRequest(context.Background(), client, newInput())

		require.ErrorContains(t, err, "data points")
		client.AssertNumberOfCalls(t, "GetMetricData", 1)
	})

	t.Run("does not request pages once the context is cancelled", func(t *testing.T) {
		client := &mocks.MetricsAPI{}
		ctx, cancel := context.WithCancel(context.Background())
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{1}, "page-2"), nil).Once().Run(func(mock.Arguments) { cancel() })

		_, err := newExecutor(100).executeRequest(ctx, client, newInput())

		require.ErrorIs(t, err, context.Canceled)
		client.AssertNumberOfCalls(t, "GetMetricData", 1)
	})

	t.Run("uses the default page limit when none is configured", func(t *testing.T) {
		client := &mocks.MetricsAPI{}
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{1}, "page-2"), nil).Once()
		client.On("GetMetricData", mock.Anything, mock.Anything, mock.Anything).Return(page([]float64{2}, ""), nil).Once()

		res, err := newExecutor(0).executeRequest(context.Background(), client, newInput())

		require.NoError(t, err)
		require.Len(t, res, 2)
	})
}
