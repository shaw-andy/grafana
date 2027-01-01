package services

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cloudwatchlogstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/grafana/grafana-aws-sdk/pkg/awsds"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/mocks"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models/resources"
)

func TestGetDataSourcesCrossAccountQuerying(t *testing.T) {
	t.Run("includes linked accounts when cross-account is enabled", func(t *testing.T) {
		mockLogsAPI := &mocks.LogsAPI{}
		mockLogsAPI.On("ListAggregateLogGroupSummaries", &cloudwatchlogs.ListAggregateLogGroupSummariesInput{
			GroupBy:               cloudwatchlogstypes.ListAggregateLogGroupSummariesGroupByDataSourceNameAndType,
			IncludeLinkedAccounts: aws.Bool(true),
		}).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{}, nil)

		service := NewDataSourcesService(mockLogsAPI, true)
		resp, err := service.GetDataSources(context.Background(), resources.DataSourcesRequest{})

		assert.NoError(t, err)
		assert.Empty(t, resp)
		mockLogsAPI.AssertNumberOfCalls(t, "ListAggregateLogGroupSummaries", 1)
	})

	t.Run("does not include linked accounts when cross-account is disabled", func(t *testing.T) {
		mockLogsAPI := &mocks.LogsAPI{}
		mockLogsAPI.On("ListAggregateLogGroupSummaries", &cloudwatchlogs.ListAggregateLogGroupSummariesInput{
			GroupBy: cloudwatchlogstypes.ListAggregateLogGroupSummariesGroupByDataSourceNameAndType,
		}).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{}, nil)

		service := NewDataSourcesService(mockLogsAPI, false)
		resp, err := service.GetDataSources(context.Background(), resources.DataSourcesRequest{})

		assert.NoError(t, err)
		assert.Empty(t, resp)
		mockLogsAPI.AssertNumberOfCalls(t, "ListAggregateLogGroupSummaries", 1)
	})

	t.Run("filters the returned data sources by pattern", func(t *testing.T) {
		mockLogsAPI := &mocks.LogsAPI{}
		mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{
			AggregateLogGroupSummaries: []cloudwatchlogstypes.AggregateLogGroupSummary{
				{
					GroupingIdentifiers: []cloudwatchlogstypes.GroupingIdentifier{
						{Key: aws.String("DataSource.Name"), Value: aws.String("amazon_vpc")},
						{Key: aws.String("DataSource.Type"), Value: aws.String("flow")},
					},
				},
				{
					GroupingIdentifiers: []cloudwatchlogstypes.GroupingIdentifier{
						{Key: aws.String("DataSource.Name"), Value: aws.String("amazon_eks")},
						{Key: aws.String("DataSource.Type"), Value: aws.String("audit")},
					},
				},
			},
		}, nil)

		service := NewDataSourcesService(mockLogsAPI, true)
		resp, err := service.GetDataSources(context.Background(), resources.DataSourcesRequest{
			Pattern: aws.String("eks"),
		})

		assert.NoError(t, err)
		assert.Equal(t, []resources.ResourceResponse[resources.LogDataSource]{
			{
				Value: resources.LogDataSource{
					Name: "amazon_eks",
					Type: "audit",
				},
			},
		}, resp)
	})
}

func TestGetDataSourcesPageLimit(t *testing.T) {
	pageWithNextToken := &cloudwatchlogs.ListAggregateLogGroupSummariesOutput{
		AggregateLogGroupSummaries: []cloudwatchlogstypes.AggregateLogGroupSummary{{
			GroupingIdentifiers: []cloudwatchlogstypes.GroupingIdentifier{
				{Key: aws.String("DataSource.Name"), Value: aws.String("amazon_vpc")},
				{Key: aws.String("DataSource.Type"), Value: aws.String("flow")},
			},
		}},
		NextToken: aws.String("next"),
	}

	tests := []struct {
		name          string
		configLimit   string
		pattern       *string
		expectedPages int
	}{
		{name: "defaults to the list metrics page limit", expectedPages: 500},
		{name: "a pattern does not extend the page limit", pattern: aws.String("no-match"), expectedPages: 500},
		{name: "uses the configured list metrics page limit", configLimit: "3", expectedPages: 3},
		{name: "falls back to the default for a zero limit", configLimit: "0", expectedPages: 500},
		{name: "falls back to the default for a negative limit", configLimit: "-1", expectedPages: 500},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.configLimit != "" {
				ctx = backend.WithGrafanaConfig(ctx, backend.NewGrafanaCfg(map[string]string{
					awsds.ListMetricsPageLimitKeyName: tt.configLimit,
				}))
			}
			mockLogsAPI := &mocks.LogsAPI{}
			mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(pageWithNextToken, nil).Times(tt.expectedPages + 1)
			mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{}, nil)

			service := NewDataSourcesService(mockLogsAPI, false)
			_, err := service.GetDataSources(ctx, resources.DataSourcesRequest{Pattern: tt.pattern})

			require.NoError(t, err)
			mockLogsAPI.AssertNumberOfCalls(t, "ListAggregateLogGroupSummaries", tt.expectedPages)
		})
	}

	t.Run("reads every page when the result ends within the limit", func(t *testing.T) {
		mockLogsAPI := &mocks.LogsAPI{}
		mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(pageWithNextToken, nil).Once()
		mockLogsAPI.On("ListAggregateLogGroupSummaries", mock.Anything).Return(&cloudwatchlogs.ListAggregateLogGroupSummariesOutput{
			AggregateLogGroupSummaries: []cloudwatchlogstypes.AggregateLogGroupSummary{{
				GroupingIdentifiers: []cloudwatchlogstypes.GroupingIdentifier{
					{Key: aws.String("DataSource.Name"), Value: aws.String("amazon_eks")},
					{Key: aws.String("DataSource.Type"), Value: aws.String("audit")},
				},
			}},
		}, nil).Once()

		service := NewDataSourcesService(mockLogsAPI, false)
		resp, err := service.GetDataSources(context.Background(), resources.DataSourcesRequest{})

		require.NoError(t, err)
		require.Len(t, resp, 2)
		mockLogsAPI.AssertNumberOfCalls(t, "ListAggregateLogGroupSummaries", 2)
	})
}
