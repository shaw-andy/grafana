package services

import (
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cloudwatchlogstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models/resources"
)

// pagingLogsAPI is a stand-in for DescribeLogGroups. Each call appends one log
// group, which is what the service stores while it follows next tokens.
type pagingLogsAPI struct {
	calls     int
	pages     int
	stopAfter int
	nextToken *string
}

func (p *pagingLogsAPI) DescribeLogGroups(_ context.Context, _ *cloudwatchlogs.DescribeLogGroupsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
	p.calls++
	if p.stopAfter > 0 && p.calls >= p.stopAfter {
		return nil, fmt.Errorf("pagination did not stop after %d DescribeLogGroups calls", p.calls)
	}

	name := fmt.Sprintf("group-%d", p.calls)
	out := &cloudwatchlogs.DescribeLogGroupsOutput{
		LogGroups: []cloudwatchlogstypes.LogGroup{{
			Arn:          aws.String("arn:aws:logs:us-east-1:111:log-group:" + name),
			LogGroupName: aws.String(name),
		}},
	}
	if p.pages == 0 || p.calls < p.pages {
		out.NextToken = p.nextToken
	}
	return out, nil
}

func (p *pagingLogsAPI) GetLogGroupFields(context.Context, *cloudwatchlogs.GetLogGroupFieldsInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogGroupFieldsOutput, error) {
	return nil, fmt.Errorf("not used")
}

func (p *pagingLogsAPI) ListAggregateLogGroupSummaries(context.Context, *cloudwatchlogs.ListAggregateLogGroupSummariesInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.ListAggregateLogGroupSummariesOutput, error) {
	return nil, fmt.Errorf("not used")
}

func listAllRequest() resources.LogGroupsRequest {
	return resources.LogGroupsRequest{
		Limit:            50,
		ListAllLogGroups: true,
		ResourceRequest:  resources.ResourceRequest{Region: "us-east-1"},
	}
}

// One listAllLogGroups call must not walk every page of a large account or
// keep every log group from those pages in the returned slice.
func TestGetLogGroupsListAllDoesNotDrainTheAccount(t *testing.T) {
	const pages = 4096
	api := &pagingLogsAPI{pages: pages, nextToken: aws.String("next")}
	service := NewLogGroupsService(api, false)

	results, _, err := service.GetLogGroups(context.Background(), listAllRequest())
	if api.calls >= pages || (err == nil && len(results) >= pages) {
		t.Fatalf("listAllLogGroups drained the account: calls=%d groups=%d pages=%d err=%v", api.calls, len(results), pages, err)
	}
}

// A next token that never becomes nil, including a non-nil empty token, must
// not keep DescribeLogGroups running for the rest of the request.
func TestGetLogGroupsListAllStopsWhenNextTokenDoesNotEnd(t *testing.T) {
	const stopAfter = 4096
	tokens := []*string{aws.String(""), aws.String("still-going")}
	for _, token := range tokens {
		t.Run(fmt.Sprintf("token=%q", aws.ToString(token)), func(t *testing.T) {
			api := &pagingLogsAPI{nextToken: token, stopAfter: stopAfter}
			service := NewLogGroupsService(api, false)

			_, _, err := service.GetLogGroups(context.Background(), listAllRequest())
			if api.calls >= stopAfter {
				t.Fatalf("listAllLogGroups kept calling DescribeLogGroups (%d calls, err=%v) while the next token stayed non-nil", api.calls, err)
			}
		})
	}
}
