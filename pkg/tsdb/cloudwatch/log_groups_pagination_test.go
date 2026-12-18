package cloudwatch

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cloudwatchlogstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models"
)

// resourcePagingLogsAPI replaces the CloudWatch Logs client on the resource
// path. It records how many DescribeLogGroups calls one resource request makes.
type resourcePagingLogsAPI struct {
	calls     int
	pages     int
	stopAfter int
	nextToken *string
}

func (p *resourcePagingLogsAPI) DescribeLogGroups(_ context.Context, _ *cloudwatchlogs.DescribeLogGroupsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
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

func (p *resourcePagingLogsAPI) GetLogGroupFields(context.Context, *cloudwatchlogs.GetLogGroupFieldsInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogGroupFieldsOutput, error) {
	return nil, fmt.Errorf("not used")
}

func (p *resourcePagingLogsAPI) ListAggregateLogGroupSummaries(context.Context, *cloudwatchlogs.ListAggregateLogGroupSummariesInput, ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.ListAggregateLogGroupSummariesOutput, error) {
	return nil, fmt.Errorf("not used")
}

func (p *resourcePagingLogsAPI) callResource(t *testing.T, rawQuery string) *backend.CallResourceResponse {
	t.Helper()

	orig := NewLogsAPI
	NewLogsAPI = func(aws.Config) models.CloudWatchLogsAPIProvider { return p }
	t.Cleanup(func() { NewLogsAPI = orig })

	sender := &mockedCallResourceResponseSenderForOauth{}
	ds := newTestDatasource()
	req := &backend.CallResourceRequest{
		Method: http.MethodGet,
		Path:   "log-groups",
		URL:    "log-groups?" + rawQuery,
		PluginContext: backend.PluginContext{
			DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{},
			PluginID:                   "cloudwatch",
		},
	}
	if err := ds.CallResource(contextWithFeaturesEnabled(), req, sender); err != nil {
		t.Fatalf("CallResource: %v", err)
	}
	if sender.Response == nil {
		t.Fatal("resource handler wrote no response")
	}
	return sender.Response
}

// GET .../resources/log-groups?listAllLogGroups=true must not follow every
// DescribeLogGroups page or return every log group from the account.
func TestLogGroupsResourceListAllDoesNotDrainTheAccount(t *testing.T) {
	const pages = 4096
	api := &resourcePagingLogsAPI{pages: pages, nextToken: aws.String("next")}
	resp := api.callResource(t, "region=us-east-1&listAllLogGroups=true")
	body := string(resp.Body)

	if api.calls == 0 {
		if resp.Status >= 400 && !strings.Contains(body, "GetLogGroupsService error") {
			return
		}
		t.Fatalf("request never reached DescribeLogGroups: status=%d body=%s", resp.Status, body)
	}
	if api.calls >= pages || strings.Contains(body, fmt.Sprintf("group-%d", pages)) {
		t.Fatalf("log-groups resource drained the account: status=%d calls=%d pages=%d", resp.Status, api.calls, pages)
	}
}

// A token the logs API never clears, including a non-nil empty token, must not
// keep the resource handler calling DescribeLogGroups.
func TestLogGroupsResourceListAllStopsWhenNextTokenDoesNotEnd(t *testing.T) {
	const stopAfter = 4096
	cases := []struct {
		name  string
		token *string
	}{
		{name: "empty token", token: aws.String("")},
		{name: "repeating token", token: aws.String("still-going")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &resourcePagingLogsAPI{nextToken: tc.token, stopAfter: stopAfter}
			resp := api.callResource(t, "region=us-east-1&listAllLogGroups=true")
			if api.calls >= stopAfter {
				t.Fatalf("log-groups resource kept paging (%d calls, status=%d, body=%s)", api.calls, resp.Status, resp.Body)
			}
		})
	}
}
