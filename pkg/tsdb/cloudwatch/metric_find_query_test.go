package cloudwatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	resourcegroupstaggingapitypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/grafana/grafana/pkg/tsdb/cloudwatch/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuery_InstanceAttributes(t *testing.T) {
	origNewEC2API := NewEC2API
	t.Cleanup(func() {
		NewEC2API = origNewEC2API
	})

	var cli oldEC2Client

	NewEC2API = func(aws.Config) models.EC2APIProvider {
		return cli
	}

	t.Run("Get instance ID", func(t *testing.T) {
		const instanceID = "i-12345678"
		cli = oldEC2Client{
			reservations: []ec2types.Reservation{
				{
					Instances: []ec2types.Instance{
						{
							InstanceId: aws.String(instanceID),
							Tags: []ec2types.Tag{
								{
									Key:   aws.String("Environment"),
									Value: aws.String("production"),
								},
							},
						},
					},
				},
			},
		}

		filterMap := map[string][]string{
			"tag:Environment": {"production"},
		}
		filterJson, err := json.Marshal(filterMap)
		require.NoError(t, err)

		ds := newTestDatasource()
		resp, err := ds.handleGetEc2InstanceAttribute(
			context.Background(),
			url.Values{
				"region":        []string{"us-east-1"},
				"attributeName": []string{"InstanceId"},
				"filters":       []string{string(filterJson)},
			},
		)
		require.NoError(t, err)

		expResponse := []suggestData{
			{Text: instanceID, Value: instanceID, Label: instanceID},
		}
		assert.Equal(t, expResponse, resp)
	})

	t.Run("Get different types", func(t *testing.T) {
		var expectedInt int32 = 3
		var expectedBool = true
		var expectedArn = "arn"
		cli = oldEC2Client{
			reservations: []ec2types.Reservation{
				{
					Instances: []ec2types.Instance{
						{
							AmiLaunchIndex: &expectedInt,
							EbsOptimized:   &expectedBool,
							IamInstanceProfile: &ec2types.IamInstanceProfile{
								Arn: &expectedArn,
							},
						},
					},
				},
			},
		}

		ds := newTestDatasource()

		testcases := []struct {
			name          string
			attributeName string
			expResponse   []suggestData
		}{
			{
				"int field",
				"AmiLaunchIndex",
				[]suggestData{
					{Text: "3", Value: "3", Label: "3"},
				},
			},
			{
				"bool field",
				"EbsOptimized",
				[]suggestData{
					{Text: "true", Value: "true", Label: "true"},
				},
			},
			{
				"nested field",
				"IamInstanceProfile.Arn",
				[]suggestData{
					{Text: expectedArn, Value: expectedArn, Label: expectedArn},
				},
			},
			{
				"nil field",
				"InstanceLifecycle",
				[]suggestData{},
			},
		}
		for _, tc := range testcases {
			t.Run(tc.name, func(t *testing.T) {
				filterMap := map[string][]string{}
				filterJson, err := json.Marshal(filterMap)
				require.NoError(t, err)

				resp, err := ds.handleGetEc2InstanceAttribute(
					context.Background(),
					url.Values{
						"region":        []string{"us-east-1"},
						"attributeName": []string{tc.attributeName},
						"filters":       []string{string(filterJson)},
					},
				)
				require.NoError(t, err)
				assert.Equal(t, tc.expResponse, resp)
			})
		}
	})
}

func TestQuery_EBSVolumeIDs(t *testing.T) {
	origNewEC2API := NewEC2API
	t.Cleanup(func() {
		NewEC2API = origNewEC2API
	})

	var cli oldEC2Client

	NewEC2API = func(aws.Config) models.EC2APIProvider {
		return cli
	}

	t.Run("", func(t *testing.T) {
		cli = oldEC2Client{
			reservations: []ec2types.Reservation{
				{
					Instances: []ec2types.Instance{
						{
							InstanceId: aws.String("i-1"),
							BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-1-1")}},
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-1-2")}},
							},
						},
						{
							InstanceId: aws.String("i-2"),
							BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-2-1")}},
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-2-2")}},
							},
						},
					},
				},
				{
					Instances: []ec2types.Instance{
						{
							InstanceId: aws.String("i-3"),
							BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-3-1")}},
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-3-2")}},
							},
						},
						{
							InstanceId: aws.String("i-4"),
							BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-4-1")}},
								{Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("vol-4-2")}},
							},
						},
					},
				},
			},
		}

		ds := newTestDatasource()
		resp, err := ds.handleGetEbsVolumeIds(
			context.Background(),
			url.Values{
				"region":     []string{"us-east-1"},
				"instanceId": []string{"{i-1, i-2, i-3}"},
			},
		)
		require.NoError(t, err)

		expValues := []string{"vol-1-1", "vol-1-2", "vol-2-1", "vol-2-2", "vol-3-1", "vol-3-2"}
		expResponse := make([]suggestData, 0, len(expValues))
		for _, value := range expValues {
			expResponse = append(expResponse, suggestData{Text: value, Value: value, Label: value})
		}
		assert.Equal(t, expResponse, resp)
	})
}

func TestQuery_ResourceARNs(t *testing.T) {
	origNewRGTAClient := NewRGTAClient
	t.Cleanup(func() {
		NewRGTAClient = origNewRGTAClient
	})

	var cli fakeRGTAClient

	NewRGTAClient = func(aws.Config) resourcegroupstaggingapi.GetResourcesAPIClient {
		return cli
	}

	t.Run("", func(t *testing.T) {
		cli = fakeRGTAClient{
			tagMapping: []resourcegroupstaggingapitypes.ResourceTagMapping{
				{
					ResourceARN: aws.String("arn:aws:ec2:us-east-1:123456789012:instance/i-12345678901234567"),
					Tags: []resourcegroupstaggingapitypes.Tag{
						{
							Key:   aws.String("Environment"),
							Value: aws.String("production"),
						},
					},
				},
				{
					ResourceARN: aws.String("arn:aws:ec2:us-east-1:123456789012:instance/i-76543210987654321"),
					Tags: []resourcegroupstaggingapitypes.Tag{
						{
							Key:   aws.String("Environment"),
							Value: aws.String("production"),
						},
					},
				},
			},
		}

		tagMap := map[string][]string{
			"Environment": {"production"},
		}
		tagJson, err := json.Marshal(tagMap)
		require.NoError(t, err)

		ds := newTestDatasource()
		resp, err := ds.handleGetResourceArns(
			context.Background(),
			url.Values{
				"region":       []string{"us-east-1"},
				"resourceType": []string{"ec2:instance"},
				"tags":         []string{string(tagJson)},
			},
		)
		require.NoError(t, err)

		expValues := []string{
			"arn:aws:ec2:us-east-1:123456789012:instance/i-12345678901234567",
			"arn:aws:ec2:us-east-1:123456789012:instance/i-76543210987654321",
		}
		expResponse := make([]suggestData, 0, len(expValues))
		for _, value := range expValues {
			expResponse = append(expResponse, suggestData{Text: value, Value: value, Label: value})
		}
		assert.Equal(t, expResponse, resp)
	})
}

const (
	listingPagesOffered = 501
	listingItemsPerPage = 30
)

type pagingEC2Client struct {
	pages     int
	perPage   int
	calls     int
	lastInput *ec2.DescribeInstancesInput
}

func (c *pagingEC2Client) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{}, nil
}

func (c *pagingEC2Client) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	c.calls++
	c.lastInput = in
	instances := make([]ec2types.Instance, c.perPage)
	for i := range instances {
		instances[i] = ec2types.Instance{InstanceId: aws.String(fmt.Sprintf("i-%d-%d", c.calls, i))}
	}
	out := &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: instances}}}
	if c.calls < c.pages {
		out.NextToken = aws.String(fmt.Sprintf("page-%d", c.calls))
	}
	return out, nil
}

type pagingRGTAClient struct {
	pages     int
	perPage   int
	calls     int
	lastInput *resourcegroupstaggingapi.GetResourcesInput
}

func (c *pagingRGTAClient) GetResources(_ context.Context, in *resourcegroupstaggingapi.GetResourcesInput, _ ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error) {
	c.calls++
	c.lastInput = in
	mappings := make([]resourcegroupstaggingapitypes.ResourceTagMapping, c.perPage)
	for i := range mappings {
		arn := fmt.Sprintf("arn:aws:ec2:us-east-1:123456789012:instance/i-%d-%d", c.calls, i)
		mappings[i] = resourcegroupstaggingapitypes.ResourceTagMapping{ResourceARN: aws.String(arn)}
	}
	out := &resourcegroupstaggingapi.GetResourcesOutput{ResourceTagMappingList: mappings}
	if c.calls < c.pages {
		out.PaginationToken = aws.String(fmt.Sprintf("page-%d", c.calls))
	}
	return out, nil
}

func callResource(t *testing.T, ds *DataSource, path string) []suggestData {
	t.Helper()
	sender := &mockedCallResourceResponseSenderForOauth{}
	err := ds.CallResource(context.Background(), &backend.CallResourceRequest{
		Method:        http.MethodGet,
		Path:          path,
		PluginContext: backend.PluginContext{PluginID: "cloudwatch"},
	}, sender)
	require.NoError(t, err)
	require.NotNil(t, sender.Response)
	require.Equal(t, http.StatusOK, sender.Response.Status)

	var result []suggestData
	require.NoError(t, json.Unmarshal(sender.Response.Body, &result))
	return result
}

func TestQuery_InstanceAttributesStopsAtListLimit(t *testing.T) {
	origNewEC2API := NewEC2API
	t.Cleanup(func() {
		NewEC2API = origNewEC2API
	})

	cli := &pagingEC2Client{pages: listingPagesOffered, perPage: listingItemsPerPage}
	NewEC2API = func(aws.Config) models.EC2APIProvider {
		return cli
	}
	ds := newTestDatasource()

	for _, filters := range []string{"{}", `{"tag:Environment":["production"]}`} {
		t.Run(filters, func(t *testing.T) {
			cli.calls = 0
			result := callResource(t, ds, "/ec2-instance-attribute?region=us-east-1&attributeName=InstanceId&filters="+url.QueryEscape(filters))

			assert.Less(t, cli.calls, listingPagesOffered)
			assert.Len(t, result, maxResourceListItems)
			assert.Equal(t, aws.Int32(ec2DescribeInstancesPageSize), cli.lastInput.MaxResults)
		})
	}
}

func TestQuery_EbsVolumeIdsDoesNotSetPageSize(t *testing.T) {
	origNewEC2API := NewEC2API
	t.Cleanup(func() {
		NewEC2API = origNewEC2API
	})

	cli := &pagingEC2Client{pages: 1, perPage: 1}
	NewEC2API = func(aws.Config) models.EC2APIProvider {
		return cli
	}

	ds := newTestDatasource()
	_, err := ds.handleGetEbsVolumeIds(context.Background(), url.Values{
		"region":     []string{"us-east-1"},
		"instanceId": []string{"{i-1, i-2}"},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{"i-1", "i-2"}, cli.lastInput.InstanceIds)
	assert.Nil(t, cli.lastInput.MaxResults)
}

func TestQuery_ResourceARNsStopsAtListLimit(t *testing.T) {
	origNewRGTAClient := NewRGTAClient
	t.Cleanup(func() {
		NewRGTAClient = origNewRGTAClient
	})

	cli := &pagingRGTAClient{pages: listingPagesOffered, perPage: listingItemsPerPage}
	NewRGTAClient = func(aws.Config) resourcegroupstaggingapi.GetResourcesAPIClient {
		return cli
	}
	ds := newTestDatasource()

	for _, tags := range []string{"{}", `{"Environment":["production"]}`} {
		t.Run(tags, func(t *testing.T) {
			cli.calls = 0
			result := callResource(t, ds, "/resource-arns?region=us-east-1&resourceType=ec2:instance&tags="+url.QueryEscape(tags))

			assert.Less(t, cli.calls, listingPagesOffered)
			assert.Len(t, result, maxResourceListItems)
			assert.Equal(t, aws.Int32(resourceGroupsGetResourcesPageSize), cli.lastInput.ResourcesPerPage)
		})
	}
}
