package metrics

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
)

// maxExpandedFilterValues is the most dimension-filter values, and the most
// resources, one Azure metrics query may place in the Azure filter. The same
// cap is required on the browser before it posts the expanded query.
const maxExpandedFilterValues = 100

type countingTransport struct {
	calls int
}

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls++
	return nil, fmt.Errorf("azure request must not be sent")
}

func dimensionFilterQueryJSON(filterCount int) []byte {
	values := make([]string, filterCount)
	for i := range values {
		values[i] = fmt.Sprintf("%q", fmt.Sprintf("v%d", i))
	}
	return []byte(fmt.Sprintf(`{
		"subscription": "12345678-aaaa-bbbb-cccc-123456789abc",
		"azureMonitor": {
			"aggregation": "Average",
			"metricName": "Percentage CPU",
			"metricNamespace": "Microsoft.Compute/virtualMachines",
			"timeGrain": "PT1M",
			"resources": [{"resourceGroup": "grafanastaging", "resourceName": "grafana"}],
			"dimensionFilters": [{
				"dimension": "EntityName",
				"operator": "eq",
				"filters": [%s]
			}]
		}
	}`, strings.Join(values, ",")))
}

func resourceQueryJSON(resourceCount int) []byte {
	resources := make([]string, resourceCount)
	for i := range resources {
		resources[i] = fmt.Sprintf(`{"resourceGroup": "rg-%d", "resourceName": "vm-%d"}`, i, i)
	}
	return []byte(fmt.Sprintf(`{
		"subscription": "12345678-aaaa-bbbb-cccc-123456789abc",
		"azureMonitor": {
			"aggregation": "Average",
			"metricName": "Percentage CPU",
			"metricNamespace": "Microsoft.Compute/virtualMachines",
			"timeGrain": "PT1M",
			"resources": [%s]
		}
	}`, strings.Join(resources, ",")))
}

func metricsQuery(jsonBody []byte) backend.DataQuery {
	return backend.DataQuery{
		RefID: "A",
		TimeRange: backend.TimeRange{
			From: time.Date(2018, 3, 15, 13, 0, 0, 0, time.UTC),
			To:   time.Date(2018, 3, 15, 13, 34, 0, 0, time.UTC),
		},
		JSON: jsonBody,
	}
}

func dsInfo() types.DatasourceInfo {
	return types.DatasourceInfo{
		Settings: types.AzureMonitorSettings{SubscriptionId: "default-subscription"},
	}
}

func TestBuildQueryAllowsDimensionFiltersAtTheLimit(t *testing.T) {
	datasource := &AzureMonitorDatasource{}
	query, err := datasource.buildQuery(metricsQuery(dimensionFilterQueryJSON(maxExpandedFilterValues)), dsInfo())
	require.NoError(t, err)
	require.Equal(t, maxExpandedFilterValues, strings.Count(query.BodyFilter+query.Params.Get("$filter"), " eq "))
}

func TestBuildQueryRejectsDimensionFiltersAboveTheLimit(t *testing.T) {
	datasource := &AzureMonitorDatasource{}
	_, err := datasource.buildQuery(metricsQuery(dimensionFilterQueryJSON(maxExpandedFilterValues+1)), dsInfo())
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds the maximum of 100")
}

func TestBuildQueryRejectsResourcesAboveTheLimit(t *testing.T) {
	datasource := &AzureMonitorDatasource{}
	_, err := datasource.buildQuery(metricsQuery(resourceQueryJSON(maxExpandedFilterValues+1)), dsInfo())
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds the maximum of 100")
}

func TestExecuteTimeSeriesQueryDoesNotCallAzureWhenDimensionFiltersExceedTheLimit(t *testing.T) {
	transport := &countingTransport{}
	client := &http.Client{Transport: transport}
	datasource := &AzureMonitorDatasource{}

	resp, err := datasource.ExecuteTimeSeriesQuery(
		t.Context(),
		[]backend.DataQuery{metricsQuery(dimensionFilterQueryJSON(maxExpandedFilterValues + 1))},
		dsInfo(),
		client,
		"https://management.azure.com",
		false,
	)
	require.NoError(t, err)
	require.Error(t, resp.Responses["A"].Error)
	require.Contains(t, resp.Responses["A"].Error.Error(), "exceeds the maximum of 100")
	require.Zero(t, transport.calls, "the oversized filter must be rejected before any request is sent to Azure")
}

func TestExecuteTimeSeriesQueryDoesNotCallAzureWhenResourcesExceedTheLimit(t *testing.T) {
	transport := &countingTransport{}
	client := &http.Client{Transport: transport}
	datasource := &AzureMonitorDatasource{}

	resp, err := datasource.ExecuteTimeSeriesQuery(
		t.Context(),
		[]backend.DataQuery{metricsQuery(resourceQueryJSON(maxExpandedFilterValues + 1))},
		dsInfo(),
		client,
		"https://management.azure.com",
		false,
	)
	require.NoError(t, err)
	require.Error(t, resp.Responses["A"].Error)
	require.Contains(t, resp.Responses["A"].Error.Error(), "exceeds the maximum of 100")
	require.Zero(t, transport.calls, "the oversized resource filter must be rejected before any request is sent to Azure")
}
