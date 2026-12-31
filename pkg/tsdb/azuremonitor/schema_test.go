package azuremonitor

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	apidata "github.com/grafana/grafana-plugin-sdk-go/experimental/apis/datasource/v0alpha1"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/types"
	"github.com/grafana/grafana/pkg/tsdb/azuremonitor/utils"
)

func argTestServer(t *testing.T, responseBody string, assertKQL func(string)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if assertKQL != nil {
			b, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assertKQL(string(b))
		}
		_, _ = w.Write([]byte(responseBody))
	}))
}

func argDSInfo(srv *httptest.Server) types.DatasourceInfo {
	return types.DatasourceInfo{
		Routes: map[string]types.AzRoute{
			azureResourceGraph: {URL: srv.URL},
		},
		Services: map[string]types.DatasourceService{
			azureResourceGraph: {HTTPClient: srv.Client(), URL: srv.URL},
		},
	}
}

func TestSampleResourceForNamespace(t *testing.T) {
	sub := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	ns := "microsoft.compute/virtualmachines"

	t.Run("uses explicit deps when both rg and rn are set", func(t *testing.T) {
		deps := map[string]string{
			resourceGroup: "my-rg",
			resourceName:  "my-vm",
			region:        "westeurope",
		}
		rg, rn, rgn, err := sampleResourceForNamespace(context.Background(), types.DatasourceInfo{}, sub, ns, deps)
		require.NoError(t, err)
		require.Equal(t, "my-rg", rg)
		require.Equal(t, "my-vm", rn)
		require.Equal(t, "westeurope", rgn)
	})

	t.Run("falls back to ARG when rg is missing", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"},{"name":"resourceGroup","type":"string"},{"name":"location","type":"string"}],"rows":[["vm-discovered","rg-discovered","eastus"]]}}`
		srv := argTestServer(t, body, func(kql string) {
			require.Contains(t, kql, "limit 1")
		})
		defer srv.Close()

		rg, rn, rgn, err := sampleResourceForNamespace(context.Background(), argDSInfo(srv), sub, ns, map[string]string{})
		require.NoError(t, err)
		require.Equal(t, "rg-discovered", rg)
		require.Equal(t, "vm-discovered", rn)
		require.Equal(t, "eastus", rgn)
	})

	t.Run("falls back to ARG when rn is missing", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"},{"name":"resourceGroup","type":"string"},{"name":"location","type":"string"}],"rows":[["vm-x","rg-x","northeurope"]]}}`
		srv := argTestServer(t, body, nil)
		defer srv.Close()

		rg, rn, rgn, err := sampleResourceForNamespace(context.Background(), argDSInfo(srv), sub, ns, map[string]string{
			resourceGroup: "my-rg",
		})
		require.NoError(t, err)
		require.Equal(t, "rg-x", rg)
		require.Equal(t, "vm-x", rn)
		require.Equal(t, "northeurope", rgn)
	})

	t.Run("preserves explicit region over ARG location", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"},{"name":"resourceGroup","type":"string"},{"name":"location","type":"string"}],"rows":[["vm-1","rg-1","eastus"]]}}`
		srv := argTestServer(t, body, nil)
		defer srv.Close()

		rg, rn, rgn, err := sampleResourceForNamespace(context.Background(), argDSInfo(srv), sub, ns, map[string]string{
			region: "westeurope",
		})
		require.NoError(t, err)
		require.Equal(t, "rg-1", rg)
		require.Equal(t, "vm-1", rn)
		require.Equal(t, "westeurope", rgn)
	})

	t.Run("returns empty when ARG finds no resources", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"},{"name":"resourceGroup","type":"string"},{"name":"location","type":"string"}],"rows":[]}}`
		srv := argTestServer(t, body, nil)
		defer srv.Close()

		rg, rn, _, err := sampleResourceForNamespace(context.Background(), argDSInfo(srv), sub, ns, map[string]string{})
		require.NoError(t, err)
		require.Empty(t, rg)
		require.Empty(t, rn)
	})
}

func TestListResourceGroupsForNamespace(t *testing.T) {
	t.Run("returns distinct resource groups", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"resourceGroup","type":"string"}],"rows":[["rg-alpha"],["rg-beta"]]}}`
		srv := argTestServer(t, body, func(kql string) {
			require.Contains(t, kql, "microsoft.compute/virtualmachines")
			require.Contains(t, kql, "distinct resourceGroup")
		})
		defer srv.Close()

		out, err := listResourceGroupsForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines")
		require.NoError(t, err)
		require.Equal(t, []string{"rg-alpha", "rg-beta"}, out)
	})

	t.Run("returns nil on empty results", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"resourceGroup","type":"string"}],"rows":[]}}`
		srv := argTestServer(t, body, nil)
		defer srv.Close()

		out, err := listResourceGroupsForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines")
		require.NoError(t, err)
		require.Nil(t, out)
	})
}

func TestListRegionsForNamespace(t *testing.T) {
	t.Run("returns distinct regions without resourceGroup filter", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"location","type":"string"}],"rows":[["eastus"],["westeurope"]]}}`
		srv := argTestServer(t, body, func(kql string) {
			require.Contains(t, kql, "distinct location")
			require.NotContains(t, kql, "resourceGroup")
		})
		defer srv.Close()

		out, err := listRegionsForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines", "")
		require.NoError(t, err)
		require.Equal(t, []string{"eastus", "westeurope"}, out)
	})

	t.Run("narrows by resourceGroup when provided", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"location","type":"string"}],"rows":[["westeurope"]]}}`
		srv := argTestServer(t, body, func(kql string) {
			require.Contains(t, kql, "resourceGroup =~ 'rg1'")
		})
		defer srv.Close()

		out, err := listRegionsForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines", "rg1")
		require.NoError(t, err)
		require.Equal(t, []string{"westeurope"}, out)
	})
}

func TestListResourceNamesForNamespace(t *testing.T) {
	t.Run("returns resource names", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"}],"rows":[["vm-a"],["vm-b"],["vm-c"]]}}`
		srv := argTestServer(t, body, func(kql string) {
			require.Contains(t, kql, "resourceGroup =~ 'rg1'")
			require.Contains(t, kql, "project name")
		})
		defer srv.Close()

		out, err := listResourceNamesForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines", "rg1", "")
		require.NoError(t, err)
		require.Equal(t, []string{"vm-a", "vm-b", "vm-c"}, out)
	})

	t.Run("narrows by region when provided", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"}],"rows":[["vm-a"]]}}`
		srv := argTestServer(t, body, func(kql string) {
			require.Contains(t, kql, "location =~ 'westeurope'")
		})
		defer srv.Close()

		out, err := listResourceNamesForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines", "rg1", "westeurope")
		require.NoError(t, err)
		require.Equal(t, []string{"vm-a"}, out)
	})

	t.Run("returns nil when resourceGroup is empty", func(t *testing.T) {
		out, err := listResourceNamesForNamespace(context.Background(), types.DatasourceInfo{},
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines", "", "")
		require.NoError(t, err)
		require.Nil(t, out)
	})

	t.Run("returns nil on empty results", func(t *testing.T) {
		body := `{"data":{"columns":[{"name":"name","type":"string"}],"rows":[]}}`
		srv := argTestServer(t, body, nil)
		defer srv.Close()

		out, err := listResourceNamesForNamespace(context.Background(), argDSInfo(srv),
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "microsoft.compute/virtualmachines", "rg1", "")
		require.NoError(t, err)
		require.Nil(t, out)
	})
}

var oversizedPayload = sync.OnceValue(func() []byte {
	return bytes.Repeat([]byte("a"), utils.MaxResponseBodyBytes)
})

// oversizedJSONBody returns a valid JSON document just over utils.MaxResponseBodyBytes.
func oversizedJSONBody(prefix, suffix string) io.Reader {
	return io.MultiReader(strings.NewReader(prefix), bytes.NewReader(oversizedPayload()), strings.NewReader(suffix))
}

func TestSchemaLookupsRejectOversizedBodies(t *testing.T) {
	const (
		sub = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		ns  = "microsoft.compute/virtualmachines"
	)
	cases := []struct {
		name   string
		prefix string
		suffix string
		call   func(types.DatasourceInfo) error
	}{
		{
			name:   "metric namespaces",
			prefix: `{"value":[{"properties":{"metricNamespaceName":"`,
			suffix: `"}}]}`,
			call: func(dsInfo types.DatasourceInfo) error {
				_, err := fetchSubscriptionMetricNamespaces(context.Background(), dsInfo, sub)
				return err
			},
		},
		{
			name:   "resource graph query",
			prefix: `{"data":{"name":"`,
			suffix: `","columns":[],"rows":[]}}`,
			call: func(dsInfo types.DatasourceInfo) error {
				_, err := runResourceGraphQuery(context.Background(), dsInfo, sub, "Resources | limit 1")
				return err
			},
		},
		{
			name:   "subscription list",
			prefix: `{"value":[{"subscriptionId":"`,
			suffix: `"}]}`,
			call: func(dsInfo types.DatasourceInfo) error {
				_, err := listSubscriptionParameterValues(context.Background(), dsInfo)
				return err
			},
		},
		{
			name:   "metric names",
			prefix: `{"value":[{"name":{"value":"`,
			suffix: `"}}]}`,
			call: func(dsInfo types.DatasourceInfo) error {
				_, err := fetchMetricNamesForResource(context.Background(), dsInfo, sub, ns, "rg", "vm", "")
				return err
			},
		},
		{
			name:   "metric definitions",
			prefix: `{"value":[{"name":{"value":"`,
			suffix: `"}}]}`,
			call: func(dsInfo types.DatasourceInfo) error {
				_, err := fetchMetricDefinitionsForResource(context.Background(), dsInfo, sub, ns, "rg", "vm", "")
				return err
			},
		},
		{
			name:   "dimension values",
			prefix: `{"value":"`,
			suffix: `"}`,
			call: func(dsInfo types.DatasourceInfo) error {
				_, err := fetchDimensionValuesMetadata(context.Background(), dsInfo, sub, ns, "rg", "vm", "", "Percentage CPU", "VMName", apidata.TimeRange{From: "2024-01-01T00:00:00Z", To: "2024-01-01T01:00:00Z"})
				return err
			},
		},
	}

	for _, tc := range cases {
		for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
			t.Run(tc.name+"/"+http.StatusText(status), func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(status)
					_, _ = io.Copy(w, oversizedJSONBody(tc.prefix, tc.suffix))
				}))
				t.Cleanup(srv.Close)

				dsInfo := argDSInfo(srv)
				dsInfo.Routes[azureMonitor] = types.AzRoute{URL: srv.URL}
				dsInfo.Services[azureMonitor] = types.DatasourceService{HTTPClient: srv.Client(), URL: srv.URL}

				require.ErrorIs(t, tc.call(dsInfo), utils.ErrResponseBodyTooLarge)
			})
		}
	}
}
