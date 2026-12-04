package datasource

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// securePlaceholder is an obvious stand-in for a datasource credential.
const securePlaceholder = "placeholder"

func TestIntegrationDatasourceAppCreateBypassesOrgQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		DisableAnonymous:  true,
		AppModeProduction: true,
		EnableQuota:       true,
		EnableFeatureToggles: []string{
			featuremgmt.FlagDatasourceUseNewCRUDAPIs,
		},
		UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
			"datasources.grafana-testdata-datasource.datasource.grafana.app": {
				DualWriterMode: grafanarest.Mode0,
			},
		},
	})

	orgID := helper.OrgB.OrgID
	ns := helper.Namespacer(orgID)
	setOrgDataSourceQuota(t, helper, orgID, 1)

	gvr := schema.GroupVersionResource{
		Group:    "grafana-testdata-datasource.datasource.grafana.app",
		Version:  "v0alpha1",
		Resource: "datasources",
	}
	client := helper.OrgB.Admin.ResourceClient(t, gvr).Namespace(ns)

	_, err := client.Create(ctx, datasourceResource("within-quota", false), metav1.CreateOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, legacyDatasourceCount(t, helper, helper.OrgB.Admin))

	// The legacy HTTP route is the backstop. It must reject once the org is at the cap,
	// which shows the quota service is enforcing for this organization.
	legacyResp := postLegacyDatasource(t, helper, helper.OrgB.Admin, "legacy-over-quota")
	require.Equal(t, http.StatusForbidden, legacyResp.Response.StatusCode, string(legacyResp.Body))
	require.Contains(t, strings.ToLower(string(legacyResp.Body)), "quota")
	require.Equal(t, 1, legacyDatasourceCount(t, helper, helper.OrgB.Admin))

	_, err = client.Create(ctx, datasourceResource("over-quota", true), metav1.CreateOptions{})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "quota")
	require.False(t, apierrors.IsAlreadyExists(err))
	require.Equal(t, 1, legacyDatasourceCount(t, helper, helper.OrgB.Admin), "datasource app create must not store a row past the org quota")

	_, err = client.Get(ctx, "over-quota", metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err), "over-quota datasource must not be readable")
}

func setOrgDataSourceQuota(t *testing.T, helper *apis.K8sTestHelper, orgID int64, limit int64) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"limit": limit})
	require.NoError(t, err)
	resp := apis.DoRequest[map[string]any](helper, apis.RequestParams{
		User:   helper.Org1.Admin,
		Method: http.MethodPut,
		Path:   fmt.Sprintf("/api/orgs/%d/quotas/data_source", orgID),
		Body:   body,
	}, &map[string]any{})
	require.Equal(t, http.StatusOK, resp.Response.StatusCode, string(resp.Body))
}

func postLegacyDatasource(t *testing.T, helper *apis.K8sTestHelper, user apis.User, name string) apis.K8sResponse[map[string]any] {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"name":   name,
		"type":   "grafana-testdata-datasource",
		"access": "proxy",
	})
	require.NoError(t, err)
	return apis.DoRequest[map[string]any](helper, apis.RequestParams{
		User:   user,
		Method: http.MethodPost,
		Path:   "/api/datasources",
		Body:   body,
	}, &map[string]any{})
}

func legacyDatasourceCount(t *testing.T, helper *apis.K8sTestHelper, user apis.User) int {
	t.Helper()
	resp := apis.DoRequest[[]map[string]any](helper, apis.RequestParams{
		User: user,
		Path: "/api/datasources",
	}, &[]map[string]any{})
	require.Equal(t, http.StatusOK, resp.Response.StatusCode, string(resp.Body))
	if resp.Result == nil {
		return 0
	}
	return len(*resp.Result)
}

func datasourceResource(name string, withSecure bool) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "grafana-testdata-datasource.datasource.grafana.app/v0alpha1",
		"kind":       "DataSource",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": map[string]any{
			"title": name,
		},
	}
	if withSecure {
		obj["secure"] = map[string]any{
			"password": map[string]any{
				"create": securePlaceholder,
			},
		}
	}
	return &unstructured.Unstructured{Object: obj}
}
