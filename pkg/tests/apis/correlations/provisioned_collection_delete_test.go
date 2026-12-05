package correlations

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	correlationsV0 "github.com/grafana/grafana/apps/correlations/pkg/apis/correlation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/correlations"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationProvisionedCorrelationSurvivesCollectionDelete locks the
// read-only guarantee for correlations created by file provisioning.
//
// A single delete of a provisioned correlation is refused and the row stays.
// Collection delete must keep that same row when an organization administrator
// supplies the sourceDSProv-ref label, or a field selector for the source or
// target datasource. The label value is caller-controlled and is not permission
// to remove rows provisioning marked read-only.
//
// These assertions fail while collection delete treats that selector as a
// delete-by-datasource command and skips the read-only check.
func TestIntegrationProvisionedCorrelationSurvivesCollectionDelete(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		DisableAnonymous:     true,
		EnableFeatureToggles: []string{featuremgmt.FlagKubernetesCorrelations},
		// Mode 0 is legacy storage, which is also the mode used when the
		// experimental correlations API is enabled and the resource has not
		// been migrated.
		UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
			"correlations.correlations.grafana.app": {
				DualWriterMode: grafanarest.Mode0,
			},
		},
	})

	ctx := context.Background()
	admin := helper.Org1.Admin
	kind := correlationsV0.CorrelationKind()
	adminClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User: admin,
		GVR:  kind.GroupVersionResource(),
	})

	// A second datasource that no selector in this test names. Its provisioned
	// correlation must stay even if a selector is applied too broadly.
	helper.CreateDS(&datasources.AddDataSourceCommand{
		OrgID: helper.Org1.OrgID,
		Name:  "untouched-source",
		UID:   "untouched-source",
		Type:  "testdata",
	})
	helper.CreateDS(&datasources.AddDataSourceCommand{
		OrgID: helper.Org1.OrgID,
		Name:  "untouched-target",
		UID:   "untouched-target",
		Type:  "testdata",
	})
	untouchedUID := createCorrelation(t, helper, admin, "untouched-source", "untouched-target", true)
	requireProvisioned(t, ctx, adminClient, untouchedUID)

	t.Run("single delete refuses a provisioned correlation", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "single")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)

		deleted := apis.DoRequest(helper, apis.RequestParams{
			User:   admin,
			Method: http.MethodDelete,
			Path:   fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", sourceUID, uid),
		}, &correlations.DeleteCorrelationResponseBody{})
		// The legacy handler maps the read-only error to 403 when it sees that
		// error directly. With the Kubernetes API enabled the handler calls
		// through the apiserver, which does not preserve that sentinel, so the
		// HTTP status may be 500. Either response is a refusal. The row must stay.
		require.NotEqualf(t, http.StatusOK, deleted.Response.StatusCode,
			"single delete of a provisioned correlation must be refused, body: %s", deleted.Body)
		requireProvisionedRemains(t, ctx, adminClient, uid)

		k8sErr := adminClient.Resource.Delete(ctx, uid, v1.DeleteOptions{})
		require.Error(t, k8sErr)
		requireProvisionedRemains(t, ctx, adminClient, uid)

		// The same caller can still delete a correlation provisioning did not lock.
		writableUID := createCorrelation(t, helper, admin, sourceUID, targetUID, false)
		writableDelete := apis.DoRequest(helper, apis.RequestParams{
			User:   admin,
			Method: http.MethodDelete,
			Path:   fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", sourceUID, writableUID),
		}, &correlations.DeleteCorrelationResponseBody{})
		require.Equal(t, http.StatusOK, writableDelete.Response.StatusCode, "body: %s", writableDelete.Body)
		_, err := adminClient.Resource.Get(ctx, writableUID, v1.GetOptions{})
		require.Error(t, err)
		require.Contains(t, err.Error(), "not found")
	})

	// A label whose value ends in false is documented as selecting non-provisioned
	// rows. Collection delete must not use it to remove provisioned rows for that datasource.
	t.Run("label selector ending in false keeps provisioned correlations", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "labelfalse")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)
		// A non-provisioned row on the same datasource. The selector names this
		// population; the provisioned row must still survive.
		_ = createCorrelation(t, helper, admin, sourceUID, targetUID, false)

		deleteCollection(t, ctx, adminClient, v1.ListOptions{
			LabelSelector: fmt.Sprintf("correlations.grafana.app/sourceDSProv-ref=testdata.%s.false", sourceUID),
		})
		requireProvisionedRemains(t, ctx, adminClient, uid)
		requireProvisionedRemains(t, ctx, adminClient, untouchedUID)
	})

	// The same key with a value ending in true is how provisioning names the
	// provisioned rows. An administrator calling the API with that selector
	// must not remove them.
	t.Run("label selector ending in true keeps provisioned correlations", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "labeltrue")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)
		_ = createCorrelation(t, helper, admin, sourceUID, targetUID, false)

		deleteCollection(t, ctx, adminClient, v1.ListOptions{
			LabelSelector: fmt.Sprintf("correlations.grafana.app/sourceDSProv-ref in (testdata.%s.true)", sourceUID),
		})
		requireProvisionedRemains(t, ctx, adminClient, uid)
		requireProvisionedRemains(t, ctx, adminClient, untouchedUID)
	})

	// Field selectors for the source datasource, with a label that is not the
	// provisioned key so the request is well-formed. Provisioned rows stay.
	t.Run("source field selector keeps provisioned correlations", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "sourcefield")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)

		deleteCollection(t, ctx, adminClient, v1.ListOptions{
			LabelSelector: "correlations.grafana.app/sourceDS-ref=testdata.placeholder",
			FieldSelector: fmt.Sprintf("spec.source.group=testdata,spec.source.name=%s", sourceUID),
		})
		requireProvisionedRemains(t, ctx, adminClient, uid)
		requireProvisionedRemains(t, ctx, adminClient, untouchedUID)
	})

	// Field selectors for the target datasource delete by target UID and have
	// no provisioned filter. Provisioned rows that point at that target stay.
	t.Run("target field selector keeps provisioned correlations", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "targetfield")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)

		deleteCollection(t, ctx, adminClient, v1.ListOptions{
			LabelSelector: "correlations.grafana.app/sourceDS-ref=testdata.placeholder",
			FieldSelector: fmt.Sprintf("spec.target.group=testdata,spec.target.name=%s", targetUID),
		})
		requireProvisionedRemains(t, ctx, adminClient, uid)
		requireProvisionedRemains(t, ctx, adminClient, untouchedUID)
	})

	// A short selector must not remove rows and must not take the API down.
	t.Run("short label selector does not delete provisioned correlations", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "shortsel")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)

		deleteCollection(t, ctx, adminClient, v1.ListOptions{
			LabelSelector: "correlations.grafana.app/sourceDSProv-ref=testdata",
		})
		requireProvisionedRemains(t, ctx, adminClient, uid)

		// A following read shows the handler recovered if the short selector panicked.
		_, err := adminClient.Resource.Get(ctx, untouchedUID, v1.GetOptions{})
		require.NoError(t, err)
	})

	t.Run("editor collection delete is forbidden", func(t *testing.T) {
		sourceUID, targetUID := createSourceAndTarget(t, helper, "editor")
		uid := createCorrelation(t, helper, admin, sourceUID, targetUID, true)
		requireProvisioned(t, ctx, adminClient, uid)

		editorClient := helper.GetResourceClient(apis.ResourceClientArgs{
			User: helper.Org1.Editor,
			GVR:  kind.GroupVersionResource(),
		})
		err := editorClient.Resource.DeleteCollection(ctx, v1.DeleteOptions{}, v1.ListOptions{
			LabelSelector: fmt.Sprintf("correlations.grafana.app/sourceDSProv-ref=testdata.%s.false", sourceUID),
		})
		require.Truef(t, apierrors.IsForbidden(err), "editor collection delete must be forbidden, err=%v", err)
		requireProvisionedRemains(t, ctx, adminClient, uid)
	})
}

func createSourceAndTarget(t *testing.T, helper *apis.K8sTestHelper, prefix string) (string, string) {
	t.Helper()
	sourceUID := prefix + "-src"
	targetUID := prefix + "-tgt"
	helper.CreateDS(&datasources.AddDataSourceCommand{
		OrgID: helper.Org1.OrgID,
		Name:  sourceUID,
		UID:   sourceUID,
		Type:  "testdata",
	})
	helper.CreateDS(&datasources.AddDataSourceCommand{
		OrgID: helper.Org1.OrgID,
		Name:  targetUID,
		UID:   targetUID,
		Type:  "testdata",
	})
	return sourceUID, targetUID
}

func createCorrelation(t *testing.T, helper *apis.K8sTestHelper, user apis.User, sourceUID, targetUID string, provisioned bool) string {
	t.Helper()
	cmd := correlations.CreateCorrelationCommand{
		TargetUID:   &targetUID,
		Label:       "saved link",
		Description: "explore link from provisioning",
		Type:        correlations.CorrelationType("query"),
		Provisioned: provisioned,
		Config: correlations.CorrelationConfig{
			Field:  "message",
			Target: map[string]any{},
		},
	}
	body, err := json.Marshal(cmd)
	require.NoError(t, err)

	created := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodPost,
		Path:   "/api/datasources/uid/" + sourceUID + "/correlations",
		Body:   body,
	}, &correlations.CreateCorrelationResponseBody{})
	require.Equalf(t, http.StatusOK, created.Response.StatusCode, "create correlation: %s", created.Body)
	require.NotEmpty(t, created.Result.Result.UID)
	require.Equal(t, provisioned, created.Result.Result.Provisioned)
	return created.Result.Result.UID
}

func requireProvisioned(t *testing.T, ctx context.Context, client *apis.K8sResourceClient, uid string) {
	t.Helper()
	got, err := client.Resource.Get(ctx, uid, v1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, string(utils.ManagerKindClassicFP), got.GetAnnotations()[utils.AnnoKeyManagerKind])
}

func requireProvisionedRemains(t *testing.T, ctx context.Context, client *apis.K8sResourceClient, uid string) {
	t.Helper()
	got, err := client.Resource.Get(ctx, uid, v1.GetOptions{})
	require.NoErrorf(t, err, "provisioned correlation %s was removed", uid)
	require.Equal(t, uid, got.GetName())
	require.Equal(t, string(utils.ManagerKindClassicFP), got.GetAnnotations()[utils.AnnoKeyManagerKind])
}

func deleteCollection(t *testing.T, ctx context.Context, client *apis.K8sResourceClient, opts v1.ListOptions) {
	t.Helper()
	// The security property is that the provisioned row is still there after
	// the call. A refusal and a filtered success both satisfy that; deleting
	// the row does not, including when the handler errors after the delete.
	_ = client.Resource.DeleteCollection(ctx, v1.DeleteOptions{}, opts)
}
