package correlations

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

const (
	managedBySourceUID = "managed-by-source"
	managedByTargetUID = "managed-by-target"
	managedBySourceTyp = "testdata"
)

// TestIntegrationEditorManagedByAnnotationDoesNotProvisionCorrelation locks the
// rule that an organization user cannot freeze a correlation by setting
// metadata.annotations["grafana.app/managedBy"].
//
// Both feature flags that install the correlations app are covered. For each
// flag, an Editor creates a Correlation through the Kubernetes API. The same
// object without the annotation must be accepted, which shows the Editor is
// authorized and the payload is valid. With the annotation set to either the
// classic file-provisioning manager kind or any other non-empty value, the
// secure outcomes are: the API rejects the create and stores nothing, or the
// create is stored and an organization admin can still update and delete it
// through the Kubernetes API and the legacy HTTP API. The Editor who created
// it must also still be able to update and delete it through the Kubernetes API.
//
// An update that adds the annotation to an existing correlation is covered too.
// These assertions fail while a non-empty annotation is copied into the
// provisioned column.
func TestIntegrationEditorManagedByAnnotationDoesNotProvisionCorrelation(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	flags := []string{
		featuremgmt.FlagKubernetesCorrelations,
		featuremgmt.FlagGrafanaCorrelationsSkipLegacy,
	}
	annotations := []string{
		"classic-file-provisioning",
		"editor-supplied",
	}

	for _, flag := range flags {
		t.Run(flag, func(t *testing.T) {
			helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
				DisableAnonymous:     true,
				EnableFeatureToggles: []string{flag},
				UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
					"correlations.correlations.grafana.app": {
						DualWriterMode: grafanarest.Mode0,
					},
				},
			})
			helper.CreateDS(&datasources.AddDataSourceCommand{
				OrgID: helper.Org1.OrgID,
				Name:  managedBySourceUID,
				UID:   managedBySourceUID,
				Type:  managedBySourceTyp,
			})
			helper.CreateDS(&datasources.AddDataSourceCommand{
				OrgID: helper.Org1.OrgID,
				Name:  managedByTargetUID,
				UID:   managedByTargetUID,
				Type:  managedBySourceTyp,
			})

			kind := correlationsV0.CorrelationKind()
			editor := helper.GetResourceClient(apis.ResourceClientArgs{
				User: helper.Org1.Editor,
				GVR:  kind.GroupVersionResource(),
			})
			admin := helper.GetResourceClient(apis.ResourceClientArgs{
				User: helper.Org1.Admin,
				GVR:  kind.GroupVersionResource(),
			})

			// The Editor can create a correlation when the annotation is absent.
			// That is the baseline the attack needs, and it proves the object
			// shape below is accepted.
			control, err := editor.Resource.Create(context.Background(), newCorrelation("control", "control-"+flag, ""), metav1.CreateOptions{})
			require.NoError(t, err, "editor create without grafana.app/managedBy")
			requireMutable(t, helper, editor, admin, control)
			require.NoError(t, admin.Resource.Delete(context.Background(), control.GetName(), metav1.DeleteOptions{}))

			for _, annotation := range annotations {
				t.Run(annotation, func(t *testing.T) {
					t.Run("admin kubernetes update", func(t *testing.T) {
						created := createAnnotated(t, editor, "k8s-admin-update", annotation)
						if created == nil {
							return
						}
						requireKubernetesUpdate(t, admin, created, "admin-k8s-edited")
					})
					t.Run("admin kubernetes delete", func(t *testing.T) {
						created := createAnnotated(t, editor, "k8s-admin-delete", annotation)
						if created == nil {
							return
						}
						requireKubernetesDelete(t, admin, created.GetName())
					})
					t.Run("editor kubernetes update", func(t *testing.T) {
						created := createAnnotated(t, editor, "k8s-editor-update", annotation)
						if created == nil {
							return
						}
						requireKubernetesUpdate(t, editor, created, "editor-k8s-edited")
					})
					t.Run("editor kubernetes delete", func(t *testing.T) {
						created := createAnnotated(t, editor, "k8s-editor-delete", annotation)
						if created == nil {
							return
						}
						requireKubernetesDelete(t, editor, created.GetName())
					})
					t.Run("admin legacy http update", func(t *testing.T) {
						created := createAnnotated(t, editor, "http-admin-update", annotation)
						if created == nil {
							return
						}
						requireLegacyProvisionedFalse(t, helper, created.GetName())
						res := apis.DoRequest(helper, apis.RequestParams{
							User:   helper.Org1.Admin,
							Method: http.MethodPatch,
							Path:   fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", managedBySourceUID, created.GetName()),
							Body:   []byte(`{"label":"admin-http-edited"}`),
						}, &correlations.UpdateCorrelationResponseBody{})
						require.Equal(t, http.StatusOK, res.Response.StatusCode, "admin legacy update of a user-annotated correlation: %s", res.Body)
						require.NotNil(t, res.Result)
						require.False(t, res.Result.Result.Provisioned)
						require.Equal(t, "admin-http-edited", res.Result.Result.Label)
					})
					t.Run("admin legacy http delete", func(t *testing.T) {
						created := createAnnotated(t, editor, "http-admin-delete", annotation)
						if created == nil {
							return
						}
						requireLegacyProvisionedFalse(t, helper, created.GetName())
						res := apis.DoRequest(helper, apis.RequestParams{
							User:   helper.Org1.Admin,
							Method: http.MethodDelete,
							Path:   fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", managedBySourceUID, created.GetName()),
						}, &correlations.DeleteCorrelationResponseBody{})
						require.Equal(t, http.StatusOK, res.Response.StatusCode, "admin legacy delete of a user-annotated correlation: %s", res.Body)
						gone := apis.DoRequest(helper, apis.RequestParams{
							User:   helper.Org1.Admin,
							Method: http.MethodGet,
							Path:   fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", managedBySourceUID, created.GetName()),
						}, &correlations.Correlation{})
						require.Equal(t, http.StatusNotFound, gone.Response.StatusCode, "deleted correlation must not remain: %s", gone.Body)
					})
					t.Run("editor update adds annotation", func(t *testing.T) {
						created, err := editor.Resource.Create(context.Background(), newCorrelation("update-adds", "update-adds-"+annotation, ""), metav1.CreateOptions{})
						require.NoError(t, err)
						anns := created.GetAnnotations()
						if anns == nil {
							anns = map[string]string{}
						}
						anns[utils.AnnoKeyManagerKind] = annotation
						created.SetAnnotations(anns)
						updated, err := editor.Resource.Update(context.Background(), created, metav1.UpdateOptions{})
						require.NoError(t, err, "adding grafana.app/managedBy on update must not be rejected as provisioned")
						requireLegacyProvisionedFalse(t, helper, updated.GetName())
						requireKubernetesUpdate(t, admin, updated, "admin-after-annotation-update")
						requireKubernetesDelete(t, admin, updated.GetName())
					})
				})
			}
		})
	}
}

// createAnnotated submits a correlation whose grafana.app/managedBy annotation
// is the supplied value. A rejected create is secure only when no row was stored.
// A stored object is returned for the caller to prove it is still mutable.
func createAnnotated(t *testing.T, editor *apis.K8sResourceClient, name, annotation string) *unstructured.Unstructured {
	t.Helper()
	label := name + "-" + annotation
	created, err := editor.Resource.Create(context.Background(), newCorrelation(name, label, annotation), metav1.CreateOptions{})
	if err != nil {
		list, listErr := editor.Resource.List(context.Background(), metav1.ListOptions{})
		require.NoError(t, listErr)
		for _, item := range list.Items {
			got, _, _ := unstructured.NestedString(item.Object, "spec", "label")
			require.NotEqual(t, label, got, "rejected create left a correlation behind: %v", err)
		}
		return nil
	}
	require.Equal(t, label, labelOf(t, created))
	return created
}

func requireMutable(t *testing.T, helper *apis.K8sTestHelper, editor, admin *apis.K8sResourceClient, created *unstructured.Unstructured) {
	t.Helper()
	requireLegacyProvisionedFalse(t, helper, created.GetName())
	requireKubernetesUpdate(t, editor, created, "editor-edited-control")
	current, err := admin.Resource.Get(context.Background(), created.GetName(), metav1.GetOptions{})
	require.NoError(t, err)
	requireKubernetesUpdate(t, admin, current, "admin-edited-control")
}

func requireLegacyProvisionedFalse(t *testing.T, helper *apis.K8sTestHelper, name string) {
	t.Helper()
	res := apis.DoRequest(helper, apis.RequestParams{
		User:   helper.Org1.Admin,
		Method: http.MethodGet,
		Path:   fmt.Sprintf("/api/datasources/uid/%s/correlations/%s", managedBySourceUID, name),
	}, &correlations.Correlation{})
	require.Equal(t, http.StatusOK, res.Response.StatusCode, "legacy get: %s", res.Body)
	require.NotNil(t, res.Result)
	require.False(t, res.Result.Provisioned, "user-supplied %s must not be stored as provisioned: %s", utils.AnnoKeyManagerKind, res.Body)
}

func requireKubernetesUpdate(t *testing.T, client *apis.K8sResourceClient, current *unstructured.Unstructured, label string) {
	t.Helper()
	obj := current.DeepCopy()
	require.NoError(t, unstructured.SetNestedField(obj.Object, label, "spec", "label"))
	updated, err := client.Resource.Update(context.Background(), obj, metav1.UpdateOptions{})
	require.NoError(t, err, "kubernetes update must succeed for a correlation created with %s", utils.AnnoKeyManagerKind)
	require.Equal(t, label, labelOf(t, updated))
}

func requireKubernetesDelete(t *testing.T, client *apis.K8sResourceClient, name string) {
	t.Helper()
	err := client.Resource.Delete(context.Background(), name, metav1.DeleteOptions{})
	require.NoError(t, err, "kubernetes delete must succeed for a correlation created with %s", utils.AnnoKeyManagerKind)
	_, getErr := client.Resource.Get(context.Background(), name, metav1.GetOptions{})
	// Legacy storage returns the service's not-found error. The apiserver does not
	// map that error onto a Kubernetes NotFound status.
	require.Error(t, getErr)
	require.True(t, apierrors.IsNotFound(getErr) || strings.Contains(getErr.Error(), "not found"), "deleted correlation must be gone, got %v", getErr)
}

func labelOf(t *testing.T, obj *unstructured.Unstructured) string {
	t.Helper()
	label, ok, err := unstructured.NestedString(obj.Object, "spec", "label")
	require.NoError(t, err)
	require.True(t, ok)
	return label
}

func newCorrelation(name, label, managedBy string) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "correlations.grafana.app/v0alpha1",
		"kind":       "Correlation",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": map[string]any{
			"label": label,
			"type":  "query",
			"source": map[string]any{
				"group": managedBySourceTyp,
				"name":  managedBySourceUID,
			},
			"target": map[string]any{
				"group": managedBySourceTyp,
				"name":  managedByTargetUID,
			},
			"config": map[string]any{
				"field":  "message",
				"target": map[string]any{},
			},
		},
	}
	if managedBy != "" {
		obj["metadata"].(map[string]any)["annotations"] = map[string]any{
			utils.AnnoKeyManagerKind: managedBy,
		}
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	out := &unstructured.Unstructured{}
	if err := out.UnmarshalJSON(raw); err != nil {
		panic(err)
	}
	return out
}
