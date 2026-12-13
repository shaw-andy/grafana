package logsdrilldown

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

var logsDrilldownGVR = schema.GroupVersionResource{
	Group:    "logsdrilldown.grafana.app",
	Version:  "v1alpha1",
	Resource: "logsdrilldowns",
}

// TestIntegrationLogsDrilldownCreateNameMatchesCaller checks that a signed-in
// Editor can store logs drilldown settings only under their own user id.
// Create, update, patch, and delete of an object whose name user-id segment
// belongs to someone else must be refused, and that refusal must not leave
// the other user's settings behind.
func TestIntegrationLogsDrilldownCreateNameMatchesCaller(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction: false,
		DisableAnonymous:  true,
		EnableFeatureToggles: []string{
			featuremgmt.FlagKubernetesLogsDrilldown,
		},
	})

	attacker := helper.Org1.Editor
	victim := helper.CreateUser("drilldown-victim", apis.Org1, org.RoleEditor, nil)
	attackerName := settingsName(t, "loki", attacker.Identity.GetUID())
	victimName := settingsName(t, "loki", victim.Identity.GetUID())
	require.NotEqual(t, attackerName, victimName)

	attackerClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User: attacker,
		GVR:  logsDrilldownGVR,
	})
	victimClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User:      victim,
		GVR:       logsDrilldownGVR,
		Namespace: attackerClient.Args.Namespace,
	})
	ctx := context.Background()

	t.Run("editor can store their own settings", func(t *testing.T) {
		planted := []string{"caller-field"}
		obj := logsDrilldownObject(attackerName, planted, true, false, false)
		created, err := attackerClient.Resource.Create(ctx, obj, metav1.CreateOptions{})
		require.NoError(t, err)
		require.Equal(t, attackerName, created.GetName())

		got, err := attackerClient.Resource.Get(ctx, attackerName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, planted, defaultFields(t, got))
		require.Equal(t, true, specBool(t, got, "prettifyJSON"))
	})

	t.Run("editor cannot create settings under another user id", func(t *testing.T) {
		planted := []string{"planted-by-attacker"}
		obj := logsDrilldownObject(victimName, planted, true, true, true)
		created, err := attackerClient.Resource.Create(ctx, obj, metav1.CreateOptions{})
		require.Error(t, err)
		require.Nil(t, created)
		requireStoredSettingsAbsent(t, ctx, victimClient, victimName, planted)
	})

	t.Run("editor cannot update another user's settings", func(t *testing.T) {
		serviceName := settingsName(t, "update", victim.Identity.GetUID())
		original := []string{"victim-update-field"}
		created := mustCreate(t, ctx, victimClient, logsDrilldownObject(serviceName, original, false, false, false))

		created.Object["spec"] = map[string]any{
			"defaultFields":      []any{"replaced-by-attacker"},
			"prettifyJSON":       true,
			"wrapLogMessage":     true,
			"interceptDismissed": true,
		}
		_, err := attackerClient.Resource.Update(ctx, created, metav1.UpdateOptions{})
		require.Error(t, err)

		got, err := victimClient.Resource.Get(ctx, serviceName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, original, defaultFields(t, got))
		require.Equal(t, false, specBool(t, got, "prettifyJSON"))
	})

	t.Run("editor cannot patch another user's settings", func(t *testing.T) {
		serviceName := settingsName(t, "patch", victim.Identity.GetUID())
		original := []string{"victim-patch-field"}
		mustCreate(t, ctx, victimClient, logsDrilldownObject(serviceName, original, false, true, false))

		patch := []byte(`{"spec":{"defaultFields":["patched-by-attacker"],"prettifyJSON":true,"wrapLogMessage":false,"interceptDismissed":true}}`)
		_, err := attackerClient.Resource.Patch(ctx, serviceName, types.MergePatchType, patch, metav1.PatchOptions{})
		require.Error(t, err)

		got, err := victimClient.Resource.Get(ctx, serviceName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, original, defaultFields(t, got))
		require.Equal(t, false, specBool(t, got, "prettifyJSON"))
		require.Equal(t, true, specBool(t, got, "wrapLogMessage"))
	})

	t.Run("editor cannot delete another user's settings", func(t *testing.T) {
		serviceName := settingsName(t, "delete", victim.Identity.GetUID())
		original := []string{"victim-delete-field"}
		mustCreate(t, ctx, victimClient, logsDrilldownObject(serviceName, original, false, false, true))

		err := attackerClient.Resource.Delete(ctx, serviceName, metav1.DeleteOptions{})
		require.Error(t, err)

		got, err := victimClient.Resource.Get(ctx, serviceName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, original, defaultFields(t, got))
		require.Equal(t, true, specBool(t, got, "interceptDismissed"))
	})
}

func settingsName(t *testing.T, service, userUID string) string {
	t.Helper()
	parts := strings.Split(userUID, ":")
	require.Len(t, parts, 2)
	require.NotEmpty(t, parts[1])
	require.NotContains(t, parts[1], ":")
	return service + ":" + parts[1]
}

func logsDrilldownObject(name string, fields []string, prettify, wrap, dismissed bool) *unstructured.Unstructured {
	fieldValues := make([]any, len(fields))
	for i, field := range fields {
		fieldValues[i] = field
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": logsDrilldownGVR.Group + "/" + logsDrilldownGVR.Version,
		"kind":       "LogsDrilldown",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": map[string]any{
			"defaultFields":      fieldValues,
			"prettifyJSON":       prettify,
			"wrapLogMessage":     wrap,
			"interceptDismissed": dismissed,
		},
	}}
}

func mustCreate(t *testing.T, ctx context.Context, client *apis.K8sResourceClient, obj *unstructured.Unstructured) *unstructured.Unstructured {
	t.Helper()
	created, err := client.Resource.Create(ctx, obj, metav1.CreateOptions{})
	require.NoError(t, err)
	return created
}

func requireStoredSettingsAbsent(t *testing.T, ctx context.Context, client *apis.K8sResourceClient, name string, planted []string) {
	t.Helper()
	got, err := client.Resource.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return
	}
	require.NoError(t, err)
	require.NotEqual(t, planted, defaultFields(t, got))
}

func defaultFields(t *testing.T, obj *unstructured.Unstructured) []string {
	t.Helper()
	fields, found, err := unstructured.NestedStringSlice(obj.Object, "spec", "defaultFields")
	require.NoError(t, err)
	require.True(t, found)
	return fields
}

func specBool(t *testing.T, obj *unstructured.Unstructured, field string) bool {
	t.Helper()
	value, found, err := unstructured.NestedBool(obj.Object, "spec", field)
	require.NoError(t, err)
	require.True(t, found)
	return value
}
