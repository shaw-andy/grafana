package integration

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8stypes "k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

const (
	operatorTitle    = "Operator locked overview"
	operatorPanel    = "operator panel"
	operatorLink     = "https://operator.example/runbook"
	operatorChecksum = "operator-file-checksum"
	attackerTitle    = "Attacker overview"
	attackerPanel    = "attacker panel"
	attackerLink     = "https://attacker.example/collected"
)

// lockedManagerKinds are the managers unified storage accepts on update without
// reading AllowsEdits. Repo-managed resources are rejected on a different path
// and are not part of this property.
func lockedManagerKinds() []utils.ManagerKind {
	return []utils.ManagerKind{
		utils.ManagerKindClassicFP,                  //nolint:staticcheck
		utils.ManagerKindClassicAPI,                 //nolint:staticcheck
		utils.ManagerKindClassicConvertedPrometheus, //nolint:staticcheck
		utils.ManagerKindPlugin,
		utils.ManagerKindKubectl,
		utils.ManagerKindTerraform,
	}
}

// TestIntegrationProvisionedDashboardEditLock is the spec for the provisioned
// dashboard edit lock. It fails while an Editor (or Admin) can change a
// dashboard whose stored manager disallows edits, or can remove that manager,
// through the dashboard.grafana.app API. Viewers must keep reading the
// operator's panels and links. The same writes are allowed when the stored
// manager allows edits.
func TestIntegrationProvisionedDashboardEditLock(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		DisableAnonymous: true,
	})
	t.Cleanup(func() {
		helper.Shutdown()
	})
	apis.AwaitZanzanaReconcileNext(t, helper)

	admin := getResourceClient(t, helper, helper.Org1.Admin, getDashboardGVR())
	editor := getResourceClient(t, helper, helper.Org1.Editor, getDashboardGVR())
	viewer := getResourceClient(t, helper, helper.Org1.Viewer, getDashboardGVR())

	for _, kind := range lockedManagerKinds() {
		t.Run(string(kind), func(t *testing.T) {
			t.Run("editor put of changed spec keeps the stored lock", func(t *testing.T) {
				name := createLockedDashboard(t, helper, admin, kind, false)
				current := mustGetDashboard(t, editor, name)
				mutated := current.DeepCopy()
				setAttackerSpec(t, mutated)
				_, err := editor.Resource.Update(context.Background(), mutated, metav1.UpdateOptions{})
				require.Error(t, err)
				requireOperatorDashboard(t, viewer, name, kind)
			})

			t.Run("editor put that removes the manager is still a locked update", func(t *testing.T) {
				name := createLockedDashboard(t, helper, admin, kind, false)
				current := mustGetDashboard(t, editor, name)
				mutated := current.DeepCopy()
				stripManagerAnnotations(mutated)
				setAttackerSpec(t, mutated)
				_, err := editor.Resource.Update(context.Background(), mutated, metav1.UpdateOptions{})
				require.Error(t, err)
				requireOperatorDashboard(t, viewer, name, kind)
			})

			t.Run("editor put that claims edits are allowed does not override the stored lock", func(t *testing.T) {
				name := createLockedDashboard(t, helper, admin, kind, false)
				current := mustGetDashboard(t, editor, name)
				mutated := current.DeepCopy()
				markManaged(t, mutated, kind, true)
				setAttackerSpec(t, mutated)
				_, err := editor.Resource.Update(context.Background(), mutated, metav1.UpdateOptions{})
				require.Error(t, err)
				requireOperatorDashboard(t, viewer, name, kind)
			})

			t.Run("editor merge patch of the spec is a locked update", func(t *testing.T) {
				name := createLockedDashboard(t, helper, admin, kind, false)
				patch := []byte(`{"spec":{"title":"` + attackerTitle + `","panels":[{"id":1,"type":"text","title":"` + attackerPanel + `"}],"links":[{"title":"attacker","url":"` + attackerLink + `","type":"link"}]}}`)
				_, err := editor.Resource.Patch(context.Background(), name, k8stypes.MergePatchType, patch, metav1.PatchOptions{})
				require.Error(t, err)
				requireOperatorDashboard(t, viewer, name, kind)
			})

			t.Run("editor delete of a locked dashboard leaves it in place", func(t *testing.T) {
				name := createLockedDashboard(t, helper, admin, kind, false)
				err := editor.Resource.Delete(context.Background(), name, metav1.DeleteOptions{})
				require.Error(t, err)
				requireOperatorDashboard(t, viewer, name, kind)
			})

			t.Run("editor put is stored when the manager allows edits", func(t *testing.T) {
				name := createLockedDashboard(t, helper, admin, kind, true)
				current := mustGetDashboard(t, editor, name)
				mutated := current.DeepCopy()
				setAttackerSpec(t, mutated)
				updated, err := editor.Resource.Update(context.Background(), mutated, metav1.UpdateOptions{})
				require.NoError(t, err)
				require.NotNil(t, updated)
				seen := mustGetDashboard(t, viewer, name)
				title, panel, link := specContent(t, seen)
				require.Equal(t, attackerTitle, title)
				require.Equal(t, attackerPanel, panel)
				require.Equal(t, attackerLink, link)
			})
		})
	}

	t.Run("admin put is rejected for a classic file lock", func(t *testing.T) {
		name := createLockedDashboard(t, helper, admin, utils.ManagerKindClassicFP, false) //nolint:staticcheck
		current := mustGetDashboard(t, admin, name)
		mutated := current.DeepCopy()
		setAttackerSpec(t, mutated)
		_, err := admin.Resource.Update(context.Background(), mutated, metav1.UpdateOptions{})
		require.Error(t, err)
		requireOperatorDashboard(t, viewer, name, utils.ManagerKindClassicFP) //nolint:staticcheck
	})

	t.Run("viewer put does not change a locked dashboard", func(t *testing.T) {
		name := createLockedDashboard(t, helper, admin, utils.ManagerKindClassicFP, false) //nolint:staticcheck
		current := mustGetDashboard(t, viewer, name)
		mutated := current.DeepCopy()
		setAttackerSpec(t, mutated)
		_, err := viewer.Resource.Update(context.Background(), mutated, metav1.UpdateOptions{})
		require.Error(t, err)
		requireOperatorDashboard(t, viewer, name, utils.ManagerKindClassicFP) //nolint:staticcheck
	})
}

func createLockedDashboard(t *testing.T, helper *apis.K8sTestHelper, admin *apis.K8sResourceClient, kind utils.ManagerKind, allowsEdits bool) string {
	t.Helper()

	created, err := createDashboard(t, admin, operatorTitle, nil, nil, helper)
	require.NoError(t, err)
	name := created.GetName()
	t.Cleanup(func() {
		zero := int64(0)
		_ = admin.Resource.Delete(context.Background(), name, metav1.DeleteOptions{GracePeriodSeconds: &zero})
	})

	current := mustGetDashboard(t, admin, name)
	setOperatorSpec(t, current)
	markManaged(t, current, kind, allowsEdits)
	locked, err := admin.Resource.Update(context.Background(), current, metav1.UpdateOptions{})
	require.NoError(t, err)

	title, panel, link := specContent(t, locked)
	require.Equal(t, operatorTitle, title)
	require.Equal(t, operatorPanel, panel)
	require.Equal(t, operatorLink, link)
	meta, err := utils.MetaAccessor(locked)
	require.NoError(t, err)
	mgr, managed := meta.GetManagerProperties()
	require.True(t, managed)
	require.Equal(t, kind, mgr.Kind)
	require.Equal(t, allowsEdits, mgr.AllowsEdits)
	src, ok := meta.GetSourceProperties()
	require.True(t, ok)
	require.Equal(t, operatorChecksum, src.Checksum)
	return name
}

func markManaged(t *testing.T, obj *unstructured.Unstructured, kind utils.ManagerKind, allowsEdits bool) {
	t.Helper()
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	meta.SetManagerProperties(utils.ManagerProperties{
		Kind:        kind,
		Identity:    "file-provider",
		AllowsEdits: allowsEdits,
	})
	meta.SetSourceProperties(utils.SourceProperties{
		Path:            "dashboards/locked.json",
		Checksum:        operatorChecksum,
		TimestampMillis: 1700000000000,
	})
}

func stripManagerAnnotations(obj *unstructured.Unstructured) {
	ann := obj.GetAnnotations()
	if ann == nil {
		return
	}
	for _, key := range []string{
		utils.AnnoKeyManagerKind,
		utils.AnnoKeyManagerIdentity,
		utils.AnnoKeyManagerAllowsEdits,
		utils.AnnoKeyManagerSuspended,
		utils.AnnoKeySourcePath,
		utils.AnnoKeySourceChecksum,
		utils.AnnoKeySourceTimestamp,
	} {
		delete(ann, key)
	}
	obj.SetAnnotations(ann)
}

func setOperatorSpec(t *testing.T, obj *unstructured.Unstructured) {
	t.Helper()
	setSpec(t, obj, operatorTitle, operatorPanel, operatorLink)
}

func setAttackerSpec(t *testing.T, obj *unstructured.Unstructured) {
	t.Helper()
	setSpec(t, obj, attackerTitle, attackerPanel, attackerLink)
}

func setSpec(t *testing.T, obj *unstructured.Unstructured, title, panel, link string) {
	t.Helper()
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	require.NoError(t, meta.SetSpec(map[string]any{
		"title":         title,
		"schemaVersion": int64(42),
		"panels": []any{
			map[string]any{
				"id":    int64(1),
				"type":  "text",
				"title": panel,
			},
		},
		"links": []any{
			map[string]any{
				"title": panel,
				"url":   link,
				"type":  "link",
			},
		},
	}))
}

func mustGetDashboard(t *testing.T, client *apis.K8sResourceClient, name string) *unstructured.Unstructured {
	t.Helper()
	obj, err := client.Resource.Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, obj)
	return obj
}

func requireOperatorDashboard(t *testing.T, viewer *apis.K8sResourceClient, name string, kind utils.ManagerKind) {
	t.Helper()
	seen := mustGetDashboard(t, viewer, name)
	title, panel, link := specContent(t, seen)
	require.Equal(t, operatorTitle, title)
	require.Equal(t, operatorPanel, panel)
	require.Equal(t, operatorLink, link)
	require.NotEqual(t, attackerTitle, title)
	require.NotEqual(t, attackerPanel, panel)
	require.NotEqual(t, attackerLink, link)

	meta, err := utils.MetaAccessor(seen)
	require.NoError(t, err)
	mgr, managed := meta.GetManagerProperties()
	require.True(t, managed)
	require.Equal(t, kind, mgr.Kind)
	require.False(t, mgr.AllowsEdits)
	src, ok := meta.GetSourceProperties()
	require.True(t, ok)
	require.Equal(t, operatorChecksum, src.Checksum)
}

func specContent(t *testing.T, obj *unstructured.Unstructured) (title, panel, link string) {
	t.Helper()
	var ok bool
	title, ok, _ = unstructured.NestedString(obj.Object, "spec", "title")
	require.True(t, ok)
	panels, ok, err := unstructured.NestedSlice(obj.Object, "spec", "panels")
	require.NoError(t, err)
	require.True(t, ok)
	require.NotEmpty(t, panels)
	panelMap, ok := panels[0].(map[string]any)
	require.True(t, ok)
	panel, ok = panelMap["title"].(string)
	require.True(t, ok)
	links, ok, err := unstructured.NestedSlice(obj.Object, "spec", "links")
	require.NoError(t, err)
	require.True(t, ok)
	require.NotEmpty(t, links)
	linkMap, ok := links[0].(map[string]any)
	require.True(t, ok)
	link, ok = linkMap["url"].(string)
	require.True(t, ok)
	return title, panel, link
}
