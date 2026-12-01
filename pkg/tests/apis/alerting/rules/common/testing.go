package common

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"

	"github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	dashboardV0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
)

// ToK8sNoDataState converts a legacy NoDataState into its k8s enum equivalent for
// use in test expectations. The legacy and k8s enums differ (e.g. legacy "OK" vs
// k8s "Ok"), so a raw cast produces a value the OpenAPI schema validator rejects.
func ToK8sNoDataState(state ngmodels.NoDataState) v0alpha1.AlertRuleNoDataState {
	s, err := alertrule.ConvertToK8sNoDataState(state)
	if err != nil {
		panic(err)
	}
	return s
}

// ToK8sExecErrState converts a legacy ExecutionErrorState into its k8s enum
// equivalent for use in test expectations. See ToK8sNoDataState for why.
func ToK8sExecErrState(state ngmodels.ExecutionErrorState) v0alpha1.AlertRuleExecErrState {
	s, err := alertrule.ConvertToK8sExecErrState(state)
	if err != nil {
		panic(err)
	}
	return s
}

func NewAlertRuleClient(t *testing.T, user apis.User) *apis.TypedClient[v0alpha1.AlertRule, v0alpha1.AlertRuleList] {
	t.Helper()

	client, err := dynamic.NewForConfig(user.NewRestConfig())
	require.NoError(t, err)

	return &apis.TypedClient[v0alpha1.AlertRule, v0alpha1.AlertRuleList]{
		Client: client.Resource(
			v0alpha1.AlertRuleKind().GroupVersionResource()).Namespace("default"),
	}
}

func NewRecordingRuleClient(t *testing.T, user apis.User) *apis.TypedClient[v0alpha1.RecordingRule, v0alpha1.RecordingRuleList] {
	t.Helper()

	client, err := dynamic.NewForConfig(user.NewRestConfig())
	require.NoError(t, err)

	return &apis.TypedClient[v0alpha1.RecordingRule, v0alpha1.RecordingRuleList]{
		Client: client.Resource(
			v0alpha1.RecordingRuleKind().GroupVersionResource()).Namespace("default"),
	}
}

func NewRuleSequenceClient(t *testing.T, user apis.User) *apis.TypedClient[v0alpha1.RuleSequence, v0alpha1.RuleSequenceList] {
	t.Helper()

	client, err := dynamic.NewForConfig(user.NewRestConfig())
	require.NoError(t, err)

	return &apis.TypedClient[v0alpha1.RuleSequence, v0alpha1.RuleSequenceList]{
		Client: client.Resource(
			v0alpha1.RuleSequenceKind().GroupVersionResource()).Namespace("default"),
	}
}

func GetTestHelperWithRuleSequences(t *testing.T) *apis.K8sTestHelper {
	return apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{})
}

func NewFolderClient(t *testing.T, user apis.User) *apis.TypedClient[folders.Folder, folders.FolderList] {
	t.Helper()

	client, err := dynamic.NewForConfig(user.NewRestConfig())
	require.NoError(t, err)

	return &apis.TypedClient[folders.Folder, folders.FolderList]{
		Client: client.Resource(
			folders.FolderKind().GroupVersionResource()).Namespace("default"),
	}
}

func GetTestHelper(t *testing.T) *apis.K8sTestHelper {
	return apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{})
}

func CreateTestFolder(t *testing.T, helper *apis.K8sTestHelper, folderUID string) {
	ctx := context.Background()
	folderClient := NewFolderClient(t, helper.Org1.Admin)

	folder := &folders.Folder{
		ObjectMeta: v1.ObjectMeta{
			Name:      folderUID,
			Namespace: "default",
		},
		Spec: folders.FolderSpec{
			Title: "Test Folder",
		},
	}

	_, err := folderClient.Create(ctx, folder, v1.CreateOptions{})
	require.NoError(t, err)
}

// CreateTestDashboard creates a dashboard with the given panels, so that alert rules can be linked to its panels.
func CreateTestDashboard(t *testing.T, helper *apis.K8sTestHelper, uid string, folderUID string, panelIDs ...int64) {
	t.Helper()
	client := helper.GetResourceClient(apis.ResourceClientArgs{
		User:      helper.Org1.Admin,
		Namespace: "default",
		GVR:       dashboardV0.DashboardResourceInfo.GroupVersionResource(),
	})
	panels := make([]any, 0, len(panelIDs))
	for _, id := range panelIDs {
		panels = append(panels, map[string]any{"id": id, "type": "timeseries"})
	}
	typeMeta := dashboardV0.DashboardResourceInfo.TypeMeta()
	dashboard := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": typeMeta.APIVersion,
		"kind":       typeMeta.Kind,
		"metadata": map[string]any{
			"name":        uid,
			"annotations": map[string]any{"grafana.app/folder": folderUID},
		},
		"spec": map[string]any{"title": uid, "panels": panels},
	}}
	_, err := client.Resource.Create(context.Background(), dashboard, v1.CreateOptions{})
	require.NoError(t, err)
}
