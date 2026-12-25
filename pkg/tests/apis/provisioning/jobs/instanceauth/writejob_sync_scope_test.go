package instanceauth

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/tests/apis/provisioning/common"
)

// Delete and move jobs on the configured branch sync only the paths they change.
// Other differences between the repository and Grafana are left for a pull,
// which the editor running the job is not allowed to start.
func TestIntegrationProvisioning_DeleteJobSyncsOnlyDeletedPaths(t *testing.T) {
	helper := sharedHelper(t)
	const repo = "delete-job-sync-scope"
	setupRepoWithRestrictedFolder(t, helper, repo)

	job := postEditorJob(t, helper, repo, provisioning.JobSpec{
		Action: provisioning.JobActionDelete,
		Delete: &provisioning.DeleteJobOptions{Paths: []string{"team-a/allowed.json"}},
	})
	helper.AwaitJobSuccess(t, job)

	helper.RequireDashboardsNotFound(t, "allowed-dash")
	requireRestrictedFolderUnchanged(t, helper)
}

func TestIntegrationProvisioning_MoveJobSyncsOnlyMovedPaths(t *testing.T) {
	helper := sharedHelper(t)
	const repo = "move-job-sync-scope"
	setupRepoWithRestrictedFolder(t, helper, repo)

	job := postEditorJob(t, helper, repo, provisioning.JobSpec{
		Action: provisioning.JobActionMove,
		Move: &provisioning.MoveJobOptions{
			Paths:      []string{"team-a/allowed.json"},
			TargetPath: "team-a/archive/",
		},
	})
	helper.AwaitJobSuccess(t, job)

	common.RequireRepoManagedDashboard(t, helper.DashboardsV1, "allowed-dash", repo, "team-a/archive/allowed.json")
	requireRestrictedFolderUnchanged(t, helper)
}

// setupRepoWithRestrictedFolder syncs a write-enabled repository where editors
// can change team-a but not team-b, then changes team-b in the repository
// without syncing it.
func setupRepoWithRestrictedFolder(t *testing.T, helper *common.ProvisioningTestHelper, repo string) {
	t.Helper()
	helper.WriteToProvisioningPath(t, "team-a/_folder.json", common.FolderBody(t, "team-a-uid", "Team A"))
	helper.WriteToProvisioningPath(t, "team-a/archive/_folder.json", common.FolderBody(t, "team-a-archive-uid", "Archive"))
	helper.WriteToProvisioningPath(t, "team-b/_folder.json", common.FolderBody(t, "team-b-uid", "Team B"))
	helper.WriteToProvisioningPath(t, "team-a/allowed.json", common.DashboardJSON("allowed-dash", "Allowed", 1))
	helper.WriteToProvisioningPath(t, "team-b/removed.json", common.DashboardJSON("removed-dash", "Removed", 1))
	helper.WriteToProvisioningPath(t, "team-b/kept.json", common.DashboardJSON("kept-dash", "Kept", 1))

	// folderless makes team-a and team-b root folders, so their permissions are
	// not inherited from a repository folder.
	helper.CreateLocalRepo(t, common.TestRepo{
		Name:       repo,
		SyncTarget: "folderless",
		Workflows:  []string{"write"},
	})
	helper.RequireRepoDashboardCount(t, repo, 3)

	common.SetFolderPermissions(t, helper, "team-a-uid",
		common.RolePermission{Role: "Editor", Permission: common.FolderPermissionEdit},
		common.RolePermission{Role: "Admin", Permission: common.FolderPermissionAdmin},
	)
	common.SetFolderPermissions(t, helper, "team-b-uid",
		common.RolePermission{Role: "Admin", Permission: common.FolderPermissionAdmin},
	)

	var statusCode int
	result := helper.EditorREST.Post().
		Namespace("default").
		Resource("repositories").
		Name(repo).
		SubResource("jobs").
		Body(common.AsJSON(provisioning.JobSpec{
			Action: provisioning.JobActionDelete,
			Delete: &provisioning.DeleteJobOptions{Paths: []string{"team-b/removed.json"}},
		})).
		SetHeader("Content-Type", "application/json").
		Do(t.Context()).StatusCode(&statusCode)
	require.Error(t, result.Error(), "editor should not be able to delete from team-b")
	require.NotEqual(t, http.StatusAccepted, statusCode)

	require.NoError(t, os.Remove(filepath.Join(helper.ProvisioningPath, "team-b", "removed.json")))
	helper.WriteToProvisioningPath(t, "team-b/added.json", common.DashboardJSON("added-dash", "Added", 1))
	helper.WriteToProvisioningPath(t, "team-b/kept.json", common.DashboardJSON("kept-dash", "Kept changed", 2))
}

func postEditorJob(t *testing.T, helper *common.ProvisioningTestHelper, repo string, spec provisioning.JobSpec) *unstructured.Unstructured {
	t.Helper()
	var statusCode int
	obj, err := helper.EditorREST.Post().
		Namespace("default").
		Resource("repositories").
		Name(repo).
		SubResource("jobs").
		Body(common.AsJSON(spec)).
		SetHeader("Content-Type", "application/json").
		Do(t.Context()).StatusCode(&statusCode).Get()
	require.NoError(t, err, "editor should be able to create the job")
	require.Equal(t, http.StatusAccepted, statusCode)

	job, ok := obj.(*unstructured.Unstructured)
	require.True(t, ok, "expecting unstructured object, but got %T", obj)
	return job
}

func requireRestrictedFolderUnchanged(t *testing.T, helper *common.ProvisioningTestHelper) {
	t.Helper()
	common.RequireDashboardTitle(t, helper.DashboardsV1, "removed-dash", "Removed")
	common.RequireDashboardTitle(t, helper.DashboardsV1, "kept-dash", "Kept")
	_, err := helper.DashboardsV1.Resource.Get(t.Context(), "added-dash", metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err), "added-dash should not be created, got: %v", err)
}
