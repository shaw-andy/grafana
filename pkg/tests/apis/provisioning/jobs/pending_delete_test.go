package jobs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/tests/apis/provisioning/common"
)

// TestIntegrationProvisioning_JobPendingDeleteLabel_SkipsExecution verifies that
// when a repository carries the pending-delete label a submitted job is claimed by
// the driver but exits early without performing any real work.
//
// The observable proof is that a pull job does NOT delete a Grafana dashboard even
// though the backing file has been removed from disk – something a real pull would do.
func TestIntegrationProvisioning_JobPendingDeleteLabel_SkipsExecution(t *testing.T) {
	helper := sharedHelper(t)

	const repoName = "pending-delete-skip-job"

	// Create a local repository with one dashboard and run the initial sync so
	// the resource is present in Grafana.
	helper.CreateLocalRepo(t, common.TestRepo{
		Name:       repoName,
		SyncTarget: "folder",
		Copies: map[string]string{
			"../testdata/all-panels.json": "dashboard.json",
		},
	})

	helper.RequireRepoDashboardCount(t, repoName, 1)
	helper.RequireRepoFolderCount(t, repoName, 1)

	// Label the repository as pending-delete BEFORE removing the file from disk.
	// The repository was created with sync enabled, so a controller-triggered pull
	// could otherwise run in the window between the file removal and the label
	// update and delete the dashboard this test expects preserved.
	helper.SetPendingDeleteLabel(t, "repositories", repoName)

	// Remove the file from disk now that the label is set. A real pull job would
	// propagate this deletion to Grafana; a skipped job must leave the dashboard intact.
	err := os.Remove(filepath.Join(helper.ProvisioningPath, "dashboard.json"))
	require.NoError(t, err)

	// Submit a pull job. Without the pending-delete skip this would sync the
	// repository and delete the dashboard that no longer exists on disk.
	job := helper.TriggerJobAndWaitForComplete(t, repoName, provisioning.JobSpec{
		Action: provisioning.JobActionPull,
		Pull:   &provisioning.SyncJobOptions{},
	})

	// The job must still complete (not hang or error), but it was skipped so
	// state should be a warning with no actual work done.
	jobState := common.MustNestedString(job.Object, "status", "state")
	require.Equal(t, string(provisioning.JobStateWarning), jobState,
		"skipped job should complete with a warning")

	// The dashboard must still exist because the pull was skipped.
	helper.RequireRepoDashboardCount(t, repoName, 1)

	// Sanity-check: once the platform removes the label the next pull runs
	// normally and removes the dashboard that is no longer on disk.
	helper.ClearPendingDeleteLabel(t, "repositories", repoName)

	helper.TriggerJobAndWaitForSuccess(t, repoName, provisioning.JobSpec{
		Action: provisioning.JobActionPull,
		Pull:   &provisioning.SyncJobOptions{},
	})

	helper.RequireRepoDashboardCount(t, repoName, 0)
}
