package quota

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/tests/apis/provisioning/common"
)

// These tests exercise the files API while the repository's saved ResourceQuota
// condition still says the repository is under its cap. The condition is the
// value written at the end of the last pull. A create must be refused from the
// live managed-resource count, and the refused request must not leave a file
// or a Grafana resource behind.
func TestIntegrationProvisioning_FileWritesIgnoreStaleQuotaCondition(t *testing.T) {
	t.Run("writes are refused when the cap was lowered and the saved condition still says within quota", func(t *testing.T) {
		helper, repo, repoPath := syncedRepoAt(t, "lowered", 10, 1)
		require.Equal(t, provisioning.ReasonWithinQuota, resourceQuotaReason(t, helper, repo))

		// The last pull counted two managed resources (one folder and one dashboard)
		// against a cap of 10. Lower the cap underneath that count without another pull.
		helper.SetQuotaStatus(provisioning.QuotaStatus{MaxResourcesPerRepository: 1})
		helper.TriggerRepositoryReconciliation(t, repo)
		helper.WaitForResourceQuotaLimit(t, repo, 1)
		require.Equal(t, provisioning.ReasonWithinQuota, resourceQuotaReason(t, helper, repo),
			"the saved quota condition must still be the last pull result")
		require.Equal(t, 2, managedTotal(t, helper, repo))

		files := editorFiles(helper, repo)
		resp := files.Post(t, "over-cap.json", dashboardBody(t, "over-cap", "Over cap"))
		requireQuotaRefusal(t, resp)
		requireNoCreate(t, helper, repo, repoPath, "over-cap.json", 1, 1)

		folder := files.Post(t, "over-cap-folder/", nil)
		requireQuotaRefusal(t, folder)
		requireNoCreate(t, helper, repo, repoPath, "over-cap-folder", 1, 1)
	})

	t.Run("creates stop at the cap between pulls while the saved condition stays within quota", func(t *testing.T) {
		// Cap 3, live count 2 after the pull. One more dashboard fits; the next create does not.
		helper, repo, repoPath := syncedRepoAt(t, "between", 3, 1)
		require.Equal(t, provisioning.ReasonWithinQuota, resourceQuotaReason(t, helper, repo))
		require.Equal(t, 2, managedTotal(t, helper, repo))

		files := editorFiles(helper, repo)
		first := files.Post(t, "fits.json", dashboardBody(t, "fits", "Fits"))
		require.Equal(t, http.StatusOK, first.StatusCode, "a create that still fits must succeed, body: %s", first.BodyString())
		helper.RequireRepoDashboardCount(t, repo, 2)
		helper.RequireRepoFolderCount(t, repo, 1)
		require.Equal(t, 3, managedTotal(t, helper, repo))
		require.NotContains(t, []string{provisioning.ReasonQuotaReached, provisioning.ReasonQuotaExceeded}, resourceQuotaReason(t, helper, repo),
			"the saved condition is not updated by the file write; the next create has to count live resources")

		second := files.Post(t, "past.json", dashboardBody(t, "past", "Past"))
		requireQuotaRefusal(t, second)
		requireNoCreate(t, helper, repo, repoPath, "past.json", 2, 1)

		folder := files.Post(t, "past-folder/", nil)
		requireQuotaRefusal(t, folder)
		requireNoCreate(t, helper, repo, repoPath, "past-folder", 2, 1)
	})

	t.Run("one request that adds a folder and a dashboard is refused when only one slot remains", func(t *testing.T) {
		helper, repo, repoPath := syncedRepoAt(t, "nested", 3, 1)
		require.Equal(t, provisioning.ReasonWithinQuota, resourceQuotaReason(t, helper, repo))
		require.Equal(t, 2, managedTotal(t, helper, repo))

		// The new directory is a managed folder and the file is a dashboard.
		// One free slot cannot hold both, and neither may be written first.
		files := editorFiles(helper, repo)
		resp := files.Post(t, "nested/over.json", dashboardBody(t, "nested-over", "Nested over"))
		requireQuotaRefusal(t, resp)
		requireNoCreate(t, helper, repo, repoPath, "nested/over.json", 1, 1)
		requireLocalAbsent(t, repoPath, "nested")
	})

	t.Run("overlapping creates cannot pass the cap", func(t *testing.T) {
		helper, repo, repoPath := syncedRepoAt(t, "overlap", 3, 1)
		require.Equal(t, provisioning.ReasonWithinQuota, resourceQuotaReason(t, helper, repo))
		require.Equal(t, 2, managedTotal(t, helper, repo))

		files := editorFiles(helper, repo)
		names := []string{"race-a.json", "race-b.json"}
		bodies := [][]byte{
			dashboardBody(t, "race-a", "Race A"),
			dashboardBody(t, "race-b", "Race B"),
		}
		responses := make([]*common.FilesResponse, len(names))
		var wg sync.WaitGroup
		for i := range names {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				responses[i] = files.Post(t, names[i], bodies[i])
			}(i)
		}
		wg.Wait()

		accepted := 0
		for i, resp := range responses {
			switch resp.StatusCode {
			case http.StatusOK:
				accepted++
			default:
				requireQuotaRefusal(t, resp)
				requireLocalAbsent(t, repoPath, names[i])
				helper.RequireRepoFileNotFound(t, repo, names[i])
			}
		}
		require.LessOrEqual(t, accepted, 1, "one free slot can accept only one create, responses: %+v", statusCodes(responses))
		require.Eventually(t, func() bool {
			return managedTotal(t, helper, repo) <= 3
		}, 5*time.Second, 100*time.Millisecond)
		require.LessOrEqual(t, managedTotal(t, helper, repo), 3)
		require.LessOrEqual(t, len(helper.ListRepoDashboards(t, repo)), 2) // the synced dashboard plus at most the one accepted create
		for i, resp := range responses {
			if resp.StatusCode != http.StatusOK {
				_, err := os.Stat(filepath.Join(repoPath, names[i]))
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		}
	})
}

func syncedRepoAt(t *testing.T, suffix string, maxResources int64, dashboards int) (*common.ProvisioningTestHelper, string, string) {
	t.Helper()
	helper := sharedHelper(t)
	helper.SetQuotaStatus(provisioning.QuotaStatus{MaxResourcesPerRepository: maxResources})

	repo := "stale-quota-" + suffix
	repoPath := filepath.Join(helper.ProvisioningPath, repo)
	copies := map[string]string{}
	if dashboards > 0 {
		copies["../testdata/simple-dashboard.json"] = "dashboard.json"
	}
	helper.CreateLocalRepo(t, common.TestRepo{
		Name:                repo,
		LocalPath:           repoPath,
		SyncTarget:          "folder",
		SyncIntervalSeconds: 86400,
		Workflows:           []string{"write"},
		Copies:              copies,
	})
	helper.RequireRepoDashboardCount(t, repo, dashboards)
	helper.RequireRepoFolderCount(t, repo, 1)
	helper.WaitForQuotaReconciliation(t, repo, provisioning.ReasonWithinQuota)
	return helper, repo, repoPath
}

func editorFiles(helper *common.ProvisioningTestHelper, repo string) *common.FilesClient {
	return helper.NewFilesClient(repo).WithUser("editor:editor")
}

func resourceQuotaReason(t *testing.T, helper *common.ProvisioningTestHelper, repo string) string {
	t.Helper()
	obj, err := helper.Repositories.Resource.Get(t.Context(), repo, metav1.GetOptions{})
	require.NoError(t, err)
	typed := common.MustFromUnstructured[provisioning.Repository](t, obj)
	condition := common.FindCondition(typed.Status.Conditions, provisioning.ConditionTypeResourceQuota)
	require.NotNil(t, condition, "resource quota condition missing")
	return condition.Reason
}

func managedTotal(t *testing.T, helper *common.ProvisioningTestHelper, repo string) int {
	t.Helper()
	return len(helper.ListRepoDashboards(t, repo)) + len(helper.ListRepoFolders(t, repo))
}

func dashboardBody(t *testing.T, name, title string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"apiVersion": "dashboard.grafana.app/v0alpha1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": map[string]any{
			"title": title,
		},
	})
	require.NoError(t, err)
	return body
}

func requireQuotaRefusal(t *testing.T, resp *common.FilesResponse) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "create must be forbidden once the live count is at the cap, body: %s", resp.BodyString())
	require.Contains(t, resp.BodyString(), "quota")
}

func requireNoCreate(t *testing.T, helper *common.ProvisioningTestHelper, repo, repoPath, rel string, dashboards, folders int) {
	t.Helper()
	require.Never(t, func() bool {
		_, err := os.Stat(filepath.Join(repoPath, filepath.FromSlash(trimSlash(rel))))
		if err == nil {
			return true
		}
		return len(helper.ListRepoDashboards(t, repo)) != dashboards || len(helper.ListRepoFolders(t, repo)) != folders
	}, 2*time.Second, 200*time.Millisecond, "refused create must not leave %s or change managed resources", rel)
	helper.RequireRepoDashboardCount(t, repo, dashboards)
	helper.RequireRepoFolderCount(t, repo, folders)
}

func requireLocalAbsent(t *testing.T, repoPath, rel string) {
	t.Helper()
	_, err := os.Stat(filepath.Join(repoPath, filepath.FromSlash(trimSlash(rel))))
	require.ErrorIs(t, err, os.ErrNotExist, "%s was written before the create was refused", rel)
}

func trimSlash(rel string) string {
	for len(rel) > 0 && (rel[len(rel)-1] == '/' || rel[len(rel)-1] == '\\') {
		rel = rel[:len(rel)-1]
	}
	return rel
}

func statusCodes(responses []*common.FilesResponse) []int {
	codes := make([]int, len(responses))
	for i, resp := range responses {
		if resp != nil {
			codes[i] = resp.StatusCode
		}
	}
	return codes
}
