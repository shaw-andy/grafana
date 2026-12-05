package folder

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationConcurrentFolderMovesCannotCycle creates two root folders and
// moves each under the other at the same time. The cycle check reads the
// destination's parents and then saves a different folder, so both checks can
// observe the pre-move tree. The saved parents must not point at each other.
// Re-reading the destination outside the write does not pass this test. The two
// saves are issued together, and each one reads parents before its own save, so
// a second lookup that is not in the same critical section as the save still
// observes the pre-move tree.
func TestIntegrationConcurrentFolderMovesCannotCycle(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	if !db.IsTestDbSQLite() {
		t.Skip("test only on sqlite for now")
	}

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction:    true,
		DisableAnonymous:     true,
		APIServerStorageType: "unified",
	})

	// An editor can create root folders, and the move of one under the other is
	// rejected. The concurrent moves below use the org admin, the default role
	// that is allowed to move a folder under another folder.
	assertEditorMoveDenied(t, helper)

	admin := helper.GetResourceClient(apis.ResourceClientArgs{
		User: helper.Org1.Admin,
		GVR:  gvr,
	})

	const attempts = 25
	for attempt := 0; attempt < attempts; attempt++ {
		uidA := util.GenerateShortUID()
		uidB := util.GenerateShortUID()
		createRootFolder(t, helper, uidA, fmt.Sprintf("Cycle A %d", attempt))
		createRootFolder(t, helper, uidB, fmt.Sprintf("Cycle B %d", attempt))

		// Read both before either move so each request carries the current
		// resource version of its own folder. The other folder is a different
		// record, so that version does not cover the destination's parents.
		objA, err := admin.Resource.Get(context.Background(), uidA, metav1.GetOptions{})
		require.NoError(t, err)
		objB, err := admin.Resource.Get(context.Background(), uidB, metav1.GetOptions{})
		require.NoError(t, err)

		var start sync.WaitGroup
		start.Add(2)
		var finished sync.WaitGroup
		finished.Add(2)
		errs := make([]error, 2)

		move := func(i int, obj *unstructured.Unstructured, parent string) {
			defer finished.Done()
			start.Done()
			start.Wait()
			updated := obj.DeepCopy()
			annotations := updated.GetAnnotations()
			if annotations == nil {
				annotations = map[string]string{}
			}
			annotations[utils.AnnoKeyFolder] = parent
			updated.SetAnnotations(annotations)
			_, errs[i] = admin.Resource.Update(context.Background(), updated, metav1.UpdateOptions{})
		}

		go move(0, objA, uidB)
		go move(1, objB, uidA)
		finished.Wait()

		storedA, err := admin.Resource.Get(context.Background(), uidA, metav1.GetOptions{})
		require.NoError(t, err)
		storedB, err := admin.Resource.Get(context.Background(), uidB, metav1.GetOptions{})
		require.NoError(t, err)
		parentA := storedA.GetAnnotations()[utils.AnnoKeyFolder]
		parentB := storedB.GetAnnotations()[utils.AnnoKeyFolder]

		if parentA == uidB && parentB == uidA {
			t.Fatalf("concurrent moves stored a parent cycle between %s and %s (attempt %d, errors %v, %v)", uidA, uidB, attempt, errs[0], errs[1])
		}

		// A rejected move is a bad request or a conflict on that same folder.
		// Anything else means the editor never reached the cycle check.
		for _, moveErr := range errs {
			if moveErr == nil {
				continue
			}
			require.Truef(t, apierrors.IsBadRequest(moveErr) || apierrors.IsConflict(moveErr) || apierrors.IsInvalid(moveErr),
				"admin move failed before the cycle check: %v", moveErr)
		}
	}
}

func assertEditorMoveDenied(t *testing.T, helper *apis.K8sTestHelper) {
	t.Helper()
	uidA := util.GenerateShortUID()
	uidB := util.GenerateShortUID()
	createRootFolderAs(t, helper, helper.Org1.Editor, uidA, "Editor A")
	createRootFolderAs(t, helper, helper.Org1.Editor, uidB, "Editor B")

	editor := helper.GetResourceClient(apis.ResourceClientArgs{
		User: helper.Org1.Editor,
		GVR:  gvr,
	})
	objA, err := editor.Resource.Get(context.Background(), uidA, metav1.GetOptions{})
	require.NoError(t, err)
	updated := objA.DeepCopy()
	annotations := updated.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[utils.AnnoKeyFolder] = uidB
	updated.SetAnnotations(annotations)
	_, err = editor.Resource.Update(context.Background(), updated, metav1.UpdateOptions{})
	require.Error(t, err)

	storedA, err := editor.Resource.Get(context.Background(), uidA, metav1.GetOptions{})
	require.NoError(t, err)
	require.NotEqual(t, uidB, storedA.GetAnnotations()[utils.AnnoKeyFolder])
}

func createRootFolder(t *testing.T, helper *apis.K8sTestHelper, uid, title string) {
	t.Helper()
	createRootFolderAs(t, helper, helper.Org1.Admin, uid, title)
}

func createRootFolderAs(t *testing.T, helper *apis.K8sTestHelper, user apis.User, uid, title string) {
	t.Helper()
	payload := fmt.Sprintf(`{"title":%q,"uid":%q}`, title, uid)
	created := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodPost,
		Path:   "/api/folders",
		Body:   []byte(payload),
	}, &folder.Folder{})
	require.NotNil(t, created.Response)
	require.Equalf(t, http.StatusOK, created.Response.StatusCode, "create folder %s: %s", uid, created.Body)
}
