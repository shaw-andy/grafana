package libraryelements

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// unreadableModelBytes is large enough that copying it into the process dominates
// the list handler's other allocations, and small enough to keep the test cheap.
const unreadableModelBytes = 8 << 20

const unreadableModelMarker = "unreadable-library-panel-model"

// TestIntegrationLibraryElementListDoesNotMaterializeUnreadableModels covers
// GET /api/library-elements. A viewer who only holds library.panels:read on the
// general folder is allowed through the unscoped route check, and the list must
// still return only panels that viewer can read. Adding a library panel in a
// folder the viewer cannot read must not cause the list to copy that panel's
// stored model into the process, including when the caller repeats the request
// and when the page size is smaller than the number of panels.
func TestIntegrationLibraryElementListDoesNotMaterializeUnreadableModels(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sc := setupTestScenario(t)
	general := &folder.Folder{ID: 0, OrgID: sc.user.OrgID, UID: accesscontrol.GeneralFolderUID, Title: "General"}
	sc.folderSvc.AddFolder(general)

	visibleModel := []byte(`{"type":"text","description":"visible","title":"Visible"}`)
	createLibraryElementForTest(t, sc, general, "a-visible", visibleModel)

	viewer := viewerWithGeneralFolderRead(sc.user.OrgID)
	hideFoldersFromList(sc, general.UID)
	sc.reqContext.Req.URL = &url.URL{Path: "/api/library-elements", RawQuery: "perPage=1"}
	sc.reqContext.Req.Form = nil
	useRequester(sc, viewer)

	allowed, err := sc.service.AccessControl.Evaluate(context.Background(), viewer, accesscontrol.EvalPermission(ActionLibraryPanelsRead))
	require.NoError(t, err)
	require.True(t, allowed, "viewer library.panels:read on the general folder must satisfy the list route check")

	before := listLibraryElements(t, sc)
	require.Equal(t, int64(1), before.TotalCount)
	require.Len(t, before.Elements, 1)
	require.Equal(t, "a-visible", before.Elements[0].Name)
	baseline := allocatedBy(func() {
		listLibraryElements(t, sc)
	})

	private := &folder.Folder{ID: 9, OrgID: sc.user.OrgID, UID: "private-folder-uid", Title: "Private"}
	payload := unreadablePanelModel()
	useRequester(sc, adminFromScenario(t, sc))
	sc.folderSvc.AddFolder(private)
	createLibraryElementForTest(t, sc, private, "z-hidden", payload)
	hideFoldersFromList(sc, general.UID)
	useRequester(sc, viewer)

	var listed libraryElementsSearchResult
	extra := allocatedBy(func() {
		listed = listLibraryElements(t, sc)
	})
	require.Equal(t, int64(1), listed.TotalCount, "count must include only panels the viewer can read")
	require.Len(t, listed.Elements, 1)
	require.Equal(t, "a-visible", listed.Elements[0].Name)
	require.NotContains(t, string(mustJSON(t, listed)), unreadableModelMarker)

	// A second request must not keep copying the unreadable model either.
	repeat := allocatedBy(func() {
		again := listLibraryElements(t, sc)
		require.Equal(t, int64(1), again.TotalCount)
		require.NotContains(t, string(mustJSON(t, again)), unreadableModelMarker)
	})

	// Half the stored model: one scan of that model is already larger (a run of
	// the unfixed handler copied it twice and allocated about twice this size).
	// A fixed handler may allocate less than the baseline once caches are warm,
	// so the difference is signed.
	limit := int64(len(payload)) / 2
	require.Less(t, int64(extra)-int64(baseline), limit,
		"listing library panels allocated %d extra bytes after a %d-byte model was stored in a folder the viewer cannot read (baseline %d, with model %d)",
		int64(extra)-int64(baseline), len(payload), baseline, extra)
	require.Less(t, int64(repeat)-int64(baseline), limit,
		"repeating the list allocated %d extra bytes for a %d-byte model the viewer cannot read (baseline %d, repeat %d)",
		int64(repeat)-int64(baseline), len(payload), baseline, repeat)
}

func viewerWithGeneralFolderRead(orgID int64) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  2,
		OrgID:   orgID,
		OrgRole: org.RoleViewer,
		Login:   "viewer",
		Name:    "Viewer",
		Permissions: map[int64]map[string][]string{
			orgID: {
				ActionLibraryPanelsRead: {
					folder.ScopeFoldersProvider.GetResourceScopeUID(accesscontrol.GeneralFolderUID),
				},
			},
		},
	}
}

func adminFromScenario(t *testing.T, sc scenarioContext) *user.SignedInUser {
	t.Helper()
	admin := sc.user
	return &admin
}

func useRequester(sc scenarioContext, requester *user.SignedInUser) {
	sc.reqContext.SignedInUser = requester
	sc.reqContext.IsSignedIn = true
	ctx := identity.WithRequester(sc.reqContext.Req.Context(), requester)
	sc.reqContext.Req = sc.reqContext.Req.WithContext(ctx)
}

// hideFoldersFromList leaves only the folders the viewer is allowed to see in
// the folder service results that build the library-panel folder tree.
func hideFoldersFromList(sc scenarioContext, visibleUIDs ...string) {
	allowed := map[string]struct{}{}
	for _, uid := range visibleUIDs {
		allowed[uid] = struct{}{}
	}
	filtered := make([]*folder.Folder, 0, len(sc.folderSvc.ExpectedFolders))
	for _, f := range sc.folderSvc.ExpectedFolders {
		if f == nil {
			continue
		}
		if _, ok := allowed[f.UID]; ok {
			filtered = append(filtered, f)
		}
	}
	sc.folderSvc.ExpectedFolders = filtered
}

func createLibraryElementForTest(t *testing.T, sc scenarioContext, parent *folder.Folder, name string, panelModel []byte) {
	t.Helper()
	folderUID := parent.UID
	if parent.UID == accesscontrol.GeneralFolderUID {
		folderUID = ""
	}
	command := getCreateCommandWithModel(parent.ID, folderUID, name, model.PanelElement, panelModel)
	sc.reqContext.Req.Body = mockRequestBody(command)
	sc.reqContext.Req.Header.Set("Content-Type", "application/json")
	sc.reqContext.Req.ContentLength = int64(len(mustJSON(t, command)))
	resp := sc.service.createHandler(sc.reqContext)
	require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))
}

func listLibraryElements(t *testing.T, sc scenarioContext) libraryElementsSearchResult {
	t.Helper()
	resp := sc.service.getAllHandler(sc.reqContext)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))
	var result libraryElementsSearch
	require.NoError(t, json.Unmarshal(resp.Body(), &result))
	return result.Result
}

func unreadablePanelModel() []byte {
	payload := strings.Repeat("x", unreadableModelBytes)
	return []byte(`{"type":"text","description":"hidden","title":"Hidden","marker":"` + unreadableModelMarker + `","payload":"` + payload + `"}`)
}

func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}
