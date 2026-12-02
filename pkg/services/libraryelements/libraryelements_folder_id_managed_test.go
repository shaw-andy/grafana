package libraryelements

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// idFolderService is the folder.Service boundary library elements call.
// Get follows folderimpl.Service.Get: a non-empty UID is resolved before an ID,
// an ID lookup returns the folder stored under that numeric id, and neither
// returns the general folder. ID lookups can be sequenced so a second lookup of
// the same id returns a different folder than the one the caller already checked.
type idFolderService struct {
	*foldertest.FakeService
	byUID      map[string]*folder.Folder
	byID       map[int64]*folder.Folder
	idSequence []*folder.Folder
	idLookups  []*folder.Folder
}

func newIDFolderService(base *foldertest.FakeService, folders ...*folder.Folder) *idFolderService {
	svc := &idFolderService{
		FakeService: base,
		byUID:       map[string]*folder.Folder{},
		byID:        map[int64]*folder.Folder{},
	}
	for _, f := range folders {
		svc.put(f)
	}
	return svc
}

func (s *idFolderService) put(f *folder.Folder) {
	if f == nil {
		return
	}
	s.byUID[f.UID] = f
	if f.ID != 0 {
		s.byID[f.ID] = f
	}
}

func (s *idFolderService) Get(_ context.Context, q *folder.GetFolderQuery) (*folder.Folder, error) {
	if q == nil {
		return nil, dashboards.ErrFolderNotFound
	}
	if q.UID != nil && *q.UID != "" {
		if *q.UID == accesscontrol.GeneralFolderUID {
			return folder.RootFolder, nil
		}
		f, ok := s.byUID[*q.UID]
		if !ok {
			return nil, dashboards.ErrFolderNotFound
		}
		return f, nil
	}
	if q.ID != nil && *q.ID != 0 {
		var f *folder.Folder
		if len(s.idSequence) > 0 {
			f = s.idSequence[0]
			s.idSequence = s.idSequence[1:]
		} else if stored, ok := s.byID[*q.ID]; ok {
			f = stored
		}
		if f == nil {
			return nil, dashboards.ErrFolderNotFound
		}
		s.idLookups = append(s.idLookups, f)
		return f, nil
	}
	general := folder.GeneralFolder
	return &general, nil
}

// recordingAccessControl records the permission evaluators library elements
// pass to Evaluate, then delegates to the real access-control implementation.
type recordingAccessControl struct {
	inner accesscontrol.AccessControl
	evals []string
}

func (r *recordingAccessControl) Evaluate(ctx context.Context, user identity.Requester, evaluator accesscontrol.Evaluator) (bool, error) {
	r.evals = append(r.evals, fmt.Sprintf("%#v", evaluator))
	return r.inner.Evaluate(ctx, user, evaluator)
}

func (r *recordingAccessControl) RegisterScopeAttributeResolver(prefix string, resolver accesscontrol.ScopeAttributeResolver) {
	r.inner.RegisterScopeAttributeResolver(prefix, resolver)
}

func (r *recordingAccessControl) WithoutResolvers() accesscontrol.AccessControl {
	return r.inner.WithoutResolvers()
}

func (r *recordingAccessControl) InvalidateResolverCache(orgID int64, scope string) {
	r.inner.InvalidateResolverCache(orgID, scope)
}

func (r *recordingAccessControl) sawScope(scope string) bool {
	for _, eval := range r.evals {
		if strings.Contains(eval, scope) {
			return true
		}
	}
	return false
}

func TestIntegration_LibraryElement_FolderIDManagedFolder(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const managedID int64 = 42
	managed := &folder.Folder{
		ID:        managedID,
		OrgID:     1,
		UID:       "uid_for_ManagedFolder",
		Title:     "ManagedFolder",
		ManagedBy: utils.ManagerKindRepo,
	}

	t.Run("create with folderId and no folderUid is refused before a row is stored", func(t *testing.T) {
		sc := setupTestScenario(t)
		folders := newIDFolderService(sc.folderSvc, sc.folder, managed)
		sc.service.folderService = folders

		panelUID := util.GenerateShortUID()
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"name":"Managed via folder id","kind":1,"uid":%q,"folderId":%d,"model":{"type":"text","title":"Managed via folder id"}}`,
			panelUID, managedID,
		))
		resp := sc.service.createHandler(sc.reqContext)
		stored := countElements(t, sc, panelUID)

		reader := readerOf(managed.UID)
		getResp := getAs(t, sc, reader, panelUID)

		if resp.Status() != http.StatusConflict {
			t.Errorf("POST /api/library-elements folderId=%d without folderUid: status %d body %s; want 409 %s",
				managedID, resp.Status(), resp.Body(), model.ErrLibraryElementProvisionedFolder.Error())
		} else if !strings.Contains(string(resp.Body()), model.ErrLibraryElementProvisionedFolder.Error()) {
			t.Errorf("conflict body %s does not include %s", resp.Body(), model.ErrLibraryElementProvisionedFolder.Error())
		}
		if stored != 0 {
			t.Errorf("library_element rows for %s = %d; the refused create must not insert a panel", panelUID, stored)
		}
		if getResp.Status() != http.StatusNotFound {
			t.Errorf("reader limited to %s GET /api/library-elements/%s: status %d body %s; want 404 because the panel must not exist",
				managed.UID, panelUID, getResp.Status(), getResp.Body())
		}
	})

	t.Run("patch with folderId and no folderUid does not move the panel", func(t *testing.T) {
		sc := setupTestScenario(t)
		folders := newIDFolderService(sc.folderSvc, sc.folder, managed)
		sc.service.folderService = folders
		created := createInFolder(t, sc, sc.folder)
		before := readStoredFolder(t, sc, created.UID)

		sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": created.UID})
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"kind":1,"version":%d,"folderId":%d}`, created.Version, managedID,
		))
		resp := sc.service.patchHandler(sc.reqContext)

		reader := readerOf(managed.UID)
		getResp := getAs(t, sc, reader, created.UID)
		after := readStoredFolder(t, sc, created.UID)

		if resp.Status() != http.StatusConflict {
			t.Errorf("PATCH folderId=%d without folderUid: status %d body %s; want 409 %s",
				managedID, resp.Status(), resp.Body(), model.ErrLibraryElementProvisionedFolder.Error())
		}
		if after != before {
			t.Errorf("stored folder changed from %+v to %+v; the refused patch must leave the row in place", before, after)
		}
		if getResp.Status() != http.StatusForbidden {
			t.Errorf("reader limited to %s GET status %d body %s; want 403 because the panel stays outside that folder",
				managed.UID, getResp.Status(), getResp.Body())
		}
	})

	t.Run("create authorizes the folder folderId resolves to", func(t *testing.T) {
		sc := setupTestScenario(t)
		other := &folder.Folder{ID: 7, OrgID: 1, UID: "uid_for_OtherFolder", Title: "OtherFolder"}
		folders := newIDFolderService(sc.folderSvc, sc.folder, other)
		sc.service.folderService = folders
		// This grant matches folders:uid: and no real folder. A check against the
		// empty uid therefore succeeds while a check against the resolved folder does not.
		setPermissions(sc, map[string][]string{
			ActionLibraryPanelsCreate: {folder.ScopeFoldersProvider.GetResourceScopeUID("")},
		})

		panelUID := util.GenerateShortUID()
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"name":"Wrong folder","kind":1,"uid":%q,"folderId":%d,"model":{"type":"text","title":"Wrong folder"}}`,
			panelUID, other.ID,
		))
		resp := sc.service.createHandler(sc.reqContext)

		require.Equal(t, http.StatusForbidden, resp.Status(), "body %s", resp.Body())
		require.Zero(t, countElements(t, sc, panelUID), "forbidden create must not insert a panel")
	})

	t.Run("patch authorizes the folder folderId resolves to", func(t *testing.T) {
		sc := setupTestScenario(t)
		dest := &folder.Folder{ID: 8, OrgID: 1, UID: "uid_for_DestFolder", Title: "DestFolder"}
		folders := newIDFolderService(sc.folderSvc, sc.folder, dest)
		sc.service.folderService = folders
		created := createInFolder(t, sc, sc.folder)
		before := readStoredFolder(t, sc, created.UID)
		setPermissions(sc, map[string][]string{
			ActionLibraryPanelsCreate: {folder.ScopeFoldersProvider.GetResourceScopeUID(sc.folder.UID)},
			ActionLibraryPanelsWrite:  {folder.ScopeFoldersProvider.GetResourceScopeUID(sc.folder.UID)},
		})

		sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": created.UID})
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"kind":1,"version":%d,"folderId":%d}`, created.Version, dest.ID,
		))
		resp := sc.service.patchHandler(sc.reqContext)

		require.Equal(t, http.StatusForbidden, resp.Status(), "body %s", resp.Body())
		require.Equal(t, before, readStoredFolder(t, sc, created.UID))
	})

	t.Run("create writes the same folder it checked when a later lookup differs", func(t *testing.T) {
		sc := setupTestScenario(t)
		checked := &folder.Folder{ID: 99, OrgID: 1, UID: "uid_for_CheckedFolder", Title: "CheckedFolder"}
		later := &folder.Folder{ID: 100, OrgID: 1, UID: "uid_for_LaterManaged", Title: "LaterManaged", ManagedBy: utils.ManagerKindRepo}
		folders := newIDFolderService(sc.folderSvc, sc.folder, checked, later)
		folders.idSequence = []*folder.Folder{checked, later, later}
		sc.service.folderService = folders
		rec := &recordingAccessControl{inner: sc.service.AccessControl}
		sc.service.AccessControl = rec
		setPermissions(sc, map[string][]string{
			ActionLibraryPanelsCreate: {folder.ScopeFoldersProvider.GetResourceScopeUID(checked.UID)},
		})

		panelUID := util.GenerateShortUID()
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"name":"Checked folder","kind":1,"uid":%q,"folderId":%d,"model":{"type":"text","title":"Checked folder"}}`,
			panelUID, checked.ID,
		))
		resp := sc.service.createHandler(sc.reqContext)

		require.Equal(t, http.StatusOK, resp.Status(), "body %s", resp.Body())
		require.NotEmpty(t, folders.idLookups, "folderId must be resolved before the insert")
		require.True(t, rec.sawScope(folder.ScopeFoldersProvider.GetResourceScopeUID(checked.UID)),
			"library.panels:create must be checked on %s, evaluations: %v", checked.UID, rec.evals)
		stored := readStoredFolder(t, sc, panelUID)
		require.Equal(t, checked.ID, stored.FolderID)
		require.NotEqual(t, later.UID, stored.FolderUID)
		require.NotEqual(t, later.ID, stored.FolderID)
	})

	t.Run("patch writes the same folder it checked when a later lookup differs", func(t *testing.T) {
		sc := setupTestScenario(t)
		checked := &folder.Folder{ID: 99, OrgID: 1, UID: "uid_for_CheckedFolder", Title: "CheckedFolder"}
		later := &folder.Folder{ID: 100, OrgID: 1, UID: "uid_for_LaterManaged", Title: "LaterManaged", ManagedBy: utils.ManagerKindRepo}
		folders := newIDFolderService(sc.folderSvc, sc.folder, checked, later)
		sc.service.folderService = folders
		created := createInFolder(t, sc, sc.folder)
		folders.idSequence = []*folder.Folder{checked, later, later}
		rec := &recordingAccessControl{inner: sc.service.AccessControl}
		sc.service.AccessControl = rec
		setPermissions(sc, map[string][]string{
			ActionLibraryPanelsCreate: {folder.ScopeFoldersProvider.GetResourceScopeUID(checked.UID)},
			ActionLibraryPanelsWrite:  {folder.ScopeFoldersProvider.GetResourceScopeUID(sc.folder.UID)},
		})

		sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": created.UID})
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"kind":1,"version":%d,"folderId":%d}`, created.Version, checked.ID,
		))
		resp := sc.service.patchHandler(sc.reqContext)

		require.Equal(t, http.StatusOK, resp.Status(), "body %s", resp.Body())
		require.NotEmpty(t, folders.idLookups, "folderId must be resolved before the update")
		require.True(t, rec.sawScope(folder.ScopeFoldersProvider.GetResourceScopeUID(checked.UID)),
			"library.panels:create must be checked on %s, evaluations: %v", checked.UID, rec.evals)
		stored := readStoredFolder(t, sc, created.UID)
		require.Equal(t, checked.ID, stored.FolderID)
		require.NotEqual(t, later.UID, stored.FolderUID)
		require.NotEqual(t, later.ID, stored.FolderID)
	})

	t.Run("provisioning identity can create in a repository-managed folder by folderId", func(t *testing.T) {
		sc := setupTestScenario(t)
		folders := newIDFolderService(sc.folderSvc, sc.folder, managed)
		sc.service.folderService = folders
		ctx, provisioner, err := identity.WithProvisioningIdentity(sc.reqContext.Req.Context(), "default")
		require.NoError(t, err)

		panelUID := util.GenerateShortUID()
		result, err := sc.service.CreateElement(ctx, provisioner, model.CreateLibraryElementCommand{
			UID:      panelUID,
			FolderID: managedID, // nolint:staticcheck
			Name:     "Provisioned by folder id",
			Kind:     int64(model.PanelElement),
			Model:    json.RawMessage(`{"type":"text","title":"Provisioned by folder id"}`),
		})
		require.NoError(t, err)
		require.Equal(t, panelUID, result.UID)
		stored := readStoredFolder(t, sc, panelUID)
		require.Equal(t, managedID, stored.FolderID)
	})

	t.Run("folderId of an ordinary folder still creates the panel there", func(t *testing.T) {
		sc := setupTestScenario(t)
		ordinary := &folder.Folder{ID: 9, OrgID: 1, UID: "uid_for_OrdinaryFolder", Title: "OrdinaryFolder"}
		folders := newIDFolderService(sc.folderSvc, sc.folder, ordinary)
		sc.service.folderService = folders

		panelUID := util.GenerateShortUID()
		sc.reqContext.Req.Body = jsonBody(t, fmt.Sprintf(
			`{"name":"Ordinary folder","kind":1,"uid":%q,"folderId":%d,"model":{"type":"text","title":"Ordinary folder"}}`,
			panelUID, ordinary.ID,
		))
		resp := sc.service.createHandler(sc.reqContext)
		require.Equal(t, http.StatusOK, resp.Status(), "body %s", resp.Body())

		var result libraryElementResult
		require.NoError(t, json.Unmarshal(resp.Body(), &result))
		require.Equal(t, ordinary.UID, result.Result.FolderUID)
		require.Equal(t, ordinary.ID, result.Result.FolderID)
		require.Equal(t, ordinary.ID, readStoredFolder(t, sc, panelUID).FolderID)
	})
}

func jsonBody(t *testing.T, body string) io.ReadCloser {
	t.Helper()
	return io.NopCloser(strings.NewReader(body))
}

func setPermissions(sc scenarioContext, perms map[string][]string) {
	sc.reqContext.SignedInUser.Permissions = map[int64]map[string][]string{
		sc.reqContext.OrgID: perms,
	}
}

func countElements(t *testing.T, sc scenarioContext, uid string) int64 {
	t.Helper()
	var row struct {
		N int64 `xorm:"n"`
	}
	err := sc.sqlStore.WithDbSession(context.Background(), func(session *db.Session) error {
		_, err := session.SQL("SELECT COUNT(*) AS n FROM library_element WHERE uid = ?", uid).Get(&row)
		return err
	})
	require.NoError(t, err)
	return row.N
}

func createInFolder(t *testing.T, sc scenarioContext, f *folder.Folder) model.LibraryElementDTO {
	t.Helper()
	folderUID := f.UID
	created, err := sc.service.CreateElement(sc.reqContext.Req.Context(), sc.reqContext.SignedInUser, model.CreateLibraryElementCommand{
		FolderUID: &folderUID,
		Name:      "Existing Library Panel",
		Kind:      int64(model.PanelElement),
		Model:     json.RawMessage(`{"type":"text","title":"Existing Library Panel"}`),
	})
	require.NoError(t, err)
	return created
}

func readerOf(folderUID string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  2,
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Login:   "folder-reader",
		Name:    "Folder Reader",
		Email:   "folder.reader@test.com",
		Permissions: map[int64]map[string][]string{
			1: {
				ActionLibraryPanelsRead: {folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID)},
			},
		},
	}
}

func getAs(t *testing.T, sc scenarioContext, reader *user.SignedInUser, panelUID string) *capturedResponse {
	t.Helper()
	req := sc.reqContext.Req.Clone(identity.WithRequester(context.Background(), reader))
	req = web.SetURLParams(req, map[string]string{":uid": panelUID})
	resp := sc.service.getHandler(&contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: reader,
	})
	return &capturedResponse{status: resp.Status(), body: resp.Body()}
}

type capturedResponse struct {
	status int
	body   []byte
}

func (r *capturedResponse) Status() int  { return r.status }
func (r *capturedResponse) Body() []byte { return r.body }
