package accesscontrol_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

const staleScopeOrgID int64 = 1

// parentScopeWorld is the folder and dashboard state the real scope resolvers read.
// Moving a dashboard or folder updates this state and nothing else, which is what
// the dashboard save path and folder move path do with the resolver cache.
type parentScopeWorld struct {
	mu         sync.Mutex
	folders    map[string]*folderRecord
	dashboards map[string]*dashRecord
}

type folderRecord struct {
	uid       string
	parentUID string
	title     string
}

type dashRecord struct {
	uid       string
	folderUID string
	title     string
}

func newParentScopeWorld() *parentScopeWorld {
	return &parentScopeWorld{
		folders:    map[string]*folderRecord{},
		dashboards: map[string]*dashRecord{},
	}
}

func (w *parentScopeWorld) addFolder(uid, parentUID, title string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.folders[uid] = &folderRecord{uid: uid, parentUID: parentUID, title: title}
}

func (w *parentScopeWorld) addDashboard(uid, folderUID, title string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dashboards[uid] = &dashRecord{uid: uid, folderUID: folderUID, title: title}
}

func (w *parentScopeWorld) moveDashboard(uid, folderUID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dashboards[uid].folderUID = folderUID
}

func (w *parentScopeWorld) moveFolder(uid, parentUID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.folders[uid].parentUID = parentUID
}

func (w *parentScopeWorld) setDashboardTitle(uid, title string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dashboards[uid].title = title
}

func (w *parentScopeWorld) setFolderTitle(uid, title string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.folders[uid].title = title
}

func (w *parentScopeWorld) dashboard(uid string) (dashRecord, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rec, ok := w.dashboards[uid]
	if !ok {
		return dashRecord{}, false
	}
	return *rec, true
}

func (w *parentScopeWorld) folder(uid string) (folderRecord, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rec, ok := w.folders[uid]
	if !ok {
		return folderRecord{}, false
	}
	return *rec, true
}

func (w *parentScopeWorld) deleteDashboard(uid string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.dashboards, uid)
}

func (w *parentScopeWorld) deleteFolder(uid string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.folders, uid)
}

func (w *parentScopeWorld) getDashboard(_ context.Context, q *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rec := w.dashboards[q.UID]
	if rec == nil {
		return nil, dashboards.ErrDashboardNotFound
	}
	dash := dashboards.NewDashboard(rec.title)
	dash.UID = rec.uid
	dash.FolderUID = rec.folderUID
	dash.OrgID = q.OrgID
	return dash, nil
}

// parentsOf returns the current ancestor chain, nearest parent first, excluding uid itself.
func (w *parentScopeWorld) parentsOf(uid string) []*folder.Folder {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*folder.Folder
	seen := map[string]struct{}{}
	cur := uid
	for {
		rec, ok := w.folders[cur]
		if !ok || rec.parentUID == "" {
			break
		}
		if _, dup := seen[rec.parentUID]; dup {
			break
		}
		seen[rec.parentUID] = struct{}{}
		parent, ok := w.folders[rec.parentUID]
		if !ok {
			break
		}
		out = append(out, &folder.Folder{
			UID:       parent.uid,
			OrgID:     staleScopeOrgID,
			ParentUID: parent.parentUID,
			Title:     parent.title,
		})
		cur = parent.uid
	}
	return out
}

// currentFolders is a folder.Service whose parent list follows parentScopeWorld.
type currentFolders struct {
	*foldertest.FakeService
	world *parentScopeWorld
}

func (f currentFolders) GetParents(_ context.Context, q folder.GetParentsQuery) ([]*folder.Folder, error) {
	if q.UID == accesscontrol.GeneralFolderUID || q.UID == "" {
		return nil, nil
	}
	return f.world.parentsOf(q.UID), nil
}

func newStaleScopeAccessControl(t *testing.T, world *parentScopeWorld) *acimpl.AccessControl {
	t.Helper()
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	dashboardsSvc := &dashboards.FakeDashboardService{}
	dashboardsSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(
		func(ctx context.Context, q *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
			return world.getDashboard(ctx, q)
		},
	)
	folders := currentFolders{FakeService: foldertest.NewFakeService(), world: world}
	ac.RegisterScopeAttributeResolver(dashboards.NewDashboardUIDScopeResolver(dashboardsSvc, folders))
	ac.RegisterScopeAttributeResolver(folder.NewFolderUIDScopeResolver(folders))
	return ac
}

func userWithScopes(actionsToScopes map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:      2,
		OrgID:       staleScopeOrgID,
		Login:       "scoped-user",
		Permissions: map[int64]map[string][]string{staleScopeOrgID: actionsToScopes},
	}
}

func folderAScope() string {
	return folder.ScopeFoldersProvider.GetResourceScopeUID("folder-a")
}

func folderBScope() string {
	return folder.ScopeFoldersProvider.GetResourceScopeUID("folder-b")
}

func doAuthorized(t *testing.T, ac accesscontrol.AccessControl, usr *user.SignedInUser, method, pattern, target string, evaluator accesscontrol.Evaluator, handler func(*contextmodel.ReqContext)) *httptest.ResponseRecorder {
	t.Helper()
	server := web.New()
	server.UseMiddleware(web.Renderer("../../public/views", "[[", "]]"))
	server.Use(contextProvider(func(c *contextmodel.ReqContext) {
		c.SignedInUser = usr
		c.IsSignedIn = true
	}))
	server.Use(accesscontrol.Middleware(ac)(evaluator))
	switch method {
	case http.MethodGet:
		server.Get(pattern, handler)
	case http.MethodDelete:
		server.Delete(pattern, handler)
	case http.MethodPut:
		server.Put(pattern, handler)
	case http.MethodPost:
		server.Post(pattern, handler)
	default:
		t.Fatalf("unsupported method %s", method)
	}
	req, err := http.NewRequest(method, target, nil)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func dashboardUIDEvaluator(action string) accesscontrol.Evaluator {
	scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(accesscontrol.Parameter(":uid"))
	return accesscontrol.EvalPermission(action, scope)
}

func folderUIDEvaluator(action string) accesscontrol.Evaluator {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(accesscontrol.Parameter(":uid"))
	return accesscontrol.EvalPermission(action, scope)
}

func TestDashboardReadIsDeniedAfterItLeavesAnAccessibleFolder(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	const secretTitle = "board-moved-out-of-folder-a"
	world.addDashboard("dash-1", "folder-a", secretTitle)
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		dashboards.ActionDashboardsRead: {folderAScope()},
	})

	handler := func(c *contextmodel.ReqContext) {
		uid := web.Params(c.Req)[":uid"]
		rec, ok := world.dashboard(uid)
		if !ok {
			c.Resp.WriteHeader(http.StatusNotFound)
			return
		}
		// Same trust as HTTPServer.GetDashboard: middleware already authorized this uid.
		c.Resp.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(c.Resp, rec.title)
	}

	before := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), handler)
	require.Equal(t, http.StatusOK, before.Code)
	require.Contains(t, before.Body.String(), secretTitle)

	world.moveDashboard("dash-1", "folder-b")

	after := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), handler)
	require.Equal(t, http.StatusForbidden, after.Code)
	require.NotContains(t, after.Body.String(), secretTitle)
	_, stillThere := world.dashboard("dash-1")
	require.True(t, stillThere)
}

func TestDashboardDeleteIsDeniedAfterItLeavesAnAccessibleFolder(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	world.addDashboard("dash-1", "folder-a", "delete-me")
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		dashboards.ActionDashboardsDelete: {folderAScope()},
	})

	handler := func(c *contextmodel.ReqContext) {
		uid := web.Params(c.Req)[":uid"]
		// Same trust as HTTPServer.DeleteDashboardByUID: no second folder check before delete.
		world.deleteDashboard(uid)
		c.Resp.WriteHeader(http.StatusOK)
	}

	before := doAuthorized(t, ac, usr, http.MethodDelete, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsDelete), handler)
	require.Equal(t, http.StatusOK, before.Code)
	_, deleted := world.dashboard("dash-1")
	require.False(t, deleted)

	world.addDashboard("dash-1", "folder-a", "delete-me")
	// Prime the resolver again, then move. The previous delete removed the dashboard.
	primed := doAuthorized(t, ac, usr, http.MethodDelete, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsDelete), func(c *contextmodel.ReqContext) {
		c.Resp.WriteHeader(http.StatusOK)
	})
	require.Equal(t, http.StatusOK, primed.Code)

	world.moveDashboard("dash-1", "folder-b")

	after := doAuthorized(t, ac, usr, http.MethodDelete, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsDelete), handler)
	require.Equal(t, http.StatusForbidden, after.Code)
	_, stillThere := world.dashboard("dash-1")
	require.True(t, stillThere, "dashboard delete must not run after the dashboard leaves the folder the user can access")
}

func TestDashboardWriteIsDeniedAfterItLeavesAnAccessibleFolder(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	world.addDashboard("dash-1", "folder-a", "original-title")
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		dashboards.ActionDashboardsCreate: {folderAScope()},
		dashboards.ActionDashboardsWrite:  {folderAScope()},
	})

	// POST /api/dashboards/import authorizes dashboards:create with no resource scope,
	// then DashboardServiceImpl.canSaveDashboard evaluates dashboards:write on the
	// dashboard uid. The write lands only when that evaluation allows it.
	handler := func(c *contextmodel.ReqContext) {
		scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID("dash-1")
		allowed, err := ac.Evaluate(c.Req.Context(), c.SignedInUser, accesscontrol.EvalPermission(dashboards.ActionDashboardsWrite, scope))
		if err != nil || !allowed {
			c.Resp.WriteHeader(http.StatusForbidden)
			return
		}
		world.setDashboardTitle("dash-1", "changed-title")
		c.Resp.WriteHeader(http.StatusOK)
	}

	createGate := accesscontrol.EvalPermission(dashboards.ActionDashboardsCreate)
	before := doAuthorized(t, ac, usr, http.MethodPost, "/api/dashboards/import", "/api/dashboards/import", createGate, handler)
	require.Equal(t, http.StatusOK, before.Code)
	rec, _ := world.dashboard("dash-1")
	require.Equal(t, "changed-title", rec.title)

	world.setDashboardTitle("dash-1", "original-title")
	world.moveDashboard("dash-1", "folder-b")

	after := doAuthorized(t, ac, usr, http.MethodPost, "/api/dashboards/import", "/api/dashboards/import", createGate, handler)
	require.Equal(t, http.StatusForbidden, after.Code)
	rec, ok := world.dashboard("dash-1")
	require.True(t, ok)
	require.Equal(t, "original-title", rec.title, "dashboard contents must not change after it leaves the folder the user can write")
}

func TestDashboardInsideMovedFolderIsDenied(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	world.addFolder("folder-child", "folder-a", "Child")
	const secretTitle = "dashboard-in-moved-child"
	world.addDashboard("dash-child", "folder-child", secretTitle)
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		dashboards.ActionDashboardsRead:   {folderAScope()},
		dashboards.ActionDashboardsWrite:  {folderAScope()},
		dashboards.ActionDashboardsDelete: {folderAScope()},
	})

	read := func(c *contextmodel.ReqContext) {
		rec, ok := world.dashboard(web.Params(c.Req)[":uid"])
		if !ok {
			c.Resp.WriteHeader(http.StatusNotFound)
			return
		}
		c.Resp.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(c.Resp, rec.title)
	}

	before := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-child", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), read)
	require.Equal(t, http.StatusOK, before.Code)
	require.Contains(t, before.Body.String(), secretTitle)

	world.moveFolder("folder-child", "folder-b")

	after := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-child", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), read)
	require.Equal(t, http.StatusForbidden, after.Code)
	require.NotContains(t, after.Body.String(), secretTitle)

	deleteHandler := func(c *contextmodel.ReqContext) {
		world.deleteDashboard(web.Params(c.Req)[":uid"])
		c.Resp.WriteHeader(http.StatusOK)
	}
	deleted := doAuthorized(t, ac, usr, http.MethodDelete, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-child", dashboardUIDEvaluator(dashboards.ActionDashboardsDelete), deleteHandler)
	require.Equal(t, http.StatusForbidden, deleted.Code)
	_, stillThere := world.dashboard("dash-child")
	require.True(t, stillThere)

	write := func(c *contextmodel.ReqContext) {
		scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID("dash-child")
		allowed, err := ac.Evaluate(c.Req.Context(), c.SignedInUser, accesscontrol.EvalPermission(dashboards.ActionDashboardsWrite, scope))
		if err != nil || !allowed {
			c.Resp.WriteHeader(http.StatusForbidden)
			return
		}
		world.setDashboardTitle("dash-child", "rewritten")
		c.Resp.WriteHeader(http.StatusOK)
	}
	// The read above already cached dashboards:uid:dash-child. Write must not reuse that parent list.
	written := doAuthorized(t, ac, usr, http.MethodPost, "/api/dashboards/import", "/api/dashboards/import", accesscontrol.EvalPermission(dashboards.ActionDashboardsCreate), write)
	require.Equal(t, http.StatusForbidden, written.Code)
	rec, _ := world.dashboard("dash-child")
	require.Equal(t, secretTitle, rec.title)
}

func TestFolderReadWriteDeleteAreDeniedAfterItLeavesAnAccessibleParent(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	world.addFolder("folder-child", "folder-a", "Child title")
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		folder.ActionFoldersRead:   {folderAScope()},
		folder.ActionFoldersWrite:  {folderAScope()},
		folder.ActionFoldersDelete: {folderAScope()},
	})

	read := func(c *contextmodel.ReqContext) {
		rec, ok := world.folder(web.Params(c.Req)[":uid"])
		if !ok {
			c.Resp.WriteHeader(http.StatusNotFound)
			return
		}
		c.Resp.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(c.Resp, rec.title)
	}
	before := doAuthorized(t, ac, usr, http.MethodGet, "/api/folders/:uid", "/api/folders/folder-child", folderUIDEvaluator(folder.ActionFoldersRead), read)
	require.Equal(t, http.StatusOK, before.Code)
	require.Contains(t, before.Body.String(), "Child title")

	world.moveFolder("folder-child", "folder-b")

	afterRead := doAuthorized(t, ac, usr, http.MethodGet, "/api/folders/:uid", "/api/folders/folder-child", folderUIDEvaluator(folder.ActionFoldersRead), read)
	require.Equal(t, http.StatusForbidden, afterRead.Code)
	require.NotContains(t, afterRead.Body.String(), "Child title")

	write := func(c *contextmodel.ReqContext) {
		world.setFolderTitle(web.Params(c.Req)[":uid"], "renamed-by-stale-user")
		c.Resp.WriteHeader(http.StatusOK)
	}
	afterWrite := doAuthorized(t, ac, usr, http.MethodPut, "/api/folders/:uid", "/api/folders/folder-child", folderUIDEvaluator(folder.ActionFoldersWrite), write)
	require.Equal(t, http.StatusForbidden, afterWrite.Code)
	rec, ok := world.folder("folder-child")
	require.True(t, ok)
	require.Equal(t, "Child title", rec.title)

	deleteHandler := func(c *contextmodel.ReqContext) {
		world.deleteFolder(web.Params(c.Req)[":uid"])
		c.Resp.WriteHeader(http.StatusOK)
	}
	afterDelete := doAuthorized(t, ac, usr, http.MethodDelete, "/api/folders/:uid", "/api/folders/folder-child", folderUIDEvaluator(folder.ActionFoldersDelete), deleteHandler)
	require.Equal(t, http.StatusForbidden, afterDelete.Code)
	_, stillThere := world.folder("folder-child")
	require.True(t, stillThere, "folder delete must not run after the folder leaves the parent the user can access")
}

func TestDirectDashboardGrantStillAllowsAccessAfterMove(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	world.addDashboard("dash-1", "folder-a", "directly-granted")
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsProvider.GetResourceScopeUID("dash-1")},
	})
	handler := func(c *contextmodel.ReqContext) {
		c.Resp.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(c.Resp, "directly-granted")
	}
	before := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), handler)
	require.Equal(t, http.StatusOK, before.Code)

	world.moveDashboard("dash-1", "folder-b")

	after := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), handler)
	require.Equal(t, http.StatusOK, after.Code)
}

func TestNewFolderGrantIsHonoredAfterMoveWhenResolutionWasCached(t *testing.T) {
	world := newParentScopeWorld()
	world.addFolder("folder-a", "", "Folder A")
	world.addFolder("folder-b", "", "Folder B")
	world.addDashboard("dash-1", "folder-a", "now-in-b")
	ac := newStaleScopeAccessControl(t, world)
	usr := userWithScopes(map[string][]string{
		dashboards.ActionDashboardsRead: {folderBScope()},
	})
	handler := func(c *contextmodel.ReqContext) {
		rec, ok := world.dashboard(web.Params(c.Req)[":uid"])
		if !ok {
			c.Resp.WriteHeader(http.StatusNotFound)
			return
		}
		c.Resp.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(c.Resp, rec.title)
	}

	before := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), handler)
	require.Equal(t, http.StatusForbidden, before.Code)

	world.moveDashboard("dash-1", "folder-b")

	after := doAuthorized(t, ac, usr, http.MethodGet, "/api/dashboards/uid/:uid", "/api/dashboards/uid/dash-1", dashboardUIDEvaluator(dashboards.ActionDashboardsRead), handler)
	require.Equal(t, http.StatusOK, after.Code)
	require.Contains(t, after.Body.String(), "now-in-b")
}
