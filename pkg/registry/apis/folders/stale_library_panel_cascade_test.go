package folders

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/endpoints/request"

	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/cleaner"
	"github.com/grafana/grafana/pkg/services/libraryelements"
	"github.com/grafana/grafana/pkg/services/librarypanels"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// These tests pin the security property for library panels whose stored folder_uid
// names a different folder than folder_id. folder_id is the identifier the folder-uid
// repair rewrites folder_uid from. A caller who can force-delete only the folder named
// by the stale uid must not remove a panel that authoritatively belongs to a folder
// they cannot edit, including when cascade delete runs as the service identity.

const (
	staleDeleteOrgID        = int64(1)
	staleDeletableFolderUID = "deletable-folder"
	stalePrivateFolderUID   = "private-folder"
	stalePrivateFolderID    = int64(77)
	staleVictimPanelUID     = "panel-in-private-folder"
	staleBystanderPanelUID  = "panel-untouched"
	staleBystanderFolderUID = "bystander-folder"
	staleBystanderFolderID  = int64(88)
)

func TestIntegration_StaleFolderUIDLibraryPanelDelete(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	t.Run("cascade force-delete keeps panels owned by a folder the caller cannot edit", func(t *testing.T) {
		setKubernetesFolderCascadeDeleteToggle(t, true)
		env := newStaleLibraryPanelEnv(t)
		// The caller is allowed to force-delete the folder the stale uid names, and is
		// not allowed to edit the folder folder_id points at.
		require.True(t, env.canWriteFolder(t, staleDeletableFolderUID))
		require.False(t, env.canWriteFolder(t, stalePrivateFolderUID))

		store := &fakeFolderStorage{existing: map[string]*foldersv1.Folder{
			staleDeletableFolderUID: newFolder(staleDeletableFolderUID),
		}}
		s := &cascadeDeleteStorage{
			Storage:         store,
			searcher:        &fakeCascadeSearcher{},
			dashboardClient: nilDashboardClient,
			variableClient:  nilVariableClient,
			contentsDeleter: env.cleaner,
			// The k8s preflight allows this caller to delete the folder and its contents.
			// The library-panel rows are then removed under the service identity.
			accessClient: &recordingAccessClient{},
		}

		ctx := request.WithNamespace(context.Background(), "default")
		ctx = identity.WithRequester(ctx, env.caller)
		_, _, _ = s.Delete(ctx, staleDeletableFolderUID, nil, forceDelete())

		require.True(t, env.panelExists(t, staleVictimPanelUID),
			"library panel whose folder_id is a folder the caller cannot edit must survive cascade delete of the stale folder uid")
		require.Equal(t, stalePrivateFolderID, env.panelFolderID(t, staleVictimPanelUID))
		require.True(t, env.panelExists(t, staleBystanderPanelUID))
	})

	t.Run("folder content delete keeps panels owned by a folder the caller cannot edit", func(t *testing.T) {
		env := newStaleLibraryPanelEnv(t)
		require.True(t, env.canWriteFolder(t, staleDeletableFolderUID))
		require.False(t, env.canWriteFolder(t, stalePrivateFolderUID))

		// folder.Service.Delete passes the signed-in user into LibraryPanelService.DeleteInFolders
		// before any dashboard cleanup. Same rows, caller's own identity.
		ctx := identity.WithRequester(context.Background(), env.caller)
		_ = env.panels.DeleteInFolders(ctx, staleDeleteOrgID, []string{staleDeletableFolderUID}, env.caller)

		require.True(t, env.panelExists(t, staleVictimPanelUID),
			"library panel whose folder_id is a folder the caller cannot edit must survive deletion of the stale folder uid")
		require.Equal(t, stalePrivateFolderID, env.panelFolderID(t, staleVictimPanelUID))
		require.True(t, env.panelExists(t, staleBystanderPanelUID))
	})

	t.Run("caller without write on the stale folder cannot delete the panel", func(t *testing.T) {
		env := newStaleLibraryPanelEnv(t)
		nobody := staleFolderCaller(map[string][]string{})
		require.False(t, env.canWriteFolderAs(t, nobody, staleDeletableFolderUID))
		require.False(t, env.canWriteFolderAs(t, nobody, stalePrivateFolderUID))

		ctx := identity.WithRequester(context.Background(), nobody)
		err := env.panels.DeleteInFolders(ctx, staleDeleteOrgID, []string{staleDeletableFolderUID}, nobody)
		require.Error(t, err)
		require.True(t, env.panelExists(t, staleVictimPanelUID))
		require.True(t, env.panelExists(t, staleBystanderPanelUID))
	})
}

type staleLibraryPanelEnv struct {
	store   db.DB
	caller  identity.Requester
	ac      accesscontrol.AccessControl
	panels  librarypanels.LibraryPanelService
	cleaner *cleaner.ContentsCleaner
}

func newStaleLibraryPanelEnv(t *testing.T) *staleLibraryPanelEnv {
	t.Helper()
	store := db.NewTestStore(t)
	insertStaleLibraryPanel(t, store, staleVictimPanelUID, stalePrivateFolderID, staleDeletableFolderUID)
	insertStaleLibraryPanel(t, store, staleBystanderPanelUID, staleBystanderFolderID, staleBystanderFolderUID)

	// No dashboard references the panel, so the connection guard does not stop the delete.
	// DashboardServiceImpl.GetDashboardsByLibraryPanelUID returns an empty slice in that case.
	dashboardsSvc := dashboards.NewFakeDashboardService(t)
	dashboardsSvc.On("GetDashboardsByLibraryPanelUID", mock.Anything, mock.Anything, mock.Anything).
		Return([]*dashboards.DashboardRef{}, nil).Maybe()

	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	lib := libraryelements.ProvideService(
		setting.NewCfg(), store, nil, nil, featuremgmt.WithFeatures(), ac, dashboardsSvc, nil, nil,
	)
	panels := librarypanels.LibraryPanelService{LibraryElementService: lib}
	caller := staleFolderCaller(map[string][]string{
		folder.ActionFoldersWrite:  {folder.ScopeFoldersProvider.GetResourceScopeUID(staleDeletableFolderUID)},
		folder.ActionFoldersDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID(staleDeletableFolderUID)},
	})
	return &staleLibraryPanelEnv{
		store:   store,
		caller:  caller,
		ac:      ac,
		panels:  panels,
		cleaner: cleaner.NewContentsCleaner(panels),
	}
}

func staleFolderCaller(permissions map[string][]string) *identity.StaticRequester {
	return &identity.StaticRequester{
		UserID:  42,
		OrgID:   staleDeleteOrgID,
		OrgRole: identity.RoleViewer,
		Permissions: map[int64]map[string][]string{
			staleDeleteOrgID: permissions,
		},
	}
}

func (e *staleLibraryPanelEnv) canWriteFolder(t *testing.T, folderUID string) bool {
	t.Helper()
	return e.canWriteFolderAs(t, e.caller, folderUID)
}

func (e *staleLibraryPanelEnv) canWriteFolderAs(t *testing.T, user identity.Requester, folderUID string) bool {
	t.Helper()
	allowed, err := e.ac.Evaluate(context.Background(), user, accesscontrol.EvalPermission(
		folder.ActionFoldersWrite, folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID)))
	require.NoError(t, err)
	return allowed
}

func insertStaleLibraryPanel(t *testing.T, store db.DB, uid string, folderID int64, folderUID string) {
	t.Helper()
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Exec(`INSERT INTO library_element
			(org_id, folder_id, folder_uid, uid, name, kind, type, description, model, version, created, created_by, updated, updated_by)
			VALUES (?, ?, ?, ?, ?, 1, 'timeseries', '', '{}', 1, '2024-01-01', 1, '2024-01-01', 1)`,
			staleDeleteOrgID, folderID, folderUID, uid, uid)
		return err
	})
	require.NoError(t, err)
}

func (e *staleLibraryPanelEnv) panelExists(t *testing.T, uid string) bool {
	t.Helper()
	var count int64
	err := e.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL("SELECT COUNT(*) FROM library_element WHERE org_id=? AND uid=?", staleDeleteOrgID, uid).Get(&count)
		return err
	})
	require.NoError(t, err)
	return count == 1
}

func (e *staleLibraryPanelEnv) panelFolderID(t *testing.T, uid string) int64 {
	t.Helper()
	var ids []int64
	err := e.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL("SELECT folder_id FROM library_element WHERE org_id=? AND uid=?", staleDeleteOrgID, uid).Find(&ids)
	})
	require.NoError(t, err)
	require.Len(t, ids, 1)
	return ids[0]
}
