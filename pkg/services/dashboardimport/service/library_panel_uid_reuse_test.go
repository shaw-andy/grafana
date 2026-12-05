package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboardimport"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/libraryelements"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/librarypanels"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/plugindashboards"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tests/testsuite"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const (
	attackerFolderUID   = "atkfolder"
	attackerFolderID    = int64(4)
	restrictedFolderUID = "restricted"
	restrictedFolderID  = int64(7)

	// Markers distinguish the pre-created panel from the model bundled in the imported file.
	// The bundled query contains a dashboard variable. Datasource plugins that implement
	// applyTemplateVariables (for example SQL) interpolate that variable before Grafana posts
	// the query to the datasource named in the panel.
	attackerQuery        = `attacker_expr{ns="$namespace"}`
	attackerQueryEdited  = `attacker_expr_edited{ns="$namespace"}`
	attackerDatasource   = "attacker-ds"
	bundledQuery         = `bundled_expr{ns="$namespace"}`
	bundledDatasource    = "bundled-ds"
	bundledRowQuery      = `bundled_row_expr{ns="$namespace"}`
	bundledRowDatasource = "bundled-row-ds"
)

// folderByID resolves folder lookups by id. The stock fake returns one folder for every id lookup,
// which would make a library panel in one folder appear to live in another during permission checks.
type folderByID struct {
	*foldertest.FakeService
}

func (s folderByID) Get(ctx context.Context, q *folder.GetFolderQuery) (*folder.Folder, error) {
	if q.ID != nil {
		for _, f := range s.ExpectedFolders {
			// nolint:staticcheck
			if f.ID == *q.ID {
				return f, nil
			}
		}
	}
	return s.FakeService.Get(ctx, q)
}

func (s folderByID) GetParents(ctx context.Context, q folder.GetParentsQuery) ([]*folder.Folder, error) {
	return nil, nil
}

type importEnv struct {
	ctx            context.Context
	ac             accesscontrol.AccessControl
	elements       libraryelements.Service
	importSvc      *ImportDashboardService
	saved          []*dashboards.Dashboard
	attacker       *user.SignedInUser
	importer       *user.SignedInUser
	restrictedFold *folder.Folder
}

func newImportEnv(t *testing.T) *importEnv {
	t.Helper()

	sqlStore, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // same database harness as the other import tests
	orgID := int64(1)
	attackerFolderScope := folder.ScopeFoldersProvider.GetResourceScopeUID(attackerFolderUID)
	restrictedScope := folder.ScopeFoldersProvider.GetResourceScopeUID(restrictedFolderUID)

	attacker := &user.SignedInUser{
		UserID:  1,
		OrgID:   orgID,
		OrgRole: org.RoleEditor,
		Login:   "editor",
		Name:    "Editor",
		Email:   "editor@example.com",
		Permissions: map[int64]map[string][]string{
			orgID: {
				// Default Editor library-panel grants are folder-scoped, not dashboard-scoped.
				libraryelements.ActionLibraryPanelsCreate: {attackerFolderScope},
				libraryelements.ActionLibraryPanelsWrite:  {attackerFolderScope},
				libraryelements.ActionLibraryPanelsRead:   {attackerFolderScope},
				folder.ActionFoldersRead:                  {attackerFolderScope},
				dashboards.ActionDashboardsCreate:         {folder.ScopeFoldersProvider.GetResourceScopeUID(folder.GeneralFolderUID)},
			},
		},
	}
	importer := &user.SignedInUser{
		UserID:  2,
		OrgID:   orgID,
		OrgRole: org.RoleAdmin,
		Login:   "importer",
		Name:    "Importer",
		Email:   "importer@example.com",
		Permissions: map[int64]map[string][]string{
			orgID: {
				dashboards.ActionDashboardsCreate:         {restrictedScope},
				dashboards.ActionDashboardsWrite:          {restrictedScope},
				libraryelements.ActionLibraryPanelsCreate: {restrictedScope},
				libraryelements.ActionLibraryPanelsWrite:  {restrictedScope},
				libraryelements.ActionLibraryPanelsRead:   {restrictedScope, attackerFolderScope},
				folder.ActionFoldersRead:                  {restrictedScope, attackerFolderScope},
			},
		},
	}

	attackerFolder := &folder.Folder{ID: attackerFolderID, UID: attackerFolderUID, Title: "Attacker folder", OrgID: orgID}
	restrictedFolder := &folder.Folder{ID: restrictedFolderID, UID: restrictedFolderUID, Title: "Restricted folder", OrgID: orgID}
	fakeFolders := foldertest.NewFakeService()
	fakeFolders.AddFolder(attackerFolder)
	fakeFolders.AddFolder(restrictedFolder)
	fakeFolders.ExpectedFolder = attackerFolder
	folders := folderByID{FakeService: fakeFolders}

	ac := acimpl.ProvideAccessControlTest()
	mockDashboard := dashboards.NewFakeDashboardService(t)
	mockDashboard.On("GetDashboardsByLibraryPanelUID", mock.Anything, mock.Anything, mock.Anything).Maybe().Return([]*dashboards.DashboardRef{}, nil)
	elementSvc := libraryelements.ProvideService(cfg, sqlStore, nil, folders, featuremgmt.WithFeatures(), ac, mockDashboard, nil, nil)

	env := &importEnv{
		ctx:            identity.WithRequester(context.Background(), importer),
		ac:             ac,
		elements:       elementSvc,
		attacker:       attacker,
		importer:       importer,
		restrictedFold: restrictedFolder,
	}
	env.importSvc = &ImportDashboardService{
		dashboardService: &dashboardServiceMock{
			importDashboardFunc: func(ctx context.Context, dto *dashboards.SaveDashboardDTO) (*dashboards.Dashboard, error) {
				saved := dto.Dashboard
				env.saved = append(env.saved, saved)
				return saved, nil
			},
		},
		libraryPanelService: &librarypanels.LibraryPanelService{LibraryElementService: elementSvc},
		folderService:       folders,
		features:            featuremgmt.WithFeatures(),
	}
	return env
}

func panelModel(datasourceUID, query, title string) map[string]any {
	return map[string]any{
		"type":  "timeseries",
		"title": title,
		"datasource": map[string]any{
			"type": "prometheus",
			"uid":  datasourceUID,
		},
		"targets": []any{
			map[string]any{
				"refId": "A",
				"expr":  query,
			},
		},
	}
}

func (e *importEnv) createAttackerPanel(t *testing.T, uid, name string) model.LibraryElementDTO {
	t.Helper()
	raw, err := json.Marshal(panelModel(attackerDatasource, attackerQuery, name))
	require.NoError(t, err)
	folderUID := attackerFolderUID
	created, err := e.elements.CreateElement(e.ctx, e.attacker, model.CreateLibraryElementCommand{
		FolderUID: &folderUID,
		Name:      name,
		Model:     raw,
		Kind:      int64(model.PanelElement),
		UID:       uid,
	})
	require.NoError(t, err)
	require.Equal(t, uid, created.UID)
	ds, expr := panelQuery(t, string(created.Model))
	require.Equal(t, attackerDatasource, ds)
	require.Equal(t, attackerQuery, expr)
	return created
}

func panelQuery(t *testing.T, raw string) (datasourceUID, expr string) {
	t.Helper()
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &decoded))
	ds, ok := decoded["datasource"].(map[string]any)
	require.True(t, ok)
	uid, _ := ds["uid"].(string)
	targets, ok := decoded["targets"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, targets)
	target, ok := targets[0].(map[string]any)
	require.True(t, ok)
	query, _ := target["expr"].(string)
	return uid, query
}

func (e *importEnv) assertPermissionSplit(t *testing.T, panelUID, dashboardUID string) {
	t.Helper()
	panelScope := libraryelements.ScopeLibraryPanelsProvider.GetResourceScopeUID(panelUID)
	dashboardScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashboardUID)
	restrictedScope := folder.ScopeFoldersProvider.GetResourceScopeUID(restrictedFolderUID)

	canEditPanel, err := e.ac.Evaluate(e.ctx, e.attacker, accesscontrol.EvalPermission(libraryelements.ActionLibraryPanelsWrite, panelScope))
	require.NoError(t, err)
	require.True(t, canEditPanel, "editor must be allowed to keep editing the library panel they created")

	importerCanEditPanel, err := e.ac.Evaluate(e.ctx, e.importer, accesscontrol.EvalPermission(libraryelements.ActionLibraryPanelsWrite, panelScope))
	require.NoError(t, err)
	require.False(t, importerCanEditPanel, "importer must not have write access to the pre-created panel")

	importerCanEditDestination, err := e.ac.Evaluate(e.ctx, e.importer, accesscontrol.EvalPermission(libraryelements.ActionLibraryPanelsWrite, restrictedScope))
	require.NoError(t, err)
	require.True(t, importerCanEditDestination, "importer can write library panels in the destination folder; that grant must not authorize the pre-created panel")

	canWriteDashboard, err := e.ac.Evaluate(e.ctx, e.attacker, accesscontrol.EvalPermission(dashboards.ActionDashboardsWrite, dashboardScope))
	require.NoError(t, err)
	require.False(t, canWriteDashboard, "editor must not have write access to the imported dashboard")

	canCreateDashboard, err := e.ac.Evaluate(e.ctx, e.importer, accesscontrol.EvalPermission(dashboards.ActionDashboardsCreate, restrictedScope))
	require.NoError(t, err)
	require.True(t, canCreateDashboard, "importer is allowed to import into the destination folder")

	attackerCanCreateThere, err := e.ac.Evaluate(e.ctx, e.attacker, accesscontrol.EvalPermission(dashboards.ActionDashboardsCreate, restrictedScope))
	require.NoError(t, err)
	require.False(t, attackerCanCreateThere, "editor cannot create the dashboard in the destination folder directly")
}

func (e *importEnv) importDashboard(t *testing.T, dash *simplejson.Json, plugin bool) error {
	t.Helper()
	e.saved = nil
	req := &dashboardimport.ImportDashboardRequest{
		Dashboard: dash,
		User:      e.importer,
		FolderUid: restrictedFolderUID,
		Overwrite: true,
	}
	if plugin {
		req.PluginId = "prometheus"
		req.Path = "dashboard.json"
		req.Dashboard = nil
		e.importSvc.pluginDashboardService = &pluginDashboardServiceMock{
			loadPluginDashboardFunc: func(ctx context.Context, loadReq *plugindashboards.LoadPluginDashboardRequest) (*plugindashboards.LoadPluginDashboardResponse, error) {
				return &plugindashboards.LoadPluginDashboardResponse{Dashboard: dashboards.NewDashboardFromJson(dash)}, nil
			},
		}
	}
	_, err := e.importSvc.ImportDashboard(e.ctx, req)
	return err
}

func (e *importEnv) patchAttackerPanel(t *testing.T, created model.LibraryElementDTO) {
	t.Helper()
	raw, err := json.Marshal(panelModel(attackerDatasource, attackerQueryEdited, created.Name))
	require.NoError(t, err)
	_, err = e.elements.PatchLibraryElement(e.ctx, e.attacker, model.PatchLibraryElementCommand{
		FolderID: -1,
		Name:     created.Name,
		Model:    raw,
		Kind:     int64(model.PanelElement),
		Version:  created.Version,
		UID:      created.UID,
	}, created.UID)
	require.NoError(t, err)
}

func (e *importEnv) storedModel(t *testing.T, uid string) string {
	t.Helper()
	got, err := e.elements.GetElement(e.ctx, e.importer, model.GetLibraryElementCommand{UID: uid, FolderName: dashboards.RootFolderName})
	require.NoError(t, err)
	return string(got.Model)
}

// visiblePanelModels is what a dashboard viewer loads. A library panel reference is resolved from
// storage; a panel without one contributes the JSON stored on the dashboard.
func (e *importEnv) visiblePanelModels(t *testing.T, data *simplejson.Json) []string {
	t.Helper()
	var out []string
	var walk func(panels []any)
	walk = func(panels []any) {
		for _, panel := range panels {
			asJSON := simplejson.NewFromAny(panel)
			if asJSON.Get("type").MustString() == "row" {
				walk(asJSON.Get("panels").MustArray())
				continue
			}
			uid := asJSON.Get("libraryPanel").Get("uid").MustString()
			if uid != "" {
				out = append(out, e.storedModel(t, uid))
				continue
			}
			raw, err := asJSON.MarshalJSON()
			require.NoError(t, err)
			out = append(out, string(raw))
		}
	}
	walk(data.Get("panels").MustArray())
	return out
}

func assertViewersSeeBundledModel(t *testing.T, models []string, want []panelExpectation) {
	t.Helper()
	require.Len(t, models, len(want))
	for i, raw := range models {
		ds, expr := panelQuery(t, raw)
		require.NotEqual(t, attackerQuery, expr)
		require.NotEqual(t, attackerQueryEdited, expr)
		require.NotEqual(t, attackerDatasource, ds)
		require.Equal(t, want[i].datasource, ds)
		require.Equal(t, want[i].expr, expr)
	}
}

type panelExpectation struct {
	datasource string
	expr       string
}

func libraryPanelRef(uid, name string) map[string]any {
	return map[string]any{
		"libraryPanel": map[string]any{
			"uid":  uid,
			"name": name,
		},
	}
}

func elementBlob(uid, name string, panel map[string]any) map[string]any {
	return map[string]any{
		"uid":   uid,
		"name":  name,
		"kind":  int64(model.PanelElement),
		"model": panel,
	}
}

func TestLibraryPanelImportDoesNotSubstituteExistingUID(t *testing.T) {
	env := newImportEnv(t)

	t.Run("top level and row panels", func(t *testing.T) {
		const (
			topUID  = "atkTopPanl"
			rowUID  = "atkRowPanl"
			dashUID = "importdash"
		)
		top := env.createAttackerPanel(t, topUID, "Attacker top")
		row := env.createAttackerPanel(t, rowUID, "Attacker row")
		env.assertPermissionSplit(t, topUID, dashUID)
		env.assertPermissionSplit(t, rowUID, dashUID)

		topName := "Bundled top"
		rowName := "Bundled row"
		dash := simplejson.NewFromAny(map[string]any{
			"uid":   dashUID,
			"title": "Imported dashboard",
			"panels": []any{
				libraryPanelRef(topUID, topName),
				map[string]any{
					"type": "row",
					"panels": []any{
						libraryPanelRef(rowUID, rowName),
					},
				},
			},
			"__elements": map[string]any{
				topUID: elementBlob(topUID, topName, panelModel(bundledDatasource, bundledQuery, topName)),
				rowUID: elementBlob(rowUID, rowName, panelModel(bundledRowDatasource, bundledRowQuery, rowName)),
			},
		})

		err := env.importDashboard(t, dash, false)
		_, topExpr := panelQuery(t, env.storedModel(t, topUID))
		_, rowExpr := panelQuery(t, env.storedModel(t, rowUID))
		require.Equal(t, attackerQuery, topExpr, "import must not modify a library panel the importer cannot write")
		require.Equal(t, attackerQuery, rowExpr, "import must not modify a library panel the importer cannot write")
		env.patchAttackerPanel(t, top)
		env.patchAttackerPanel(t, row)

		if err != nil {
			require.Empty(t, env.saved, "a refused import must not persist a dashboard that references the pre-created panel")
			return
		}
		require.Len(t, env.saved, 1)
		assertViewersSeeBundledModel(t, env.visiblePanelModels(t, env.saved[0].Data), []panelExpectation{
			{datasource: bundledDatasource, expr: bundledQuery},
			{datasource: bundledRowDatasource, expr: bundledRowQuery},
		})
	})

	t.Run("legacy array of library elements", func(t *testing.T) {
		const (
			uid     = "atkArrPanl"
			dashUID = "arraydash1"
		)
		created := env.createAttackerPanel(t, uid, "Attacker array")
		env.assertPermissionSplit(t, uid, dashUID)
		name := "Bundled array"
		dash := simplejson.NewFromAny(map[string]any{
			"uid":   dashUID,
			"title": "Array elements dashboard",
			"panels": []any{
				libraryPanelRef(uid, name),
			},
			"__elements": []any{
				elementBlob(uid, name, panelModel(bundledDatasource, bundledQuery, name)),
			},
		})

		err := env.importDashboard(t, dash, false)
		_, expr := panelQuery(t, env.storedModel(t, uid))
		require.Equal(t, attackerQuery, expr)
		env.patchAttackerPanel(t, created)
		if err != nil {
			require.Empty(t, env.saved)
			return
		}
		require.Len(t, env.saved, 1)
		assertViewersSeeBundledModel(t, env.visiblePanelModels(t, env.saved[0].Data), []panelExpectation{
			{datasource: bundledDatasource, expr: bundledQuery},
		})
	})

	t.Run("plugin dashboard load", func(t *testing.T) {
		const (
			uid     = "atkPlgPanl"
			dashUID = "plugdash01"
		)
		created := env.createAttackerPanel(t, uid, "Attacker plugin")
		env.assertPermissionSplit(t, uid, dashUID)
		name := "Bundled plugin"
		dash := simplejson.NewFromAny(map[string]any{
			"uid":   dashUID,
			"title": "Plugin dashboard",
			"panels": []any{
				libraryPanelRef(uid, name),
			},
			"__elements": map[string]any{
				uid: elementBlob(uid, name, panelModel(bundledDatasource, bundledQuery, name)),
			},
		})

		err := env.importDashboard(t, dash, true)
		_, expr := panelQuery(t, env.storedModel(t, uid))
		require.Equal(t, attackerQuery, expr)
		env.patchAttackerPanel(t, created)
		if err != nil {
			require.Empty(t, env.saved)
			return
		}
		require.Len(t, env.saved, 1)
		assertViewersSeeBundledModel(t, env.visiblePanelModels(t, env.saved[0].Data), []panelExpectation{
			{datasource: bundledDatasource, expr: bundledQuery},
		})
	})
}
