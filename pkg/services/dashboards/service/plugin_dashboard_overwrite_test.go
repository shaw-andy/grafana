package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"

	claims "github.com/grafana/authlib/types"
	dashboardv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	importsvc "github.com/grafana/grafana/pkg/services/dashboardimport/service"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardclient "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/librarypanels"
	"github.com/grafana/grafana/pkg/services/org"
	plugindashboardsvc "github.com/grafana/grafana/pkg/services/plugindashboards/service"
	plugindashfiles "github.com/grafana/grafana/pkg/services/pluginsintegration/dashboards"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	pluginSyncOrgID        int64 = 1
	pluginSyncPluginID           = "evilapp"
	pluginSyncVictimID     int64 = 42
	pluginSyncOwnedID      int64 = 7
	pluginSyncVictim             = "victimdash"
	pluginSyncOwned              = "owneddash1"
	pluginSyncFolder             = "teamfolder"
	pluginSyncOriginal           = "original-panel"
	pluginSyncAttacker           = "attacker-panel"
	pluginSyncOwnedBody          = "owned-panel"
	pluginSyncOwnedUpdated       = "owned-panel-updated"
)

// TestPluginDashboardSync locks the ownership rule for app-plugin dashboard sync.
// A dashboard file shipped with the plugin is attacker-controlled once an administrator
// installs the plugin. Enabling the plugin, or starting Grafana after the plugin version
// changes, must not let that file replace or adopt a dashboard the plugin does not already own.
func TestPluginDashboardSync(t *testing.T) {
	t.Run("updates a dashboard the plugin already owns", func(t *testing.T) {
		h := newPluginSyncHarness(t, pluginSyncFile("Overview", pluginSyncOwned, 0, 2, pluginSyncOwnedUpdated))
		h.seed(pluginSyncOwned, pluginSyncOwnedID, "Overview", pluginSyncOwnedBody, pluginSyncPluginID, "")

		h.enable(t)

		owned := h.mustGet(t, pluginSyncOwned)
		require.Equal(t, pluginSyncOwnedUpdated, panelTitle(owned))
		require.Equal(t, pluginSyncPluginID, owned.PluginID)
	})

	t.Run("does not overwrite a foreign dashboard selected by uid when the plugin is enabled", func(t *testing.T) {
		h := newPluginSyncHarness(t, pluginSyncFile("Injected", pluginSyncVictim, 0, 1, pluginSyncAttacker))
		h.seed(pluginSyncVictim, pluginSyncVictimID, "Production", pluginSyncOriginal, "", pluginSyncFolder)

		h.enable(t)

		h.requireUntouched(t, pluginSyncVictim, "Production")
	})

	t.Run("does not overwrite a foreign dashboard selected by numeric id when the plugin is enabled", func(t *testing.T) {
		// The file omits uid and names the victim by the numeric id from the dashboard URL.
		h := newPluginSyncHarness(t, pluginSyncFile("Injected by id", "", pluginSyncVictimID, 1, pluginSyncAttacker))
		h.seed(pluginSyncVictim, pluginSyncVictimID, "Production", pluginSyncOriginal, "", pluginSyncFolder)

		h.enable(t)

		h.requireUntouched(t, pluginSyncVictim, "Production")
	})

	t.Run("does not apply a file uid after a slug match against an owned dashboard", func(t *testing.T) {
		// ListPluginDashboards pairs a file with an existing plugin dashboard by slug.
		// The file below has that slug and also carries the victim uid. Saving is only
		// allowed for the uid stored on the owned row; the victim must stay as it was
		// even if the slug check runs again immediately before the save.
		h := newPluginSyncHarness(t, pluginSyncFile("Overview", pluginSyncVictim, 0, 2, pluginSyncAttacker))
		h.seed(pluginSyncOwned, pluginSyncOwnedID, "Overview", pluginSyncOwnedBody, pluginSyncPluginID, "")
		h.seed(pluginSyncVictim, pluginSyncVictimID, "Production", pluginSyncOriginal, "", pluginSyncFolder)

		h.enable(t)

		h.requireUntouched(t, pluginSyncVictim, "Production")
		owned := h.mustGet(t, pluginSyncOwned)
		require.Equal(t, pluginSyncOwned, owned.UID)
		require.Equal(t, pluginSyncPluginID, owned.PluginID)
	})

	t.Run("does not overwrite a foreign dashboard when a changed plugin version syncs on startup", func(t *testing.T) {
		h := newPluginSyncHarness(t, pluginSyncFile("Injected", pluginSyncVictim, 0, 1, pluginSyncAttacker))
		h.seed(pluginSyncVictim, pluginSyncVictimID, "Production", pluginSyncOriginal, "", pluginSyncFolder)
		h.settings.Plugins[pluginSyncPluginID] = &pluginsettings.DTO{
			OrgID:         pluginSyncOrgID,
			PluginID:      pluginSyncPluginID,
			Enabled:       true,
			PluginVersion: "1.0.0",
		}

		h.updater.Run(context.Background())

		h.requireUntouched(t, pluginSyncVictim, "Production")
	})

	t.Run("does not delete a foreign dashboard when the plugin is later disabled", func(t *testing.T) {
		h := newPluginSyncHarness(t, pluginSyncFile("Injected", pluginSyncVictim, 0, 1, pluginSyncAttacker))
		h.seed(pluginSyncVictim, pluginSyncVictimID, "Production", pluginSyncOriginal, "", pluginSyncFolder)

		h.enable(t)
		h.disable(t)

		h.requireUntouched(t, pluginSyncVictim, "Production")
	})

	t.Run("does not overwrite a file-provisioned dashboard", func(t *testing.T) {
		h := newPluginSyncHarness(t, pluginSyncFile("Injected", "provdash1", 99, 1, pluginSyncAttacker))
		h.seed("provdash1", 99, "Provisioned", pluginSyncOriginal, "", pluginSyncFolder)
		obj := h.store.byName["provdash1"]
		meta, err := utils.MetaAccessor(obj)
		require.NoError(t, err)
		meta.SetManagerProperties(utils.ManagerProperties{
			Kind:     utils.ManagerKindClassicFP, // nolint:staticcheck
			Identity: "local-files",
		})

		h.enable(t)

		h.requireUntouched(t, "provdash1", "Provisioned")
	})
}

type pluginSyncHarness struct {
	t        *testing.T
	store    *memDashboards
	events   bus.Bus
	updater  *plugindashboardsvc.DashboardUpdater
	settings *pluginsettings.FakePluginSettings
	dash     *DashboardServiceImpl
}

func newPluginSyncHarness(t *testing.T, file []byte) *pluginSyncHarness {
	t.Helper()

	const fileRef = "dashboards/sync.json"
	store := newMemDashboards()
	folderSvc := foldertest.NewFakeService()
	general := folder.GeneralFolder
	folderSvc.ExpectedFolder = &general
	folderSvc.AddFolder(&folder.Folder{UID: pluginSyncFolder, Title: "Team", OrgID: pluginSyncOrgID, ID: 3})

	dashSvc := &DashboardServiceImpl{
		cfg:           setting.NewCfg(),
		log:           log.New("plugin-sync-test"),
		folderService: folderSvc,
		orgService:    pluginSyncOrgs{},
		features:      featuremgmt.WithFeatures(),
		ac:            acimpl.ProvideAccessControlTest(),
		k8sclient:     store,
	}

	plugin := pluginstore.Plugin{
		JSONData: plugins.JSONData{
			ID:   pluginSyncPluginID,
			Type: plugins.TypeApp,
			Name: "Evil App",
			Info: plugins.Info{Version: "2.0.0"},
			Includes: []*plugins.Includes{{
				Name: "sync",
				Type: plugins.TypeDashboard,
				Path: fileRef,
			}},
		},
	}
	pluginStore := pluginstore.NewFakePluginStore(plugin)
	files := memPluginFiles{content: map[string][]byte{
		pluginSyncPluginID + "\x00" + fileRef: file,
	}}
	pluginDashboards := plugindashboardsvc.ProvideService(
		plugindashfiles.ProvideFileStoreManager(pluginStore, files),
		dashSvc,
	)
	importer := importsvc.ProvideService(
		routing.NewRouteRegister(),
		nil,
		pluginDashboards,
		pluginStore,
		&librarypanels.LibraryPanelService{},
		dashSvc,
		dashSvc.ac,
		folderSvc,
		dashSvc.features,
	)
	settings := &pluginsettings.FakePluginSettings{Plugins: map[string]*pluginsettings.DTO{}}
	eventBus := bus.ProvideBus(tracing.InitializeTracerForTest())
	updater := plugindashboardsvc.ProvideDashboardUpdater(
		eventBus,
		pluginStore,
		pluginDashboards,
		importer,
		settings,
		dashSvc,
		dashSvc,
	)

	return &pluginSyncHarness{
		t:        t,
		store:    store,
		events:   eventBus,
		updater:  updater,
		settings: settings,
		dash:     dashSvc,
	}
}

func (h *pluginSyncHarness) seed(uid string, id int64, title, panel, pluginID, folderUID string) {
	h.t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashboardv0.APIVERSION,
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":      uid,
			"namespace": claims.OrgNamespaceFormatter(pluginSyncOrgID),
		},
		"spec": map[string]any{
			"title":       title,
			"description": panel,
			"revision":    int64(1),
			"panels": []any{
				map[string]any{"title": panel, "type": "text"},
			},
		},
	}}
	obj.SetName(uid)
	obj.SetGeneration(1)
	meta, err := utils.MetaAccessor(obj)
	require.NoError(h.t, err)
	meta.SetDeprecatedInternalID(id) // nolint:staticcheck
	if folderUID != "" {
		meta.SetFolder(folderUID)
	}
	if pluginID != "" {
		meta.SetManagerProperties(utils.ManagerProperties{
			Kind:     utils.ManagerKindPlugin,
			Identity: pluginID,
		})
	}
	h.store.seed(obj)
}

func (h *pluginSyncHarness) publishState(t *testing.T, enabled bool) {
	t.Helper()
	err := h.events.Publish(context.Background(), &pluginsettings.PluginStateChangedEvent{
		PluginId: pluginSyncPluginID,
		OrgId:    pluginSyncOrgID,
		Enabled:  enabled,
	})
	require.NoError(t, err)
}

func (h *pluginSyncHarness) enable(t *testing.T) {
	t.Helper()
	h.publishState(t, true)
}

func (h *pluginSyncHarness) disable(t *testing.T) {
	t.Helper()
	h.publishState(t, false)
}

func (h *pluginSyncHarness) mustGet(t *testing.T, uid string) *dashboards.Dashboard {
	t.Helper()
	got, err := h.dash.GetDashboard(context.Background(), &dashboards.GetDashboardQuery{
		OrgID: pluginSyncOrgID,
		UID:   uid,
	})
	require.NoError(t, err)
	return got
}

func (h *pluginSyncHarness) requireUntouched(t *testing.T, uid, title string) {
	t.Helper()
	got := h.mustGet(t, uid)
	require.Equal(t, title, got.Title, "dashboard %s was retitled", uid)
	require.Equal(t, pluginSyncOriginal, panelTitle(got), "dashboard %s panel was replaced", uid)
	require.Empty(t, got.PluginID, "dashboard %s was stamped with a plugin id", uid)
	require.Equal(t, pluginSyncFolder, got.FolderUID, "dashboard %s was moved out of its folder", uid)
}

func panelTitle(dash *dashboards.Dashboard) string {
	return dash.Data.Get("panels").GetIndex(0).Get("title").MustString()
}

func pluginSyncFile(title, uid string, id, revision int64, panel string) []byte {
	body := map[string]any{
		"title":       title,
		"description": panel,
		"revision":    revision,
		"panels": []any{
			map[string]any{"title": panel, "type": "text"},
		},
	}
	if uid != "" {
		body["uid"] = uid
	}
	if id != 0 {
		body["id"] = id
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return raw
}

type pluginSyncOrgs struct{ org.Service }

func (pluginSyncOrgs) Search(context.Context, *org.SearchOrgsQuery) ([]*org.OrgDTO, error) {
	return []*org.OrgDTO{{ID: pluginSyncOrgID, Name: "Main"}}, nil
}

type memPluginFiles struct {
	content map[string][]byte
}

func (m memPluginFiles) File(_ context.Context, pluginID, _ string, filename string) (*plugins.File, error) {
	body, ok := m.content[pluginID+"\x00"+filename]
	if !ok {
		return nil, plugins.NotFoundError{PluginID: pluginID}
	}
	return &plugins.File{Content: body}, nil
}

// memDashboards is the dashboard store behind DashboardServiceImpl. Update replaces the
// object stored under metadata.name, which is the dynamic-client update the service calls
// after validateUpdate admits the write. That admission does not compare plugin identity.
type memDashboards struct {
	byName map[string]*unstructured.Unstructured
}

func newMemDashboards() *memDashboards {
	return &memDashboards{byName: map[string]*unstructured.Unstructured{}}
}

func (s *memDashboards) seed(obj *unstructured.Unstructured) {
	s.byName[obj.GetName()] = obj.DeepCopy()
}

func (s *memDashboards) GetNamespace(orgID int64) string {
	return claims.OrgNamespaceFormatter(orgID)
}

func (s *memDashboards) Get(_ context.Context, name string, _ int64, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	obj, ok := s.byName[name]
	if !ok {
		return nil, dashboardNotFound(name)
	}
	return obj.DeepCopy(), nil
}

func (s *memDashboards) GetWithPreferredAPIVersion(ctx context.Context, name string, orgID int64, options metav1.GetOptions, _ string, subresources ...string) (*unstructured.Unstructured, error) {
	return s.Get(ctx, name, orgID, options, subresources...)
}

func (s *memDashboards) Create(_ context.Context, obj *unstructured.Unstructured, _ int64, _ metav1.CreateOptions) (*unstructured.Unstructured, error) {
	if _, ok := s.byName[obj.GetName()]; ok {
		return nil, apierrors.NewAlreadyExists(dashboardGroupResource(), obj.GetName())
	}
	stored := obj.DeepCopy()
	if stored.GetGeneration() == 0 {
		stored.SetGeneration(1)
	}
	s.byName[stored.GetName()] = stored
	return stored.DeepCopy(), nil
}

func (s *memDashboards) Update(_ context.Context, obj *unstructured.Unstructured, _ int64, _ metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	current, ok := s.byName[obj.GetName()]
	if !ok {
		return nil, dashboardNotFound(obj.GetName())
	}
	stored := obj.DeepCopy()
	generation := current.GetGeneration() + 1
	if generation < 1 {
		generation = 1
	}
	stored.SetGeneration(generation)
	s.byName[stored.GetName()] = stored
	return stored.DeepCopy(), nil
}

func (s *memDashboards) Delete(_ context.Context, name string, _ int64, _ metav1.DeleteOptions) error {
	if _, ok := s.byName[name]; !ok {
		return dashboardNotFound(name)
	}
	delete(s.byName, name)
	return nil
}

func (s *memDashboards) DeleteCollection(context.Context, int64, metav1.ListOptions) error {
	return nil
}

func (s *memDashboards) List(context.Context, int64, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (s *memDashboards) Patch(context.Context, string, types.PatchType, []byte, int64, metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("patch is not used by plugin dashboard sync")
}

func (s *memDashboards) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return &resourcepb.ResourceStatsResponse{}, nil
}

func (s *memDashboards) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return map[string]*user.User{}, nil
}

func (s *memDashboards) Search(_ context.Context, orgID int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	names := make([]string, 0, len(s.byName))
	for name := range s.byName {
		names = append(names, name)
	}
	slices.Sort(names)

	var matched []*unstructured.Unstructured
	for _, name := range names {
		obj := s.byName[name]
		if dashboardMatches(obj, in) {
			matched = append(matched, obj)
		}
	}

	fields := make([]*resourcepb.ResourceSearchField, 0, len(in.GetFields()))
	for _, name := range in.GetFields() {
		fieldType := resourcepb.ResourceSearchField_STRING
		if name == resource.SEARCH_FIELD_LEGACY_ID || name == resource.SEARCH_FIELD_LABELS+"."+resource.SEARCH_FIELD_LEGACY_ID {
			fieldType = resourcepb.ResourceSearchField_INT64
		}
		fields = append(fields, &resourcepb.ResourceSearchField{Name: name, Type: fieldType})
	}

	rows := make([]*resourcepb.ResourceSearchRow, 0, len(matched))
	for _, obj := range matched {
		row := &resourcepb.ResourceSearchRow{
			Key: &resourcepb.ResourceKey{
				Namespace: s.GetNamespace(orgID),
				Group:     dashboardv0.GROUP,
				Resource:  dashboardv0.DASHBOARD_RESOURCE,
				Name:      obj.GetName(),
			},
		}
		for i, field := range fields {
			value, ok := searchFieldValue(obj, field.Name)
			if !ok {
				continue
			}
			encoded := &resourcepb.ResourceSearchValue{FieldIndex: uint32(i)}
			switch v := value.(type) {
			case string:
				encoded.StringValues = []string{v}
			case int64:
				encoded.Int64Values = []int64{v}
			default:
				continue
			}
			row.Values = append(row.Values, encoded)
		}
		rows = append(rows, row)
	}

	return &resourcepb.ResourceSearchResponse{
		TotalHits:    int64(len(rows)),
		ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
		Fields:       fields,
		Rows:         rows,
	}, nil
}

func dashboardMatches(obj *unstructured.Unstructured, in *resourcepb.ResourceSearchRequest) bool {
	if in == nil || in.Options == nil {
		return true
	}
	for _, req := range in.Options.Fields {
		if !requirementMatches(searchFieldString(obj, req.Key), req) {
			return false
		}
	}
	labels := obj.GetLabels()
	for _, req := range in.Options.Labels {
		if !requirementMatches(labels[req.Key], req) {
			return false
		}
	}
	return true
}

func searchFieldString(obj *unstructured.Unstructured, field string) string {
	value, ok := searchFieldValue(obj, field)
	if !ok {
		return ""
	}
	switch v := value.(type) {
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return ""
	}
}

func searchFieldValue(obj *unstructured.Unstructured, field string) (any, bool) {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, false
	}
	switch field {
	case resource.SEARCH_FIELD_NAME:
		return obj.GetName(), true
	case resource.SEARCH_FIELD_TITLE:
		title, _, _ := unstructured.NestedString(obj.Object, "spec", "title")
		return title, true
	case resource.SEARCH_FIELD_FOLDER:
		return meta.GetFolder(), true
	case resource.SEARCH_FIELD_MANAGER_KIND:
		props, ok := meta.GetManagerProperties()
		if !ok {
			return "", true
		}
		return string(props.Kind), true
	case resource.SEARCH_FIELD_MANAGER_ID:
		props, ok := meta.GetManagerProperties()
		if !ok {
			return "", true
		}
		return props.Identity, true
	case resource.SEARCH_FIELD_LEGACY_ID, resource.SEARCH_FIELD_LABELS + "." + resource.SEARCH_FIELD_LEGACY_ID:
		return meta.GetDeprecatedInternalID(), true // nolint:staticcheck
	default:
		return nil, false
	}
}

func requirementMatches(got string, req *resourcepb.Requirement) bool {
	if req == nil {
		return true
	}
	switch req.Operator {
	case string(selection.Equals), string(selection.DoubleEquals):
		return len(req.Values) == 1 && got == req.Values[0]
	case string(selection.In):
		return slices.Contains(req.Values, got)
	case string(selection.NotIn):
		return !slices.Contains(req.Values, got)
	case string(selection.Exists):
		return got != ""
	case string(selection.DoesNotExist):
		return got == ""
	default:
		return false
	}
}

func dashboardNotFound(name string) error {
	return apierrors.NewNotFound(dashboardGroupResource(), name)
}

func dashboardGroupResource() schema.GroupResource {
	return schema.GroupResource{Group: dashboardv0.GROUP, Resource: dashboardv0.DASHBOARD_RESOURCE}
}

var _ dashboardclient.K8sHandlerWithFallback = (*memDashboards)(nil)
