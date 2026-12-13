package service_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/admission"
	k8suser "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	claims "github.com/grafana/authlib/types"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/dashboard"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/dashboards/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	provdash "github.com/grafana/grafana/pkg/services/provisioning/dashboards"
	"github.com/grafana/grafana/pkg/services/publicdashboards"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/star"
	guser "github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/util"
)

const (
	crossOrgProviderName = "file-provider"
	crossOrgVictimUID    = "victimdash1"
	crossOrgPoisonUID    = "poisondash1"
	crossOrgVictimID     = int64(4242)
	crossOrgProviderOrg  = int64(1)
	crossOrgAttackerOrg  = int64(2)
)

// An editor in a second organization must not be able to make file provisioning
// delete, unprovision, or strip the stars, annotations, and access rules of a
// dashboard in the provider's organization by reusing its numeric id and the
// provider name.
func TestCrossOrgFileProvisioningDoesNotDeleteProviderDashboard(t *testing.T) {
	for _, disableDeletion := range []bool{false, true} {
		t.Run(map[bool]string{false: "delete", true: "unprovision"}[disableDeletion], func(t *testing.T) {
			runCrossOrgFileProvisioning(t, disableDeletion, true)
		})
	}
	t.Run("keeps the provider dashboard when no other organization reuses its id", func(t *testing.T) {
		runCrossOrgFileProvisioning(t, false, false)
	})
}

func runCrossOrgFileProvisioning(t *testing.T, disableDeletion bool, plantForeignDashboard bool) {
	t.Helper()

	cfgDir := t.TempDir()
	filesDir := t.TempDir()
	victimFile := filepath.Join(filesDir, "victim.json")
	body := []byte(`{"title":"Victim","uid":"` + crossOrgVictimUID + `","schemaVersion":39}`)
	require.NoError(t, os.WriteFile(victimFile, body, 0o600))
	checksum, err := util.Md5SumString(string(body))
	require.NoError(t, err)
	writeProvisioningConfig(t, cfgDir, filesDir, disableDeletion)

	sqlStore := sqlstore.NewTestStore(t)
	seedVictimAccess(t, sqlStore)

	store := newMemDashboards()
	dashSvc := newDashboardService(t, sqlStore, store)

	provisioner, err := provdash.New(
		context.Background(),
		cfgDir,
		dashSvc,
		lockCfg(t),
		&orgtest.FakeOrgService{
			ExpectedOrg:  &org.Org{ID: crossOrgProviderOrg, Name: "provider"},
			ExpectedOrgs: []*org.OrgDTO{{ID: crossOrgProviderOrg, Name: "provider"}, {ID: crossOrgAttackerOrg, Name: "attacker"}},
		},
		nil,
		foldertest.NewFakeService(),
		serverlock.ProvideService(legacysql.NewDatabaseProvider(sqlStore), tracing.InitializeTracerForTest()),
	)
	require.NoError(t, err)
	victimPath := filepath.Join(provisioner.GetProvisionerResolvedPath(crossOrgProviderName), "victim.json")
	store.put(provisionedDashboard(crossOrgProviderOrg, crossOrgVictimUID, "Victim", crossOrgVictimID, victimPath, checksum))
	if plantForeignDashboard {
		if persisted, persistErr := persistAsEditor(t, editorDashboard(t)); persistErr == nil {
			meta, metaErr := utils.MetaAccessor(persisted)
			require.NoError(t, metaErr)
			manager, managed := meta.GetManagerProperties()
			if managed && manager.Kind == utils.ManagerKindClassicFP && manager.Identity == crossOrgProviderName && meta.GetDeprecatedInternalID() == crossOrgVictimID { //nolint:staticcheck
				store.put(persisted)
			}
		}
	}
	require.NoError(t, provisioner.Provision(context.Background()))

	for _, item := range store.trashed(crossOrgProviderOrg) {
		meta, metaErr := utils.MetaAccessor(item)
		require.NoError(t, metaErr)
		require.NoError(t, dashSvc.CleanUpDashboard(context.Background(), item.GetName(), meta.GetDeprecatedInternalID(), crossOrgProviderOrg)) //nolint:staticcheck
	}

	victim, getErr := store.get(crossOrgProviderOrg, crossOrgVictimUID)
	require.NoError(t, getErr, "provider dashboard must survive a provisioning pass")
	meta, err := utils.MetaAccessor(victim)
	require.NoError(t, err)
	manager, managed := meta.GetManagerProperties()
	require.True(t, managed)
	require.Equal(t, utils.ManagerKindClassicFP, manager.Kind) //nolint:staticcheck
	require.Equal(t, crossOrgProviderName, manager.Identity)

	require.Equal(t, int64(1), countRows(t, sqlStore, "SELECT COUNT(*) FROM star WHERE org_id = ? AND dashboard_uid = ?", crossOrgProviderOrg, crossOrgVictimUID))
	require.Equal(t, int64(1), countRows(t, sqlStore, "SELECT COUNT(*) FROM annotation WHERE org_id = ? AND dashboard_id = ?", crossOrgProviderOrg, crossOrgVictimID))
	require.Equal(t, int64(1), countRows(t, sqlStore, "SELECT COUNT(*) FROM dashboard_acl WHERE org_id = ? AND dashboard_id = ?", crossOrgProviderOrg, crossOrgVictimID))
	require.Equal(t, int64(1), countRows(t, sqlStore, "SELECT COUNT(*) FROM permission WHERE scope = ?", accesscontrol.GetResourceScopeUID("dashboards", crossOrgVictimUID)))
}

func editorDashboard(t *testing.T) *dashv0.Dashboard {
	t.Helper()
	obj := &dashv0.Dashboard{}
	obj.SetName(crossOrgPoisonUID)
	obj.SetNamespace(orgNamespace(crossOrgAttackerOrg))
	obj.SetGroupVersionKind(dashv0.DashboardResourceInfo.GroupVersionKind())
	obj.Spec.Object = map[string]any{
		"title":         "Poison",
		"schemaVersion": float64(39),
		"id":            float64(crossOrgVictimID),
	}
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	meta.SetManagerProperties(utils.ManagerProperties{
		Kind:     utils.ManagerKindClassicFP, //nolint:staticcheck
		Identity: crossOrgProviderName,
	})
	meta.SetSourceProperties(utils.SourceProperties{Path: "not-on-disk.json"})
	return obj
}

func persistAsEditor(t *testing.T, obj *dashv0.Dashboard) (*unstructured.Unstructured, error) {
	t.Helper()
	editor := &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  7,
		UserUID: "editor-org-2",
		OrgID:   crossOrgAttackerOrg,
		OrgRole: identity.RoleEditor,
	}
	attrs := admission.NewAttributesRecord(
		obj,
		nil,
		dashv0.DashboardResourceInfo.GroupVersionKind(),
		obj.GetNamespace(),
		obj.GetName(),
		dashv0.DashboardResourceInfo.GroupVersionResource(),
		"",
		admission.Create,
		&metav1.CreateOptions{FieldValidation: metav1.FieldValidationIgnore},
		false,
		&k8suser.DefaultInfo{Name: editor.GetUID()},
	)
	require.NoError(t, (&dashboard.DashboardsAPIBuilder{}).Mutate(context.Background(), attrs, nil))

	ctx := claims.WithAuthInfo(context.Background(), editor)
	raw, err := createThroughStorage(t, ctx, obj)
	if err != nil {
		return nil, err
	}
	stored := &unstructured.Unstructured{}
	require.NoError(t, json.Unmarshal(raw, &stored.Object))
	return stored, nil
}

func createThroughStorage(t *testing.T, ctx context.Context, obj *dashv0.Dashboard) ([]byte, error) {
	t.Helper()
	var raw []byte
	client := resource.NewMockResourceClient(t)
	client.EXPECT().Create(mock.Anything, mock.Anything).RunAndReturn(
		func(_ context.Context, in *resourcepb.CreateRequest, _ ...grpc.CallOption) (*resourcepb.CreateResponse, error) {
			raw = append([]byte(nil), in.Value...)
			return &resourcepb.CreateResponse{ResourceVersion: 1}, nil
		},
	)
	backend, destroy, err := apistore.NewStorage(
		&storagebackend.ConfigForResource{GroupResource: dashv0.DashboardResourceInfo.GroupResource()},
		client,
		nil,
		func(key string) (*resourcepb.ResourceKey, error) {
			ns, name, _ := splitKey(key)
			return &resourcepb.ResourceKey{
				Namespace: ns,
				Group:     dashv0.GROUP,
				Resource:  dashv0.DASHBOARD_RESOURCE,
				Name:      name,
			}, nil
		},
		func() runtime.Object { return &dashv0.Dashboard{} },
		func() runtime.Object { return &dashv0.DashboardList{} },
		nil,
		nil,
		nil,
		nil,
		apistore.StorageOptions{
			GVK:                  dashv0.DashboardResourceInfo.GroupVersionKind(),
			Serializer:           apistore.JSONSerializer(),
			DeprecatedInternalID: apistore.DeprecatedID_Optional,
		},
	)
	require.NoError(t, err)
	t.Cleanup(destroy)

	out := &dashv0.Dashboard{}
	err = backend.Create(ctx, obj.GetNamespace()+"/"+obj.GetName(), obj, out, 0)
	return raw, err
}

func newDashboardService(t *testing.T, sqlStore *sqlstore.SQLStore, store *memDashboards) *service.DashboardServiceImpl {
	t.Helper()
	publicDash := publicdashboards.NewFakePublicDashboardServiceWrapper(t)
	publicDash.On("DeleteByDashboardUIDs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	cfg := setting.NewCfg()
	dashSvc, err := service.ProvideDashboardServiceImpl(
		cfg,
		sqlStore,
		featuremgmt.WithFeatures(),
		nil,
		actest.FakeAccessControl{ExpectedEvaluate: true},
		actest.FakeService{},
		foldertest.NewFakeService(),
		prometheus.NewRegistry(),
		quotatest.New(false, nil),
		&orgtest.FakeOrgService{ExpectedOrgs: []*org.OrgDTO{{ID: crossOrgProviderOrg}, {ID: crossOrgAttackerOrg}}},
		publicDash,
		nil,
		serverlock.ProvideService(legacysql.NewDatabaseProvider(sqlStore), tracing.InitializeTracerForTest()),
		kvstore.NewFakeKVStore(),
		store,
	)
	require.NoError(t, err)
	dashSvc.RegisterDashboardPermissions(&actest.FakePermissionsService{})
	return dashSvc
}

func provisionedDashboard(orgID int64, uid, title string, id int64, path, checksum string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashv0.APIVERSION,
		"kind":       "Dashboard",
		"spec": map[string]any{
			"title":         title,
			"uid":           uid,
			"schemaVersion": float64(39),
		},
	}}
	obj.SetName(uid)
	obj.SetNamespace(orgNamespace(orgID))
	obj.SetGroupVersionKind(dashv0.DashboardResourceInfo.GroupVersionKind())
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		panic(err)
	}
	meta.SetDeprecatedInternalID(id) //nolint:staticcheck
	meta.SetManagerProperties(utils.ManagerProperties{
		Kind:     utils.ManagerKindClassicFP, //nolint:staticcheck
		Identity: crossOrgProviderName,
	})
	meta.SetSourceProperties(utils.SourceProperties{
		Path:            path,
		Checksum:        checksum,
		TimestampMillis: time.Now().UnixMilli(),
	})
	return obj
}

func seedVictimAccess(t *testing.T, sqlStore *sqlstore.SQLStore) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, sqlStore.WithDbSession(ctx, func(sess *sqlstore.DBSession) error {
		role := accesscontrol.Role{OrgID: crossOrgProviderOrg, UID: "rolevictim1", Name: "custom:victim", Version: 1, Created: time.Now(), Updated: time.Now()}
		if _, err := sess.Insert(&role); err != nil {
			return err
		}
		perm := accesscontrol.Permission{
			RoleID:  role.ID,
			Action:  dashboards.ActionDashboardsRead,
			Scope:   accesscontrol.GetResourceScopeUID("dashboards", crossOrgVictimUID),
			Created: time.Now(),
			Updated: time.Now(),
		}
		if _, err := sess.Insert(&perm); err != nil {
			return err
		}
		if _, err := sess.Insert(&star.Star{
			UserID:       9,
			DashboardID:  crossOrgVictimID,
			DashboardUID: crossOrgVictimUID,
			OrgID:        crossOrgProviderOrg,
			Updated:      time.Now(),
		}); err != nil {
			return err
		}
		if _, err := sess.Insert(&annotations.Item{
			OrgID:       crossOrgProviderOrg,
			DashboardID: crossOrgVictimID,
			Text:        "keep",
			Epoch:       1,
			Created:     1,
			Updated:     1,
		}); err != nil {
			return err
		}
		viewer := org.RoleViewer
		_, err := sess.Insert(&dashboards.DashboardACL{
			OrgID:       crossOrgProviderOrg,
			DashboardID: crossOrgVictimID,
			UserID:      9,
			Role:        &viewer,
			Permission:  dashboardaccess.PERMISSION_VIEW,
			Created:     time.Now(),
			Updated:     time.Now(),
		})
		return err
	}))
}

func writeProvisioningConfig(t *testing.T, cfgDir, filesDir string, disableDeletion bool) {
	t.Helper()
	flag := "false"
	if disableDeletion {
		flag = "true"
	}
	body := []byte("apiVersion: 1\nproviders:\n- name: '" + crossOrgProviderName + "'\n  type: file\n  orgId: 1\n  disableDeletion: " + flag + "\n  updateIntervalSeconds: 60\n  options:\n    path: " + filesDir + "\n")
	require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "dashboards.yaml"), body, 0o600))
}

func lockCfg(t *testing.T) *setting.Cfg {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.ClassicProvisioningDashboardsServerLockMaxIntervalSeconds = 15
	cfg.ClassicProvisioningDashboardsServerLockMinWaitMs = 10
	cfg.ClassicProvisioningDashboardsServerLockMaxWaitMs = 50
	return cfg
}

func countRows(t *testing.T, sqlStore *sqlstore.SQLStore, query string, args ...any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, sqlStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.SQL(query, args...).Get(&n)
		return err
	}))
	return n
}

func orgNamespace(orgID int64) string {
	return "org-" + strconv.FormatInt(orgID, 10)
}

func splitKey(key string) (string, string, bool) {
	for i := 0; i < len(key); i++ {
		if key[i] == '/' {
			return key[:i], key[i+1:], true
		}
	}
	return "", key, false
}

type memDashboards struct {
	live  map[string]*unstructured.Unstructured
	trash map[int64][]*unstructured.Unstructured
}

func newMemDashboards() *memDashboards {
	return &memDashboards{
		live:  map[string]*unstructured.Unstructured{},
		trash: map[int64][]*unstructured.Unstructured{},
	}
}

func (m *memDashboards) key(orgID int64, name string) string {
	return orgNamespace(orgID) + "/" + name
}

func (m *memDashboards) put(obj *unstructured.Unstructured) {
	m.live[obj.GetNamespace()+"/"+obj.GetName()] = jsonClone(obj)
}

func (m *memDashboards) get(orgID int64, name string) (*unstructured.Unstructured, error) {
	obj, ok := m.live[m.key(orgID, name)]
	if !ok {
		return nil, apierrors.NewNotFound(dashv0.DashboardResourceInfo.GroupResource(), name)
	}
	return jsonClone(obj), nil
}

func jsonClone(obj *unstructured.Unstructured) *unstructured.Unstructured {
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		panic(err)
	}
	out := &unstructured.Unstructured{}
	if err := json.Unmarshal(raw, &out.Object); err != nil {
		panic(err)
	}
	return out
}

func (m *memDashboards) trashed(orgID int64) []*unstructured.Unstructured {
	return m.trash[orgID]
}

func (m *memDashboards) GetNamespace(orgID int64) string { return orgNamespace(orgID) }

func (m *memDashboards) Get(ctx context.Context, name string, orgID int64, options metav1.GetOptions, subresource ...string) (*unstructured.Unstructured, error) {
	return m.get(orgID, name)
}

func (m *memDashboards) GetWithPreferredAPIVersion(ctx context.Context, name string, orgID int64, options metav1.GetOptions, preferredVersion string, subresources ...string) (*unstructured.Unstructured, error) {
	return m.get(orgID, name)
}

func (m *memDashboards) Create(ctx context.Context, obj *unstructured.Unstructured, orgID int64, opts metav1.CreateOptions) (*unstructured.Unstructured, error) {
	obj = jsonClone(obj)
	obj.SetNamespace(orgNamespace(orgID))
	m.put(obj)
	return jsonClone(obj), nil
}

func (m *memDashboards) Update(ctx context.Context, obj *unstructured.Unstructured, orgID int64, opts metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	if _, err := m.get(orgID, obj.GetName()); err != nil {
		return nil, err
	}
	obj = jsonClone(obj)
	obj.SetNamespace(orgNamespace(orgID))
	m.put(obj)
	return jsonClone(obj), nil
}

func (m *memDashboards) Patch(ctx context.Context, name string, pt types.PatchType, data []byte, orgID int64, opts metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("patch is not used by this test")
}

func (m *memDashboards) Delete(ctx context.Context, name string, orgID int64, options metav1.DeleteOptions) error {
	obj, err := m.get(orgID, name)
	if err != nil {
		return err
	}
	now := metav1.NewTime(time.Now())
	obj.SetDeletionTimestamp(&now)
	labels := obj.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels[utils.LabelKeyGetTrash] = "true"
	obj.SetLabels(labels)
	delete(m.live, m.key(orgID, name))
	m.trash[orgID] = append(m.trash[orgID], obj)
	return nil
}

func (m *memDashboards) DeleteCollection(ctx context.Context, orgID int64, listOptions metav1.ListOptions) error {
	return nil
}

func (m *memDashboards) List(ctx context.Context, orgID int64, options metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	list := &unstructured.UnstructuredList{}
	source := []*unstructured.Unstructured{}
	if options.LabelSelector == utils.LabelKeyGetTrash+"=true" {
		source = m.trash[orgID]
	} else {
		for _, obj := range m.live {
			if obj.GetNamespace() == orgNamespace(orgID) {
				source = append(source, obj)
			}
		}
	}
	for _, obj := range source {
		list.Items = append(list.Items, *jsonClone(obj))
	}
	return list, nil
}

func (m *memDashboards) Search(ctx context.Context, orgID int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	matches := []*unstructured.Unstructured{}
	for _, obj := range m.live {
		if obj.GetNamespace() != orgNamespace(orgID) {
			continue
		}
		if searchMatches(obj, in) {
			matches = append(matches, obj)
		}
	}
	fields := in.GetFields()
	resp := &resourcepb.ResourceSearchResponse{
		ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
		TotalHits:    int64(len(matches)),
		Fields:       make([]*resourcepb.ResourceSearchField, 0, len(fields)),
		Rows:         make([]*resourcepb.ResourceSearchRow, 0, len(matches)),
	}
	defs := make([]searchField, 0, len(fields))
	for _, name := range fields {
		kind, ok := searchFieldKind(name)
		if !ok {
			continue
		}
		resp.Fields = append(resp.Fields, &resourcepb.ResourceSearchField{Name: name, Type: kind})
		defs = append(defs, searchField{name: name, kind: kind})
	}
	for _, obj := range matches {
		row := &resourcepb.ResourceSearchRow{Key: &resourcepb.ResourceKey{Namespace: obj.GetNamespace(), Group: dashv0.GROUP, Resource: dashv0.DASHBOARD_RESOURCE, Name: obj.GetName()}}
		doc := indexDoc(obj)
		for i, def := range defs {
			value, ok := doc.value(def.name)
			if !ok {
				continue
			}
			encoded := &resourcepb.ResourceSearchValue{FieldIndex: uint32(i)}
			switch def.kind {
			case resourcepb.ResourceSearchField_INT64:
				encoded.Int64Values = []int64{value.(int64)}
			default:
				encoded.StringValues = []string{value.(string)}
			}
			row.Values = append(row.Values, encoded)
		}
		resp.Rows = append(resp.Rows, row)
	}
	return resp, nil
}

func (m *memDashboards) GetStats(ctx context.Context, orgID int64) (*resourcepb.ResourceStatsResponse, error) {
	return &resourcepb.ResourceStatsResponse{}, nil
}

func (m *memDashboards) GetUsersFromMeta(ctx context.Context, userMeta []string) (map[string]*guser.User, error) {
	return map[string]*guser.User{}, nil
}

type searchField struct {
	name string
	kind resourcepb.ResourceSearchField_Type
}

func searchFieldKind(name string) (resourcepb.ResourceSearchField_Type, bool) {
	switch name {
	case resource.SEARCH_FIELD_LEGACY_ID, resource.SEARCH_FIELD_SOURCE_TIME, resource.SEARCH_FIELD_CREATED, resource.SEARCH_FIELD_UPDATED:
		return resourcepb.ResourceSearchField_INT64, true
	case resource.SEARCH_FIELD_TITLE, resource.SEARCH_FIELD_FOLDER, resource.SEARCH_FIELD_DESCRIPTION,
		resource.SEARCH_FIELD_MANAGER_KIND, resource.SEARCH_FIELD_MANAGER_ID,
		resource.SEARCH_FIELD_SOURCE_PATH, resource.SEARCH_FIELD_SOURCE_CHECKSUM,
		resource.SEARCH_FIELD_NAME, resource.SEARCH_FIELD_LABELS + "." + resource.SEARCH_FIELD_LEGACY_ID:
		return resourcepb.ResourceSearchField_STRING, true
	default:
		return 0, false
	}
}

type indexed struct {
	obj *unstructured.Unstructured
	doc *resource.IndexableDocument
}

func indexDoc(obj *unstructured.Unstructured) indexed {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		panic(err)
	}
	doc := resource.NewIndexableDocument(&resourcepb.ResourceKey{
		Namespace: obj.GetNamespace(),
		Group:     dashv0.GROUP,
		Resource:  dashv0.DASHBOARD_RESOURCE,
		Name:      obj.GetName(),
	}, 1, meta, "")
	return indexed{obj: obj, doc: doc}
}

func (d indexed) value(name string) (any, bool) {
	switch name {
	case resource.SEARCH_FIELD_TITLE:
		return d.doc.Title, d.doc.Title != ""
	case resource.SEARCH_FIELD_FOLDER:
		return d.doc.Folder, true
	case resource.SEARCH_FIELD_DESCRIPTION:
		return d.doc.Description, d.doc.Description != ""
	case resource.SEARCH_FIELD_NAME:
		return d.doc.Name, true
	case resource.SEARCH_FIELD_MANAGER_KIND:
		if d.doc.Manager == nil {
			return "", false
		}
		return string(d.doc.Manager.Kind), true
	case resource.SEARCH_FIELD_MANAGER_ID:
		if d.doc.Manager == nil {
			return "", false
		}
		return d.doc.Manager.Identity, true
	case resource.SEARCH_FIELD_SOURCE_PATH:
		if d.doc.Source == nil {
			return "", false
		}
		return d.doc.Source.Path, d.doc.Source.Path != ""
	case resource.SEARCH_FIELD_SOURCE_CHECKSUM:
		if d.doc.Source == nil {
			return "", false
		}
		return d.doc.Source.Checksum, d.doc.Source.Checksum != ""
	case resource.SEARCH_FIELD_SOURCE_TIME:
		if d.doc.Source == nil {
			return int64(0), false
		}
		return d.doc.Source.TimestampMillis, true
	case resource.SEARCH_FIELD_LEGACY_ID:
		id := int64(0)
		if raw, ok := d.doc.Labels[utils.LabelKeyDeprecatedInternalID]; ok {
			parsed, err := strconv.ParseInt(raw, 10, 64)
			if err == nil {
				id = parsed
			}
		}
		return id, true
	case resource.SEARCH_FIELD_LABELS + "." + resource.SEARCH_FIELD_LEGACY_ID:
		raw, ok := d.doc.Labels[utils.LabelKeyDeprecatedInternalID]
		return raw, ok
	default:
		return nil, false
	}
}

func searchMatches(obj *unstructured.Unstructured, req *resourcepb.ResourceSearchRequest) bool {
	if req == nil || req.Options == nil {
		return true
	}
	doc := indexDoc(obj)
	if key := req.Options.Key; key != nil && key.Namespace != "" && key.Namespace != obj.GetNamespace() {
		return false
	}
	for _, requirement := range req.Options.Fields {
		value, _ := doc.value(requirement.Key)
		if !requirementMatches(stringify(value), requirement.Operator, requirement.Values) {
			return false
		}
	}
	for _, requirement := range req.Options.Labels {
		raw := ""
		if doc.doc.Labels != nil {
			raw = doc.doc.Labels[requirement.Key]
		}
		if !requirementMatches(raw, requirement.Operator, requirement.Values) {
			return false
		}
	}
	if len(dashboardUIDFilter(req)) > 0 {
		found := false
		for _, uid := range dashboardUIDFilter(req) {
			if uid == obj.GetName() {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func dashboardUIDFilter(req *resourcepb.ResourceSearchRequest) []string {
	if req.Options == nil {
		return nil
	}
	for _, requirement := range req.Options.Fields {
		if requirement.Key == resource.SEARCH_FIELD_NAME {
			return requirement.Values
		}
	}
	return nil
}

func requirementMatches(value, operator string, values []string) bool {
	switch operator {
	case "=", "==":
		return len(values) > 0 && value == values[0]
	case "in":
		for _, candidate := range values {
			if candidate == value {
				return true
			}
		}
		return false
	case "notin":
		for _, candidate := range values {
			if candidate == value {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func stringify(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case int64:
		return strconv.FormatInt(typed, 10)
	default:
		return ""
	}
}
