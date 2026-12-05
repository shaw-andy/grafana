package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"

	dashboardv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	apirequest "github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardservice "github.com/grafana/grafana/pkg/services/dashboards/service"
	dashboardclient "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/provisioning"
	"github.com/grafana/grafana/pkg/services/publicdashboards"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/web"
)

const (
	provisioningOrgA int64 = 1
	provisioningOrgB int64 = 2

	sharedDashboardID          int64 = 42
	orgBProvisionedDashboardID int64 = 77

	provisionerName = "file-provider"
	provisionerRoot = "/var/lib/grafana/provisioning/dashboards"
	// On-disk path stored as the file provisioner's external id / source path.
	orgASourcePath = provisionerRoot + "/org-a/secret/board.json"
	orgBSourcePath = provisionerRoot + "/org-b/visible/board.json"

	orgARelativePath = "org-a/secret/board.json"
	orgBRelativePath = "org-b/visible/board.json"

	orgADashboardUID        = "org-a-dash"
	orgBEditorDashboardUID  = "org-b-editor"
	orgBProvisionedDashUID  = "org-b-prov"
	orgAProvisionerChecksum = "checksum-org-a"
	orgBProvisionerChecksum = "checksum-org-b"
)

// orgScopedDashboardClient is a stand-in for the dashboard search index.
// searchServer.Search selects one index from the request namespace
// (pkg/storage/unified/resource/search.go), and NewIndexableDocument copies
// manager and source annotations onto that index (pkg/storage/unified/resource/document.go).
// A query for one org therefore cannot see another org's source path unless the
// caller asks for that org's namespace.
type orgScopedDashboardClient struct {
	mu   sync.Mutex
	docs map[string]map[string]*unstructured.Unstructured
}

func newOrgScopedDashboardClient(objs ...*unstructured.Unstructured) *orgScopedDashboardClient {
	c := &orgScopedDashboardClient{docs: map[string]map[string]*unstructured.Unstructured{}}
	for _, obj := range objs {
		c.store(obj)
	}
	return c
}

func (c *orgScopedDashboardClient) store(obj *unstructured.Unstructured) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ns := obj.GetNamespace()
	if c.docs[ns] == nil {
		c.docs[ns] = map[string]*unstructured.Unstructured{}
	}
	c.docs[ns][obj.GetName()] = obj.DeepCopy()
}

func (c *orgScopedDashboardClient) GetNamespace(orgID int64) string {
	return orgNamespace(orgID)
}

func (c *orgScopedDashboardClient) Get(_ context.Context, name string, orgID int64, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	return c.get(name, c.GetNamespace(orgID))
}

func (c *orgScopedDashboardClient) GetWithPreferredAPIVersion(ctx context.Context, name string, orgID int64, options metav1.GetOptions, _ string, subresources ...string) (*unstructured.Unstructured, error) {
	return c.Get(ctx, name, orgID, options, subresources...)
}

func (c *orgScopedDashboardClient) get(name, namespace string) (*unstructured.Unstructured, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	obj := c.docs[namespace][name]
	if obj == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: dashboardv0.GROUP, Resource: dashboardv0.DASHBOARD_RESOURCE}, name)
	}
	return obj.DeepCopy(), nil
}

func (c *orgScopedDashboardClient) Create(_ context.Context, obj *unstructured.Unstructured, orgID int64, _ metav1.CreateOptions) (*unstructured.Unstructured, error) {
	if obj.GetNamespace() == "" {
		obj = obj.DeepCopy()
		obj.SetNamespace(c.GetNamespace(orgID))
	}
	c.store(obj)
	return obj.DeepCopy(), nil
}

func (c *orgScopedDashboardClient) Update(_ context.Context, obj *unstructured.Unstructured, orgID int64, _ metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	if obj.GetNamespace() == "" {
		obj = obj.DeepCopy()
		obj.SetNamespace(c.GetNamespace(orgID))
	}
	if _, err := c.get(obj.GetName(), obj.GetNamespace()); err != nil {
		return nil, err
	}
	c.store(obj)
	return obj.DeepCopy(), nil
}

func (c *orgScopedDashboardClient) Patch(context.Context, string, types.PatchType, []byte, int64, metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: dashboardv0.DASHBOARD_RESOURCE}, "patch")
}

func (c *orgScopedDashboardClient) Delete(context.Context, string, int64, metav1.DeleteOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: dashboardv0.DASHBOARD_RESOURCE}, "delete")
}

func (c *orgScopedDashboardClient) DeleteCollection(context.Context, int64, metav1.ListOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: dashboardv0.DASHBOARD_RESOURCE}, "deletecollection")
}

func (c *orgScopedDashboardClient) List(context.Context, int64, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: dashboardv0.DASHBOARD_RESOURCE}, "list")
}

func (c *orgScopedDashboardClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return &resourcepb.ResourceStatsResponse{}, nil
}

func (c *orgScopedDashboardClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return map[string]*user.User{}, nil
}

func (c *orgScopedDashboardClient) Search(_ context.Context, orgID int64, req *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	namespace := c.GetNamespace(orgID)
	if req.GetOptions().GetKey().GetNamespace() != "" {
		namespace = req.GetOptions().GetKey().GetNamespace()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var hits []*unstructured.Unstructured
	for _, obj := range c.docs[namespace] {
		if dashboardMatchesSearch(obj, req) {
			hits = append(hits, obj)
		}
	}
	return fieldValueResponse(hits), nil
}

func dashboardMatchesSearch(obj *unstructured.Unstructured, req *resourcepb.ResourceSearchRequest) bool {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return false
	}
	labels := obj.GetLabels()
	manager, hasManager := meta.GetManagerProperties()
	for _, requirement := range req.GetOptions().GetLabels() {
		if !labelMatches(labels[requirement.GetKey()], requirement) {
			return false
		}
	}
	for _, requirement := range req.GetOptions().GetFields() {
		var value string
		switch requirement.GetKey() {
		case resource.SEARCH_FIELD_NAME:
			value = obj.GetName()
		case resource.SEARCH_FIELD_MANAGER_KIND:
			if !hasManager {
				return false
			}
			value = string(manager.Kind)
		case resource.SEARCH_FIELD_MANAGER_ID:
			if !hasManager {
				return false
			}
			value = manager.Identity
		default:
			continue
		}
		if !labelMatches(value, requirement) {
			return false
		}
	}
	return true
}

func labelMatches(value string, requirement *resourcepb.Requirement) bool {
	switch selection.Operator(requirement.GetOperator()) {
	case selection.In, selection.Equals, selection.DoubleEquals:
		if value == "" {
			return false
		}
		for _, want := range requirement.GetValues() {
			if value == want {
				return true
			}
		}
		return false
	case selection.NotIn, selection.NotEquals:
		for _, want := range requirement.GetValues() {
			if value == want {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func fieldValueResponse(hits []*unstructured.Unstructured) *resourcepb.ResourceSearchResponse {
	fields := []*resourcepb.ResourceSearchField{
		{Name: resource.SEARCH_FIELD_TITLE, Type: resourcepb.ResourceSearchField_STRING},
		{Name: resource.SEARCH_FIELD_MANAGER_KIND, Type: resourcepb.ResourceSearchField_STRING},
		{Name: resource.SEARCH_FIELD_MANAGER_ID, Type: resourcepb.ResourceSearchField_STRING},
		{Name: resource.SEARCH_FIELD_SOURCE_PATH, Type: resourcepb.ResourceSearchField_STRING},
		{Name: resource.SEARCH_FIELD_SOURCE_CHECKSUM, Type: resourcepb.ResourceSearchField_STRING},
		{Name: resource.SEARCH_FIELD_SOURCE_TIME, Type: resourcepb.ResourceSearchField_INT64},
		{Name: resource.SEARCH_FIELD_LEGACY_ID, Type: resourcepb.ResourceSearchField_INT64},
	}
	rsp := &resourcepb.ResourceSearchResponse{
		ResultFormat: resourcepb.ResourceSearchRequest_FIELD_VALUES,
		Fields:       fields,
		TotalHits:    int64(len(hits)),
	}
	for _, obj := range hits {
		meta, err := utils.MetaAccessor(obj)
		if err != nil {
			continue
		}
		title, _, _ := unstructured.NestedString(obj.Object, "spec", "title")
		manager, _ := meta.GetManagerProperties()
		source, _ := meta.GetSourceProperties()
		row := &resourcepb.ResourceSearchRow{
			Key: &resourcepb.ResourceKey{Name: obj.GetName(), Namespace: obj.GetNamespace(), Resource: dashboardv0.DASHBOARD_RESOURCE},
			Values: []*resourcepb.ResourceSearchValue{
				{FieldIndex: 0, StringValues: []string{title}},
				{FieldIndex: 6, Int64Values: []int64{meta.GetDeprecatedInternalID()}}, // nolint:staticcheck
			},
		}
		if manager.Kind != "" {
			row.Values = append(row.Values,
				&resourcepb.ResourceSearchValue{FieldIndex: 1, StringValues: []string{string(manager.Kind)}},
				&resourcepb.ResourceSearchValue{FieldIndex: 2, StringValues: []string{manager.Identity}},
			)
		}
		if source.Path != "" {
			row.Values = append(row.Values,
				&resourcepb.ResourceSearchValue{FieldIndex: 3, StringValues: []string{source.Path}},
				&resourcepb.ResourceSearchValue{FieldIndex: 4, StringValues: []string{source.Checksum}},
				&resourcepb.ResourceSearchValue{FieldIndex: 5, Int64Values: []int64{source.TimestampMillis}},
			)
		}
		rsp.Rows = append(rsp.Rows, row)
	}
	return rsp
}

func orgNamespace(orgID int64) string {
	// Same mapper the dashboard service uses to build the search key. On OSS an empty
	// stack id keeps one namespace per organization.
	cfg := setting.NewCfg()
	if cfg.StackID != "" {
		panic("test cfg unexpectedly has a stack id")
	}
	return apirequest.GetNamespaceMapper(cfg)(orgID)
}

func dashboardObject(namespace, uid, title string, id int64, provisioning *dashboards.DashboardProvisioning) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashboardv0.APIVERSION,
		"kind":       "Dashboard",
		"spec":       map[string]any{"title": title},
	}}
	obj.SetName(uid)
	obj.SetNamespace(namespace)
	obj.SetGeneration(1)
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		panic(err)
	}
	meta.SetDeprecatedInternalID(id) // nolint:staticcheck
	if provisioning != nil {
		meta.SetManagerProperties(utils.ManagerProperties{
			Kind:        utils.ManagerKindClassicFP, // nolint:staticcheck
			Identity:    provisioning.Name,
			AllowsEdits: provisioning.AllowUIUpdates,
		})
		meta.SetSourceProperties(utils.SourceProperties{
			Path:            provisioning.ExternalID,
			Checksum:        provisioning.CheckSum,
			TimestampMillis: provisioning.Updated * 1000,
		})
	}
	return obj
}

func editorInOrg(orgID int64) *user.SignedInUser {
	return &user.SignedInUser{UserID: 20 + orgID, OrgID: orgID, OrgRole: org.RoleEditor, IsGrafanaAdmin: false}
}

func provisioningFixture(t *testing.T) (*dashboardservice.DashboardServiceImpl, *provisioning.ProvisioningServiceMock) {
	t.Helper()
	orgA := dashboardObject(orgNamespace(provisioningOrgA), orgADashboardUID, "Org A provisioned", sharedDashboardID, &dashboards.DashboardProvisioning{
		Name:       provisionerName,
		ExternalID: orgASourcePath,
		CheckSum:   orgAProvisionerChecksum,
		Updated:    1_700_000_000,
	})
	editorDash := dashboardObject(orgNamespace(provisioningOrgB), orgBEditorDashboardUID, "Org B editor", sharedDashboardID, nil)
	orgBProvisioned := dashboardObject(orgNamespace(provisioningOrgB), orgBProvisionedDashUID, "Org B provisioned", orgBProvisionedDashboardID, &dashboards.DashboardProvisioning{
		Name:       provisionerName,
		ExternalID: orgBSourcePath,
		CheckSum:   orgBProvisionerChecksum,
		Updated:    1_700_000_100,
	})
	k8s := newOrgScopedDashboardClient(orgA, editorDash, orgBProvisioned)

	cfg := setting.NewCfg()
	svc, err := dashboardservice.ProvideDashboardServiceImpl(
		cfg,
		nil,
		featuremgmt.WithFeatures(),
		nil,
		actest.FakeAccessControl{ExpectedEvaluate: true},
		&actest.FakeService{},
		foldertest.NewFakeService(),
		prometheus.NewRegistry(),
		quotatest.New(false, nil),
		&orgtest.FakeOrgService{ExpectedOrgs: []*org.OrgDTO{{ID: provisioningOrgA, Name: "org-a"}, {ID: provisioningOrgB, Name: "org-b"}}},
		publicdashboards.NewFakePublicDashboardServiceWrapper(t),
		nil,
		nil,
		nil,
		k8s,
	)
	require.NoError(t, err)

	prov := provisioning.NewProvisioningServiceMock(context.Background())
	prov.GetDashboardProvisionerResolvedPathFunc = func(name string) string {
		if name == provisionerName {
			return provisionerRoot
		}
		return ""
	}
	prov.GetAllowUIUpdatesFromConfigFunc = func(string) bool { return false }
	return svc, prov
}

func TestGetProvisionedDashboardDataByDashboardIDOtherOrgSourcePath(t *testing.T) {
	svc, _ := provisioningFixture(t)
	editor := editorInOrg(provisioningOrgB)
	ctx := identity.WithRequester(context.Background(), editor)

	got, err := svc.GetProvisionedDashboardDataByDashboardID(ctx, sharedDashboardID)
	require.NoError(t, err)
	require.Nil(t, got, "org B must not receive org A's file provisioning path for dashboard id %d", sharedDashboardID)
}

func TestGetProvisionedDashboardDataByDashboardIDSameOrgStillReturnsPath(t *testing.T) {
	svc, _ := provisioningFixture(t)
	owner := editorInOrg(provisioningOrgA)
	ctx := identity.WithRequester(context.Background(), owner)

	got, err := svc.GetProvisionedDashboardDataByDashboardID(ctx, sharedDashboardID)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, orgASourcePath, got.ExternalID)
	require.Equal(t, provisionerName, got.Name)
}

func TestImportDashboardOtherOrgProvisionedIDIsNotRejected(t *testing.T) {
	svc, _ := provisioningFixture(t)
	editor := editorInOrg(provisioningOrgB)
	ctx := identity.WithRequester(context.Background(), editor)

	_, err := svc.ImportDashboard(ctx, &dashboards.SaveDashboardDTO{
		OrgID:     provisioningOrgB,
		Overwrite: true,
		User:      editor,
		Dashboard: dashboardModel(orgBEditorDashboardUID, "Org B editor", sharedDashboardID, 1),
	})
	require.NotErrorIs(t, err, dashboards.ErrDashboardCannotSaveProvisionedDashboard)
	require.NoError(t, err)
}

func TestSaveDashboardOtherOrgProvisionedIDIsNotRejected(t *testing.T) {
	svc, _ := provisioningFixture(t)
	editor := editorInOrg(provisioningOrgB)
	ctx := identity.WithRequester(context.Background(), editor)

	_, err := svc.SaveDashboard(ctx, &dashboards.SaveDashboardDTO{
		OrgID:     provisioningOrgB,
		Overwrite: true,
		User:      editor,
		Dashboard: dashboardModel(orgBEditorDashboardUID, "Org B editor", sharedDashboardID, 1),
	}, false)
	require.NotErrorIs(t, err, dashboards.ErrDashboardCannotSaveProvisionedDashboard)
	require.NoError(t, err)
}

func TestImportDashboardSameOrgProvisionedIDIsRejected(t *testing.T) {
	svc, _ := provisioningFixture(t)
	editor := editorInOrg(provisioningOrgB)
	ctx := identity.WithRequester(context.Background(), editor)

	_, err := svc.ImportDashboard(ctx, &dashboards.SaveDashboardDTO{
		OrgID:     provisioningOrgB,
		Overwrite: true,
		User:      editor,
		Dashboard: dashboardModel(orgBProvisionedDashUID, "Org B provisioned", orgBProvisionedDashboardID, 1),
	})
	require.ErrorIs(t, err, dashboards.ErrDashboardCannotSaveProvisionedDashboard)
}

func TestGetDashboardHidesOtherOrgProvisionedPath(t *testing.T) {
	svc, prov := provisioningFixture(t)
	hs := dashboardHTTPServer(svc, prov)
	editor := editorInOrg(provisioningOrgB)
	editor.Permissions = map[int64]map[string][]string{
		provisioningOrgB: {
			dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsProvider.GetResourceScopeUID(orgBEditorDashboardUID)},
		},
	}

	rsp := hs.GetDashboard(dashboardRequest(editor, orgBEditorDashboardUID))
	require.Equal(t, http.StatusOK, rsp.Status(), string(rsp.Body()))

	var body dtos.DashboardFullWithMeta
	require.NoError(t, json.Unmarshal(rsp.Body(), &body))
	require.Empty(t, body.Meta.ProvisionedExternalId)
	require.False(t, body.Meta.Provisioned)
	require.NotContains(t, string(rsp.Body()), orgARelativePath)
	require.NotContains(t, string(rsp.Body()), orgASourcePath)
}

func TestGetDashboardReturnsSameOrgProvisionedPath(t *testing.T) {
	svc, prov := provisioningFixture(t)
	hs := dashboardHTTPServer(svc, prov)
	editor := editorInOrg(provisioningOrgB)
	editor.Permissions = map[int64]map[string][]string{
		provisioningOrgB: {
			dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsProvider.GetResourceScopeUID(orgBProvisionedDashUID)},
		},
	}

	rsp := hs.GetDashboard(dashboardRequest(editor, orgBProvisionedDashUID))
	require.Equal(t, http.StatusOK, rsp.Status(), string(rsp.Body()))

	var body dtos.DashboardFullWithMeta
	require.NoError(t, json.Unmarshal(rsp.Body(), &body))
	require.True(t, body.Meta.Provisioned)
	require.Equal(t, orgBRelativePath, body.Meta.ProvisionedExternalId)
	require.NotContains(t, string(rsp.Body()), orgASourcePath)
}

func dashboardHTTPServer(svc *dashboardservice.DashboardServiceImpl, prov *provisioning.ProvisioningServiceMock) *HTTPServer {
	return &HTTPServer{
		Cfg:                          setting.NewCfg(),
		log:                          log.New("test"),
		tracer:                       tracing.InitializeTracerForTest(),
		AccessControl:                acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		DashboardService:             svc,
		dashboardProvisioningService: svc,
		ProvisioningService:          prov,
	}
}

func dashboardRequest(editor *user.SignedInUser, uid string) *contextmodel.ReqContext {
	req := httptestNewRequest(uid)
	ctx := identity.WithRequester(req.Context(), editor)
	req = req.WithContext(ctx)
	req = web.SetURLParams(req, map[string]string{":uid": uid})
	return &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: editor,
		IsSignedIn:   true,
		Logger:       log.New("test"),
	}
}

func httptestNewRequest(uid string) *http.Request {
	req, err := http.NewRequest(http.MethodGet, "/api/dashboards/uid/"+uid, nil)
	if err != nil {
		panic(err)
	}
	return req
}

func dashboardModel(uid, title string, id int64, version int) *dashboards.Dashboard {
	dash := dashboards.NewDashboard(title)
	dash.SetUID(uid)
	dash.SetID(id)
	dash.SetVersion(version)
	dash.Data = simplejson.NewFromAny(map[string]any{
		"title":   title,
		"uid":     uid,
		"id":      id,
		"version": version,
	})
	dash.Title = title
	dash.UID = uid
	dash.ID = id
	dash.Version = version
	return dash
}

// silence unused in case the mapper helper is swapped for the product one
var _ dashboardclient.K8sHandlerWithFallback = (*orgScopedDashboardClient)(nil)
