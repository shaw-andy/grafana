package dashboard

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	authlib "github.com/grafana/authlib/types"
	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	dashv2 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2"
	dashv2alpha1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2alpha1"
	dashv2beta1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2beta1"
	"github.com/grafana/grafana/apps/dashboard/pkg/migration"
	"github.com/grafana/grafana/apps/dashboard/pkg/migration/conversion"
	"github.com/grafana/grafana/apps/dashboard/pkg/migration/schemaversion"
	"github.com/grafana/grafana/pkg/api/routing"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/libraryelements"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	referencedLibraryPanelUID = "lib-referenced"
	secondLibraryPanelUID     = "lib-second"
	unrelatedLibraryPanelUID  = "lib-unrelated"
	unrelatedModelMarker      = "unrelated-library-panel-model"
	referencedRepeatValue     = "region"
	secondRepeatValue         = "host"
	// Large enough that selecting every model is a different outcome from
	// reading the one panel a dashboard references. CreateElement stores this
	// blob with no size check.
	unrelatedModelPayloadBytes = 32 * 1024
)

// libraryRead is one library-element read performed while a dashboard version
// conversion resolved repeat options.
type libraryRead struct {
	method             string
	orgRole            identity.RoleType
	grafanaAdmin       bool
	hasAdminRole       bool
	skipFolderForAdmin bool
	page               int
	perPage            int
	uids               []string
	modelBytes         int
	sawUnrelatedModel  bool
}

// recordingLibraryService delegates to the real library element service and
// records every read conversion performs. The real service still executes the
// SQL that selects library_element.model.
type recordingLibraryService struct {
	inner libraryelements.Service
	mu    sync.Mutex
	calls []libraryRead
}

func (r *recordingLibraryService) snapshot() []libraryRead {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]libraryRead, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *recordingLibraryService) reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}

func (r *recordingLibraryService) record(call libraryRead) {
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
}

func (r *recordingLibraryService) CreateElement(ctx context.Context, signedInUser identity.Requester, cmd model.CreateLibraryElementCommand) (model.LibraryElementDTO, error) {
	return r.inner.CreateElement(ctx, signedInUser, cmd)
}

func (r *recordingLibraryService) PatchLibraryElement(ctx context.Context, signedInUser identity.Requester, cmd model.PatchLibraryElementCommand, uid string) (model.LibraryElementDTO, error) {
	return r.inner.PatchLibraryElement(ctx, signedInUser, cmd, uid)
}

func (r *recordingLibraryService) DeleteLibraryElement(ctx context.Context, signedInUser identity.Requester, uid string) (int64, error) {
	return r.inner.DeleteLibraryElement(ctx, signedInUser, uid)
}

func (r *recordingLibraryService) DeleteLibraryElementsInFolder(ctx context.Context, signedInUser identity.Requester, folderUID string) error {
	return r.inner.DeleteLibraryElementsInFolder(ctx, signedInUser, folderUID)
}

func (r *recordingLibraryService) GetElement(ctx context.Context, signedInUser identity.Requester, cmd model.GetLibraryElementCommand) (model.LibraryElementDTO, error) {
	element, err := r.inner.GetElement(ctx, signedInUser, cmd)
	r.record(readFromRequester("GetElement", signedInUser, []model.LibraryElementDTO{element}, false, 0, 0))
	return element, err
}

func (r *recordingLibraryService) GetAllElements(ctx context.Context, signedInUser identity.Requester, query model.SearchLibraryElementsQuery) (model.LibraryElementSearchResult, error) {
	result, err := r.inner.GetAllElements(ctx, signedInUser, query)
	r.record(readFromRequester("GetAllElements", signedInUser, result.Elements, query.SkipFolderTreeForAdmin, query.Page, query.PerPage))
	return result, err
}

func readFromRequester(method string, requester identity.Requester, elements []model.LibraryElementDTO, skipFolder bool, page, perPage int) libraryRead {
	call := libraryRead{
		method:             method,
		orgRole:            roleOf(requester),
		grafanaAdmin:       requester != nil && requester.GetIsGrafanaAdmin(),
		hasAdminRole:       requester != nil && requester.HasRole(identity.RoleAdmin),
		skipFolderForAdmin: skipFolder,
		page:               page,
		perPage:            perPage,
	}
	for _, element := range elements {
		call.uids = append(call.uids, element.UID)
		call.modelBytes += len(element.Model)
		if bytesContainMarker(element.Model) {
			call.sawUnrelatedModel = true
		}
	}
	return call
}

func roleOf(requester identity.Requester) identity.RoleType {
	if requester == nil {
		return ""
	}
	if signedIn, ok := requester.(*user.SignedInUser); ok {
		return signedIn.OrgRole
	}
	if static, ok := requester.(*identity.StaticRequester); ok {
		return static.OrgRole
	}
	return ""
}

func bytesContainMarker(raw json.RawMessage) bool {
	return strings.Contains(string(raw), unrelatedModelMarker)
}

type emptyDatasourceIndexProvider struct{}

func (emptyDatasourceIndexProvider) Index(context.Context) *schemaversion.DatasourceIndex {
	return &schemaversion.DatasourceIndex{
		ByName: map[string]*schemaversion.DataSourceInfo{},
		ByUID:  map[string]*schemaversion.DataSourceInfo{},
	}
}

// libraryPanelFixture stores one small referenced panel and other panels whose
// models are large. Conversion of a dashboard that names only the referenced
// panel must not read those other models.
type libraryPanelFixture struct {
	namespace   string
	recorder    *recordingLibraryService
	provider    schemaversion.LibraryElementIndexProvider
	datasources schemaversion.DataSourceIndexProvider
}

func newLibraryPanelFixture(t *testing.T) *libraryPanelFixture {
	t.Helper()

	sqlStore := db.NewTestStore(t)
	cfg := setting.NewCfg()
	folderSvc := foldertest.NewFakeService()
	folderSvc.ExpectedFolder = &folder.Folder{ID: 0, OrgID: 1, UID: "general", Title: "General"}
	dashSvc := dashboards.NewFakeDashboardService(t)
	dashSvc.On("GetDashboardsByLibraryPanelUID", mock.Anything, mock.Anything, mock.Anything).Return([]*dashboards.DashboardRef{}, nil).Maybe()

	inner := libraryelements.ProvideService(
		cfg,
		sqlStore,
		routing.NewRouteRegister(),
		folderSvc,
		featuremgmt.WithFeatures(),
		actest.FakeAccessControl{ExpectedEvaluate: true},
		dashSvc,
		nil,
		nil,
	)
	recorder := &recordingLibraryService{inner: inner}
	editor := &user.SignedInUser{
		UserID:  1,
		OrgID:   1,
		OrgRole: org.RoleEditor,
		Login:   "editor",
		Name:    "Editor",
		Email:   "editor@example.com",
	}

	createPanel(t, inner, editor, referencedLibraryPanelUID, "Referenced", panelModel(referencedRepeatValue, "", 0))
	createPanel(t, inner, editor, secondLibraryPanelUID, "Second", panelModel(secondRepeatValue, "", 0))
	created := createPanel(t, inner, editor, unrelatedLibraryPanelUID, "Unrelated", panelModel("other", unrelatedModelMarker, unrelatedModelPayloadBytes))
	require.Greater(t, len(created.Model), unrelatedModelPayloadBytes, "library panel create stored the full model")

	// Same wrapper RegisterAPI wires through migration.Initialize: a namespace
	// cache in front of the production library-element index provider.
	provider := schemaversion.WrapLibraryElementProviderWithCache(&libraryElementIndexProvider{
		libraryElementService: recorder,
	}, time.Minute)

	return &libraryPanelFixture{
		namespace:   authlib.OrgNamespaceFormatter(editor.OrgID),
		recorder:    recorder,
		provider:    provider,
		datasources: emptyDatasourceIndexProvider{},
	}
}

func createPanel(t *testing.T, service libraryelements.Service, editor identity.Requester, uid, name string, raw json.RawMessage) model.LibraryElementDTO {
	t.Helper()
	created, err := service.CreateElement(context.Background(), editor, model.CreateLibraryElementCommand{
		UID:   uid,
		Name:  name,
		Kind:  int64(model.PanelElement),
		Model: raw,
	})
	require.NoError(t, err)
	return created
}

func panelModel(repeatValue, marker string, payloadBytes int) json.RawMessage {
	body := map[string]any{
		"type":            "text",
		"title":           "library panel",
		"repeat":          repeatValue,
		"repeatDirection": "h",
		"maxPerRow":       4,
	}
	if marker != "" {
		body["marker"] = marker
	}
	if payloadBytes > 0 {
		body["payload"] = strings.Repeat("A", payloadBytes)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return raw
}

func gridPanels(libraryUID string) []any {
	return []any{
		map[string]any{
			"id":    1,
			"title": "Library panel",
			"type":  "timeseries",
			"gridPos": map[string]any{
				"x": 0, "y": 0, "w": 6, "h": 3,
			},
			"libraryPanel": map[string]any{
				"uid":  libraryUID,
				"name": "Library panel",
			},
		},
	}
}

func rowPanels(libraryUID string) []any {
	return []any{
		map[string]any{
			"id":        1,
			"type":      "row",
			"title":     "Row",
			"collapsed": true,
			"gridPos": map[string]any{
				"x": 0, "y": 0, "w": 24, "h": 1,
			},
			// Collapsed library panel. Conversion reads repeat options from this
			// nested panel as well as from a panel that follows the row.
			"panels": []any{
				map[string]any{
					"id":    2,
					"title": "Collapsed library panel",
					"type":  "timeseries",
					"gridPos": map[string]any{
						"x": 0, "y": 1, "w": 6, "h": 3,
					},
					"libraryPanel": map[string]any{
						"uid":  libraryUID,
						"name": "Collapsed library panel",
					},
				},
			},
		},
		map[string]any{
			"id":    3,
			"title": "Library panel under the row",
			"type":  "timeseries",
			"gridPos": map[string]any{
				"x": 0, "y": 1, "w": 6, "h": 3,
			},
			"libraryPanel": map[string]any{
				"uid":  libraryUID,
				"name": "Library panel under the row",
			},
		},
	}
}

func v1Dashboard(namespace string, panels []any) *dashv1.Dashboard {
	return &dashv1.Dashboard{
		ObjectMeta: metav1.ObjectMeta{Name: "dash", Namespace: namespace},
		Spec: common.Unstructured{Object: map[string]any{
			"title":         "Library dashboard",
			"schemaVersion": 42,
			"panels":        panels,
		}},
	}
}

func v0Dashboard(namespace string, panels []any) *dashv0.Dashboard {
	return &dashv0.Dashboard{
		ObjectMeta: metav1.ObjectMeta{Name: "dash", Namespace: namespace},
		Spec: common.Unstructured{Object: map[string]any{
			"title":         "Library dashboard",
			"schemaVersion": 42,
			"panels":        panels,
		}},
	}
}

// assertSingleLibraryPanelRead fails while conversion builds an administrator
// index of every library panel model. A lookup of one panel by uid, as a
// non-administrator, passes.
func assertSingleLibraryPanelRead(t *testing.T, calls []libraryRead, allowedUIDs ...string) {
	t.Helper()
	require.NotEmpty(t, calls, "conversion did not read the referenced library panel")

	allowed := map[string]struct{}{}
	for _, uid := range allowedUIDs {
		allowed[uid] = struct{}{}
	}
	for _, call := range calls {
		require.Falsef(t, call.sawUnrelatedModel, "conversion read an unrelated library panel model (%d bytes, uids=%v)", call.modelBytes, call.uids)
		require.NotEqualf(t, "GetAllElements", call.method, "conversion listed every library panel (page=%d perPage=%d modelBytes=%d uids=%v)", call.page, call.perPage, call.modelBytes, call.uids)
		require.Falsef(t, call.hasAdminRole, "library read used an organization administrator (method=%s role=%s grafanaAdmin=%v)", call.method, call.orgRole, call.grafanaAdmin)
		require.Falsef(t, call.skipFolderForAdmin, "library read skipped the folder permission filter (method=%s)", call.method)
		for _, uid := range call.uids {
			if uid == "" {
				continue
			}
			_, ok := allowed[uid]
			require.Truef(t, ok, "conversion read library panel %q; only %v may be read", uid, allowedUIDs)
		}
	}
}

func repeatValuesV2Alpha1(dash *dashv2alpha1.Dashboard) []string {
	var values []string
	collectItems := func(items []dashv2alpha1.DashboardGridLayoutItemKind) {
		for _, item := range items {
			if item.Spec.Repeat != nil {
				values = append(values, item.Spec.Repeat.Value)
			}
		}
	}
	if dash.Spec.Layout.GridLayoutKind != nil {
		collectItems(dash.Spec.Layout.GridLayoutKind.Spec.Items)
	}
	if dash.Spec.Layout.RowsLayoutKind != nil {
		for _, row := range dash.Spec.Layout.RowsLayoutKind.Spec.Rows {
			if row.Spec.Layout.GridLayoutKind != nil {
				collectItems(row.Spec.Layout.GridLayoutKind.Spec.Items)
			}
		}
	}
	return values
}

func TestLibraryPanelConversionReadsOnlyTheReferencedPanel(t *testing.T) {
	// k8s ConvertToVersion passes a GroupVersioner as the conversion scope
	// context, not the HTTP request. These calls use a nil scope so the test
	// matches that entry: namespace comes from the stored dashboard, and the
	// reader identity is not available to the converter.
	fx := newLibraryPanelFixture(t)

	t.Run("v1 grid to v2alpha1", func(t *testing.T) {
		fx.recorder.reset()
		out := &dashv2alpha1.Dashboard{}
		err := conversion.Convert_V1_to_V2alpha1(v1Dashboard(fx.namespace, gridPanels(referencedLibraryPanelUID)), out, nil, fx.datasources, fx.provider)
		require.NoError(t, err)
		require.Equal(t, []string{referencedRepeatValue}, repeatValuesV2Alpha1(out))
		assertSingleLibraryPanelRead(t, fx.recorder.snapshot(), referencedLibraryPanelUID)
	})

	t.Run("v1 collapsed row to v2alpha1", func(t *testing.T) {
		fx.recorder.reset()
		// Fresh cache. A hit from the grid case would hide a second full read.
		fx.provider = schemaversion.WrapLibraryElementProviderWithCache(&libraryElementIndexProvider{
			libraryElementService: fx.recorder,
		}, time.Minute)
		out := &dashv2alpha1.Dashboard{}
		err := conversion.Convert_V1_to_V2alpha1(v1Dashboard(fx.namespace, rowPanels(referencedLibraryPanelUID)), out, nil, fx.datasources, fx.provider)
		require.NoError(t, err)
		require.Equal(t, []string{referencedRepeatValue, referencedRepeatValue}, repeatValuesV2Alpha1(out))
		assertSingleLibraryPanelRead(t, fx.recorder.snapshot(), referencedLibraryPanelUID)
	})
}

func TestLibraryPanelConversionEntryPointsReadOnlyTheReferencedPanel(t *testing.T) {
	// v0 conversion migrates the stored schema through the process-wide migrator
	// before it converts to v2. Production initializes that migrator at startup.
	migration.ResetForTesting()
	migration.Initialize(emptyDatasourceIndexProvider{}, &libraryElementIndexProvider{}, time.Minute)
	t.Cleanup(migration.ResetForTesting)

	fx := newLibraryPanelFixture(t)
	ds := fx.datasources
	sourceV1 := func() *dashv1.Dashboard {
		return v1Dashboard(fx.namespace, gridPanels(referencedLibraryPanelUID))
	}
	sourceV0 := func() *dashv0.Dashboard {
		return v0Dashboard(fx.namespace, gridPanels(referencedLibraryPanelUID))
	}

	cases := []struct {
		name string
		run  func(provider schemaversion.LibraryElementIndexProvider) (any, error)
	}{
		{
			name: "v0 to v2alpha1",
			run: func(provider schemaversion.LibraryElementIndexProvider) (any, error) {
				out := &dashv2alpha1.Dashboard{}
				err := conversion.Convert_V0_to_V2alpha1(sourceV0(), out, nil, ds, provider)
				return out, err
			},
		},
		{
			name: "v0 to v2beta1",
			run: func(provider schemaversion.LibraryElementIndexProvider) (any, error) {
				out := &dashv2beta1.Dashboard{}
				err := conversion.Convert_V0_to_V2beta1(sourceV0(), out, nil, ds, provider)
				return out, err
			},
		},
		{
			name: "v0 to v2",
			run: func(provider schemaversion.LibraryElementIndexProvider) (any, error) {
				out := &dashv2.Dashboard{}
				err := conversion.Convert_V0_to_V2(sourceV0(), out, nil, ds, provider)
				return out, err
			},
		},
		{
			name: "v1 to v2beta1",
			run: func(provider schemaversion.LibraryElementIndexProvider) (any, error) {
				out := &dashv2beta1.Dashboard{}
				err := conversion.Convert_V1_to_V2beta1(sourceV1(), out, nil, ds, provider)
				return out, err
			},
		},
		{
			name: "v1 to v2",
			run: func(provider schemaversion.LibraryElementIndexProvider) (any, error) {
				out := &dashv2.Dashboard{}
				err := conversion.Convert_V1beta1_to_V2(sourceV1(), out, nil, ds, provider)
				return out, err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx.recorder.reset()
			provider := schemaversion.WrapLibraryElementProviderWithCache(&libraryElementIndexProvider{
				libraryElementService: fx.recorder,
			}, time.Minute)
			out, err := tc.run(provider)
			require.NoError(t, err)
			encoded, marshalErr := json.Marshal(out)
			require.NoError(t, marshalErr)
			require.Contains(t, string(encoded), referencedRepeatValue, "conversion dropped the referenced library panel repeat value")
			assertSingleLibraryPanelRead(t, fx.recorder.snapshot(), referencedLibraryPanelUID)
		})
	}
}

func TestLibraryPanelConversionCacheDoesNotRetainOtherPanels(t *testing.T) {
	fx := newLibraryPanelFixture(t)

	fx.recorder.reset()
	first := &dashv2alpha1.Dashboard{}
	err := conversion.Convert_V1_to_V2alpha1(v1Dashboard(fx.namespace, gridPanels(referencedLibraryPanelUID)), first, nil, fx.datasources, fx.provider)
	require.NoError(t, err)
	require.Equal(t, []string{referencedRepeatValue}, repeatValuesV2Alpha1(first))

	second := &dashv2alpha1.Dashboard{}
	err = conversion.Convert_V1_to_V2alpha1(v1Dashboard(fx.namespace, gridPanels(secondLibraryPanelUID)), second, nil, fx.datasources, fx.provider)
	require.NoError(t, err)
	require.Equal(t, []string{secondRepeatValue}, repeatValuesV2Alpha1(second))

	// Both lookups share one namespace cache. The cache must not already hold
	// every panel after the first read, and neither read may include the
	// unrelated model.
	assertSingleLibraryPanelRead(t, fx.recorder.snapshot(), referencedLibraryPanelUID, secondLibraryPanelUID)
}

func TestRegisteredV1ToV2ConversionReadsOnlyTheReferencedPanel(t *testing.T) {
	fx := newLibraryPanelFixture(t)
	scheme := runtime.NewScheme()
	require.NoError(t, conversion.RegisterConversions(scheme, fx.datasources, fx.provider))

	fx.recorder.reset()
	out := &dashv2alpha1.Dashboard{}
	// nil context matches apiserver ConvertToVersion: the scope context is not
	// a context.Context, so conversion cannot see the dashboard reader.
	err := scheme.Convert(v1Dashboard(fx.namespace, gridPanels(referencedLibraryPanelUID)), out, nil)
	require.NoError(t, err)
	require.Equal(t, []string{referencedRepeatValue}, repeatValuesV2Alpha1(out))
	assertSingleLibraryPanelRead(t, fx.recorder.snapshot(), referencedLibraryPanelUID)
}

// pagingLibraryService returns a full page of unrelated models for every
// GetAllElements page. GetElement returns only the panel uid it was given.
// The production index provider decides how many pages to request.
type pagingLibraryService struct {
	mu        sync.Mutex
	pages     int
	getUIDs   []string
	adminRead bool
	modelJSON json.RawMessage
}

func (p *pagingLibraryService) CreateElement(context.Context, identity.Requester, model.CreateLibraryElementCommand) (model.LibraryElementDTO, error) {
	return model.LibraryElementDTO{}, nil
}

func (p *pagingLibraryService) PatchLibraryElement(context.Context, identity.Requester, model.PatchLibraryElementCommand, string) (model.LibraryElementDTO, error) {
	return model.LibraryElementDTO{}, nil
}

func (p *pagingLibraryService) DeleteLibraryElement(context.Context, identity.Requester, string) (int64, error) {
	return 0, nil
}

func (p *pagingLibraryService) DeleteLibraryElementsInFolder(context.Context, identity.Requester, string) error {
	return nil
}

func (p *pagingLibraryService) GetElement(_ context.Context, signedInUser identity.Requester, cmd model.GetLibraryElementCommand) (model.LibraryElementDTO, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.getUIDs = append(p.getUIDs, cmd.UID)
	if signedInUser != nil && signedInUser.HasRole(identity.RoleAdmin) {
		p.adminRead = true
	}
	raw := panelModel(referencedRepeatValue, "", 0)
	if cmd.UID == secondLibraryPanelUID {
		raw = panelModel(secondRepeatValue, "", 0)
	}
	return model.LibraryElementDTO{UID: cmd.UID, Name: cmd.UID, Kind: int64(model.PanelElement), Model: raw}, nil
}

func (p *pagingLibraryService) GetAllElements(_ context.Context, signedInUser identity.Requester, query model.SearchLibraryElementsQuery) (model.LibraryElementSearchResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pages++
	if signedInUser != nil && signedInUser.HasRole(identity.RoleAdmin) {
		p.adminRead = true
	}
	perPage := query.PerPage
	if perPage <= 0 {
		perPage = 100
	}
	elements := make([]model.LibraryElementDTO, perPage)
	payload := p.modelJSON
	for i := range elements {
		elements[i] = model.LibraryElementDTO{
			UID:   "bulk",
			Name:  "bulk",
			Kind:  int64(model.PanelElement),
			Model: payload,
		}
	}
	return model.LibraryElementSearchResult{
		Elements:   elements,
		TotalCount: int64(perPage * 100),
		Page:       query.Page,
		PerPage:    perPage,
	}, nil
}

func TestLibraryPanelIndexDoesNotPageEveryOrganizationPanel(t *testing.T) {
	pager := &pagingLibraryService{modelJSON: panelModel("other", unrelatedModelMarker, 64)}
	provider := &libraryElementIndexProvider{libraryElementService: pager}
	namespace := authlib.OrgNamespaceFormatter(1)

	out := &dashv2alpha1.Dashboard{}
	err := conversion.Convert_V1_to_V2alpha1(
		v1Dashboard(namespace, gridPanels(referencedLibraryPanelUID)),
		out,
		nil,
		emptyDatasourceIndexProvider{},
		provider,
	)
	require.NoError(t, err)

	pager.mu.Lock()
	defer pager.mu.Unlock()
	require.Zero(t, pager.pages, "index paged through library panels %d times", pager.pages)
	require.False(t, pager.adminRead, "index read library panels as an organization administrator")
	require.Equal(t, []string{referencedLibraryPanelUID}, pager.getUIDs)
	require.Equal(t, []string{referencedRepeatValue}, repeatValuesV2Alpha1(out))
}
