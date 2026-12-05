package libraryelements

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/require"
	clientrest "k8s.io/client-go/rest"

	dashboardV0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	grafanaapiserver "github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/apiserver/options"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

// Bounds a fixed name lookup or one list page must meet. They fit a couple of
// ordinary panels and are smaller than the multi-page payloads served below.
const (
	maxLibraryPanelListBytes    = 1 << 20
	maxLibraryPanelListRequests = 2
	maxLibraryPanelObjectsRead  = 4

	libraryPanelListPageSize   = 2
	libraryPanelBulkPanelCount = 16
	libraryPanelBulkPadBytes   = 180 << 10

	libraryPanelWantedName     = "wanted-panel"
	libraryPanelRestrictedFold = "restricted-folder"
)

// libraryPanelListDashboardStub satisfies the connection lookup the legacy DTO
// conversion performs. It returns no connections.
type libraryPanelListDashboardStub struct {
	dashboards.DashboardService
}

func (libraryPanelListDashboardStub) GetDashboardsByLibraryPanelUID(context.Context, string, int64) ([]*dashboards.DashboardRef, error) {
	return nil, nil
}

// libraryPanelListCall is one List the handler issued against the stand-in store.
type libraryPanelListCall struct {
	serviceIdentity bool
	bytes           int
	objects         int
	folders         []string
	titleScoped     bool
}

// libraryPanelListStore is the stand-in for library panel storage behind the
// in-process client. Identity handling matches GetDirectRestConfig: a requester
// already on the request context is kept, and otherwise the signed-in user is
// attached. Service identity receives every folder. The caller's identity
// receives only the general folder, which is the folder a Viewer can read.
// A list whose field or label selector names the requested title returns only
// that panel. Any other list is an unscoped walk paged with continue tokens
// and no byte cap, which is how the legacy list store pages.
type libraryPanelListStore struct {
	mu      sync.Mutex
	calls   []libraryPanelListCall
	general []map[string]any
	all     []map[string]any
	wanted  map[string]any
	viewer  *user.SignedInUser
}

func (s *libraryPanelListStore) GetDirectRestConfig(c *contextmodel.ReqContext) *clientrest.Config {
	return &clientrest.Config{
		Host:  "https://library-panels.invalid",
		QPS:   50,
		Burst: 100,
		Transport: &options.RoundTripperFunc{
			Fn: func(req *http.Request) (*http.Response, error) {
				ctx := req.Context()
				// Same preservation rule as pkg/services/apiserver/service.go GetDirectRestConfig.
				if _, err := identity.GetRequester(ctx); err != nil {
					ctx = identity.WithRequester(ctx, c.SignedInUser)
				}
				return s.serve(req.WithContext(ctx)), nil
			},
		},
	}
}

func (libraryPanelListStore) DirectlyServeHTTP(http.ResponseWriter, *http.Request) {}

func (libraryPanelListStore) IsReady() bool { return true }

func (s *libraryPanelListStore) Calls() []libraryPanelListCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]libraryPanelListCall, len(s.calls))
	copy(out, s.calls)
	return out
}

func (s *libraryPanelListStore) serve(req *http.Request) *http.Response {
	if req.Method != http.MethodGet || !strings.Contains(req.URL.Path, "/"+dashboardV0.LIBRARY_PANEL_RESOURCE) {
		return jsonHTTPResponse(http.StatusNotFound, []byte(`{"message":"not found"}`))
	}

	query := req.URL.Query()
	serviceIdentity := identity.IsServiceIdentity(req.Context())
	titleScoped := selectorNamesTitle(query.Get("fieldSelector"), libraryPanelWantedName) ||
		selectorNamesTitle(query.Get("labelSelector"), libraryPanelWantedName)

	var source []map[string]any
	switch {
	case titleScoped:
		source = []map[string]any{s.wanted}
	case serviceIdentity:
		source = s.all
	default:
		source = s.general
	}

	page, folders := pageLibraryPanels(source, query)
	body, err := json.Marshal(map[string]any{
		"apiVersion": dashboardV0.APIVERSION,
		"kind":       "LibraryPanelList",
		"metadata":   map[string]any{"resourceVersion": "1", "continue": continueToken(source, query)},
		"items":      page,
	})
	if err != nil {
		return jsonHTTPResponse(http.StatusInternalServerError, []byte(`{"message":"encode"}`))
	}

	s.mu.Lock()
	s.calls = append(s.calls, libraryPanelListCall{
		serviceIdentity: serviceIdentity,
		bytes:           len(body),
		objects:         len(page),
		folders:         folders,
		titleScoped:     titleScoped,
	})
	s.mu.Unlock()

	resp := jsonHTTPResponse(http.StatusOK, body)
	resp.Request = req
	return resp
}

func pageLibraryPanels(source []map[string]any, query map[string][]string) ([]map[string]any, []string) {
	start := 0
	if raw := firstQuery(query, "continue"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err == nil && parsed > 0 {
			start = parsed
		}
	}
	limit := libraryPanelListPageSize
	if raw := firstQuery(query, "limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err == nil && parsed > 0 && parsed < limit {
			limit = parsed
		}
	}
	if start > len(source) {
		start = len(source)
	}
	end := start + limit
	if end > len(source) {
		end = len(source)
	}
	page := source[start:end]
	folders := make([]string, 0, len(page))
	for _, item := range page {
		folders = append(folders, libraryPanelFolder(item))
	}
	return page, folders
}

func continueToken(source []map[string]any, query map[string][]string) string {
	start := 0
	if raw := firstQuery(query, "continue"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err == nil && parsed > 0 {
			start = parsed
		}
	}
	limit := libraryPanelListPageSize
	if raw := firstQuery(query, "limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err == nil && parsed > 0 && parsed < limit {
			limit = parsed
		}
	}
	end := start + limit
	if end >= len(source) {
		return ""
	}
	return strconv.Itoa(end)
}

func firstQuery(query map[string][]string, key string) string {
	values := query[key]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func selectorNamesTitle(selector, name string) bool {
	if selector == "" || name == "" {
		return false
	}
	for _, requirement := range strings.Split(selector, ",") {
		requirement = strings.TrimSpace(requirement)
		if requirement == name || strings.HasSuffix(requirement, "="+name) {
			return true
		}
	}
	return false
}

func libraryPanelFolder(item map[string]any) string {
	metadata, _ := item["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	folderUID, _ := annotations[utils.AnnoKeyFolder].(string)
	return folderUID
}

func jsonHTTPResponse(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func enableKubernetesLibraryPanels(t *testing.T) {
	t.Helper()
	flag := featuremgmt.FlagLibraryelementsKubernetesLibraryPanels
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		flag: {
			Key:            flag,
			State:          memprovider.Enabled,
			DefaultVariant: "enabled",
			Variants:       map[string]any{"enabled": true},
		},
	})))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })
}

func folderScopedViewer() *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  42,
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Login:   "viewer",
		Permissions: map[int64]map[string][]string{
			1: {
				ActionLibraryPanelsRead: {
					folder.ScopeFoldersProvider.GetResourceScopeUID(accesscontrol.GeneralFolderUID),
				},
			},
		},
	}
}

func libraryPanelObject(uid, title, folderUID, description string) map[string]any {
	return map[string]any{
		"apiVersion": dashboardV0.APIVERSION,
		"kind":       "LibraryPanel",
		"metadata": map[string]any{
			"name":       uid,
			"generation": int64(1),
			"annotations": map[string]any{
				utils.AnnoKeyFolder: folderUID,
			},
		},
		"spec": map[string]any{
			"type":        "text",
			"title":       title,
			"description": description,
			"options":     map[string]any{},
			"fieldConfig": map[string]any{},
		},
	}
}

func newLibraryPanelOrg() *libraryPanelListStore {
	pad := strings.Repeat("x", libraryPanelBulkPadBytes)
	general := make([]map[string]any, 0, libraryPanelBulkPanelCount+1)
	restricted := make([]map[string]any, 0, libraryPanelBulkPanelCount)
	for i := 0; i < libraryPanelBulkPanelCount; i++ {
		general = append(general, libraryPanelObject(
			"general-"+strconv.Itoa(i),
			"general-panel-"+strconv.Itoa(i),
			accesscontrol.GeneralFolderUID,
			pad,
		))
		restricted = append(restricted, libraryPanelObject(
			"restricted-"+strconv.Itoa(i),
			"restricted-panel-"+strconv.Itoa(i),
			libraryPanelRestrictedFold,
			pad,
		))
	}
	wanted := libraryPanelObject("wanted-uid", libraryPanelWantedName, accesscontrol.GeneralFolderUID, "small")
	general = append(general, wanted)

	all := make([]map[string]any, 0, len(restricted)+len(general))
	all = append(all, restricted...)
	all = append(all, general...)
	return &libraryPanelListStore{general: general, all: all, wanted: wanted}
}

func newLibraryPanelService(store grafanaapiserver.DirectRestConfigProvider) *LibraryElementService {
	return &LibraryElementService{
		log: log.NewNopLogger(),
		AccessControl: actest.FakeAccessControl{
			ExpectedEvaluate: true,
		},
		k8sHandler: newLibraryElementsK8sHandler(
			nil,
			store,
			nil,
			nil,
			libraryPanelListDashboardStub{},
		),
	}
}

func libraryPanelReqContext(method, target string, params map[string]string, viewer *user.SignedInUser) (*contextmodel.ReqContext, *httptest.ResponseRecorder) {
	req := httptest.NewRequest(method, target, nil)
	req = web.SetURLParams(req, params)
	req = req.WithContext(identity.WithRequester(req.Context(), viewer))
	recorder := httptest.NewRecorder()
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(target, recorder),
		},
		SignedInUser: viewer,
		Logger:       log.NewNopLogger(),
	}, recorder
}

func assertLibraryPanelListBounded(t *testing.T, calls []libraryPanelListCall) {
	t.Helper()
	var totalBytes, totalObjects int
	for _, call := range calls {
		totalBytes += call.bytes
		totalObjects += call.objects
		require.Falsef(t, call.serviceIdentity, "list must run as the caller, not the service identity: %+v", calls)
		for _, folderUID := range call.folders {
			require.NotEqualf(t, libraryPanelRestrictedFold, folderUID, "list retained a panel the caller cannot read: %+v", calls)
		}
	}
	require.LessOrEqualf(t, len(calls), maxLibraryPanelListRequests, "list kept following continue: %+v", calls)
	require.LessOrEqualf(t, totalBytes, maxLibraryPanelListBytes, "list retained %d bytes", totalBytes)
	require.LessOrEqualf(t, totalObjects, maxLibraryPanelObjectsRead, "list retained %d panels", totalObjects)
}

func TestLibraryPanelNameRouteAuthorizesFolderScopedViewer(t *testing.T) {
	viewer := folderScopedViewer()
	// The name route registers this evaluator with no resource scope.
	evaluator := accesscontrol.EvalPermission(ActionLibraryPanelsRead)

	require.True(t, evaluator.Evaluate(viewer.GetPermissions()))

	nobody := folderScopedViewer()
	nobody.Permissions = map[int64]map[string][]string{1: {}}
	require.False(t, evaluator.Evaluate(nobody.GetPermissions()))
}

func TestKubernetesLibraryPanelNameLookupDoesNotLoadTheOrganization(t *testing.T) {
	enableKubernetesLibraryPanels(t)

	store := newLibraryPanelOrg()
	store.viewer = folderScopedViewer()
	service := newLibraryPanelService(store)
	reqContext, recorder := libraryPanelReqContext(
		http.MethodGet,
		"/api/library-elements/name/"+libraryPanelWantedName,
		map[string]string{":name": libraryPanelWantedName},
		store.viewer,
	)

	service.getByNameHandler(reqContext)

	require.Equalf(t, http.StatusOK, recorder.Code, "body: %s", recorder.Body.String())
	var payload model.LibraryElementArrayResponse
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &payload))
	require.NotEmpty(t, payload.Result)
	require.Equal(t, libraryPanelWantedName, payload.Result[0].Name)

	calls := store.Calls()
	require.NotEmpty(t, calls)
	assertLibraryPanelListBounded(t, calls)
	require.Truef(t, calls[0].titleScoped, "name lookup must constrain the list to the requested title, calls: %+v", calls)
}

func TestKubernetesLibraryPanelListDoesNotAccumulateEveryPanel(t *testing.T) {
	enableKubernetesLibraryPanels(t)

	store := newLibraryPanelOrg()
	store.viewer = folderScopedViewer()
	service := newLibraryPanelService(store)
	reqContext, recorder := libraryPanelReqContext(
		http.MethodGet,
		"/api/library-elements?perPage=1&page=1&searchString="+libraryPanelWantedName,
		nil,
		store.viewer,
	)

	service.getAllHandler(reqContext)

	require.Equalf(t, http.StatusOK, recorder.Code, "body: %s", recorder.Body.String())
	var payload model.LibraryElementSearchResponse
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &payload))
	require.LessOrEqual(t, len(payload.Result.Elements), 1)
	require.Equal(t, 1, payload.Result.PerPage)

	calls := store.Calls()
	require.NotEmpty(t, calls)
	assertLibraryPanelListBounded(t, calls)
}
