package libraryelements

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	hiddenCreatorLogin = "hidden-automation"
	hiddenEditorLogin  = "hidden-editor"
	hiddenCreatorEmail = "hidden-automation@example.com"
	hiddenEditorEmail  = "hidden-editor@example.com"
	libraryPanelUID    = "shared-panel"
	libraryPanelTitle  = "Shared Panel"
)

// TestKubernetesLibraryPanelRoutesHideHiddenUsers drives the compatibility
// handlers that serve /api/library-elements when libraryelements.kubernetesLibraryPanels
// is on. hidden_users lists the creator and the editor. Callers who are not
// Grafana admins and are not that hidden user must not receive the login, user
// id, or email-derived avatar URL.
func TestKubernetesLibraryPanelRoutesHideHiddenUsers(t *testing.T) {
	cfg := setting.NewCfg()
	cfg.HiddenUsers = map[string]struct{}{
		hiddenCreatorLogin: {},
		hiddenEditorLogin:  {},
	}
	creator := &user.User{ID: 9, UID: "hiddenuid", Login: hiddenCreatorLogin, Email: hiddenCreatorEmail}
	editor := &user.User{ID: 10, UID: "editoruid", Login: hiddenEditorLogin, Email: hiddenEditorEmail}
	viewer := &user.SignedInUser{
		UserID:  2,
		OrgID:   1,
		Login:   "viewer",
		OrgRole: org.RoleViewer,
	}
	orgAdmin := &user.SignedInUser{
		UserID:  3,
		OrgID:   1,
		Login:   "org-admin",
		OrgRole: org.RoleAdmin,
	}
	grafanaAdmin := &user.SignedInUser{
		UserID:         4,
		OrgID:          1,
		Login:          "grafana-admin",
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: true,
	}
	creatorCaller := &user.SignedInUser{
		UserID:  creator.ID,
		OrgID:   1,
		Login:   creator.Login,
		OrgRole: org.RoleEditor,
	}

	require.True(t, dtos.IsHiddenUser(hiddenCreatorLogin, viewer, cfg))
	require.True(t, dtos.IsHiddenUser(hiddenEditorLogin, viewer, cfg))
	require.True(t, dtos.IsHiddenUser(hiddenCreatorLogin, orgAdmin, cfg))
	require.False(t, dtos.IsHiddenUser(hiddenCreatorLogin, grafanaAdmin, cfg))
	require.False(t, dtos.IsHiddenUser(hiddenCreatorLogin, creatorCaller, cfg))
	require.True(t, dtos.IsHiddenUser(hiddenEditorLogin, creatorCaller, cfg))

	service, dashboardsSvc := newHiddenUserLibraryService(t, cfg, creator, editor)
	creatorAvatar := dtos.GetGravatarUrl(cfg, hiddenCreatorEmail)
	editorAvatar := dtos.GetGravatarUrl(cfg, hiddenEditorEmail)

	assertPanelUsers := func(t *testing.T, element model.LibraryElementDTO, createdVisible, updatedVisible bool) {
		t.Helper()
		if createdVisible {
			requireVisibleLibraryUser(t, element.Meta.CreatedBy, creator, creatorAvatar)
		} else {
			requireHiddenLibraryUser(t, element.Meta.CreatedBy)
		}
		if updatedVisible {
			requireVisibleLibraryUser(t, element.Meta.UpdatedBy, editor, editorAvatar)
		} else {
			requireHiddenLibraryUser(t, element.Meta.UpdatedBy)
		}
	}

	t.Run("get by uid", func(t *testing.T) {
		body := callLibraryHandler(t, service, http.MethodGet, "/api/library-elements/"+libraryPanelUID, nil, map[string]string{":uid": libraryPanelUID}, viewer, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getHandler(c)
		})
		var got model.LibraryElementResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assertPanelUsers(t, got.Result, false, false)
	})

	t.Run("list", func(t *testing.T) {
		body := callLibraryHandler(t, service, http.MethodGet, "/api/library-elements", nil, nil, viewer, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getAllHandler(c)
		})
		var got model.LibraryElementSearchResponse
		require.NoError(t, json.Unmarshal(body, &got))
		require.Len(t, got.Result.Elements, 1)
		assertPanelUsers(t, got.Result.Elements[0], false, false)
	})

	t.Run("get by name", func(t *testing.T) {
		body := callLibraryHandler(t, service, http.MethodGet, "/api/library-elements/name/by-name", nil, map[string]string{":name": libraryPanelTitle}, viewer, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getByNameHandler(c)
		})
		var got model.LibraryElementArrayResponse
		require.NoError(t, json.Unmarshal(body, &got))
		require.Len(t, got.Result, 1)
		assertPanelUsers(t, got.Result[0], false, false)
	})

	t.Run("connections copy creator identity", func(t *testing.T) {
		dashboardsSvc.ExpectedCalls = nil
		dashboardsSvc.On("GetDashboardsByLibraryPanelUID", mock.Anything, libraryPanelUID, int64(1)).Return([]*dashboards.DashboardRef{{
			ID:  40,
			UID: "dash-uid",
		}}, nil)
		resp := callLibraryHandlerResponse(t, service, http.MethodGet, "/api/library-elements/"+libraryPanelUID+"/connections/", nil, map[string]string{":uid": libraryPanelUID}, viewer, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getConnectionsHandler(c)
		})
		require.Equal(t, http.StatusOK, resp.Status())
		var got model.LibraryElementConnectionsResponse
		require.NoError(t, json.Unmarshal(resp.Body(), &got))
		require.Len(t, got.Result, 1)
		requireHiddenLibraryUser(t, got.Result[0].CreatedBy)
	})

	t.Run("create response", func(t *testing.T) {
		payload := []byte(`{"name":"Shared Panel","kind":1,"uid":"shared-panel","model":{"type":"text","title":"Shared Panel","options":{},"fieldConfig":{}}}`)
		body := callLibraryHandler(t, service, http.MethodPost, "/api/library-elements", payload, nil, viewer, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.createHandler(c)
		})
		var got model.LibraryElementResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assertPanelUsers(t, got.Result, false, false)
	})

	t.Run("patch response", func(t *testing.T) {
		payload := []byte(`{"name":"Shared Panel","kind":1,"version":1,"folderId":-1,"uid":"shared-panel","model":{"type":"text","title":"Shared Panel","options":{},"fieldConfig":{}}}`)
		body := callLibraryHandler(t, service, http.MethodPatch, "/api/library-elements/"+libraryPanelUID, payload, map[string]string{":uid": libraryPanelUID}, viewer, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.patchHandler(c)
		})
		var got model.LibraryElementResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assertPanelUsers(t, got.Result, false, false)
	})

	t.Run("org admin is not exempt", func(t *testing.T) {
		body := callLibraryHandler(t, service, http.MethodGet, "/api/library-elements/"+libraryPanelUID, nil, map[string]string{":uid": libraryPanelUID}, orgAdmin, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getHandler(c)
		})
		var got model.LibraryElementResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assertPanelUsers(t, got.Result, false, false)
	})

	t.Run("grafana admin still receives hidden identities", func(t *testing.T) {
		body := callLibraryHandler(t, service, http.MethodGet, "/api/library-elements/"+libraryPanelUID, nil, map[string]string{":uid": libraryPanelUID}, grafanaAdmin, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getHandler(c)
		})
		var got model.LibraryElementResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assertPanelUsers(t, got.Result, true, true)
	})

	t.Run("hidden user sees only their own identity", func(t *testing.T) {
		body := callLibraryHandler(t, service, http.MethodGet, "/api/library-elements/"+libraryPanelUID, nil, map[string]string{":uid": libraryPanelUID}, creatorCaller, func(s *LibraryElementService, c *contextmodel.ReqContext) response.Response {
			return s.getHandler(c)
		})
		var got model.LibraryElementResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assertPanelUsers(t, got.Result, true, false)
	})

	t.Run("reader without panel permission does not receive the login", func(t *testing.T) {
		service.AccessControl = actest.FakeAccessControl{ExpectedEvaluate: false}
		t.Cleanup(func() {
			service.AccessControl = actest.FakeAccessControl{ExpectedEvaluate: true}
		})
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/library-elements/"+libraryPanelUID, nil)
		req = web.SetURLParams(req, map[string]string{":uid": libraryPanelUID})
		reqContext := newLibraryReqContext(recorder, req, viewer)
		require.Nil(t, service.getHandler(reqContext))
		require.Equal(t, http.StatusForbidden, recorder.Code)
		require.NotContains(t, recorder.Body.String(), hiddenCreatorLogin)
		require.NotContains(t, recorder.Body.String(), hiddenEditorLogin)
		require.NotContains(t, recorder.Body.String(), creatorAvatar)
	})
}

func requireHiddenLibraryUser(t *testing.T, got model.LibraryElementDTOMetaUser) {
	t.Helper()
	require.Zero(t, got.Id)
	require.Empty(t, got.Name)
	require.Empty(t, got.AvatarUrl)
}

func requireVisibleLibraryUser(t *testing.T, got model.LibraryElementDTOMetaUser, account *user.User, avatar string) {
	t.Helper()
	require.Equal(t, account.ID, got.Id)
	require.Equal(t, account.Login, got.Name)
	require.Equal(t, avatar, got.AvatarUrl)
}

func newHiddenUserLibraryService(t *testing.T, cfg *setting.Cfg, creator, editor *user.User) (*LibraryElementService, *dashboards.FakeDashboardService) {
	t.Helper()
	flag := featuremgmt.FlagLibraryelementsKubernetesLibraryPanels
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		flag: {
			Key:            flag,
			DefaultVariant: "enabled",
			Variants:       map[string]any{"enabled": true},
		},
	})))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })

	panel := map[string]any{
		"apiVersion": "dashboard.grafana.app/v0alpha1",
		"kind":       "LibraryPanel",
		"metadata": map[string]any{
			"name":              libraryPanelUID,
			"creationTimestamp": "2024-01-02T03:04:05Z",
			"annotations": map[string]any{
				"grafana.app/createdBy":        "user:" + creator.UID,
				"grafana.app/updatedBy":        "user:" + editor.UID,
				"grafana.app/updatedTimestamp": "2024-02-03T04:05:06Z",
			},
		},
		"spec": map[string]any{
			"type":        "text",
			"title":       libraryPanelTitle,
			"options":     map[string]any{},
			"fieldConfig": map[string]any{},
		},
	}
	panelJSON, err := json.Marshal(panel)
	require.NoError(t, err)
	listJSON, err := json.Marshal(map[string]any{
		"apiVersion": "dashboard.grafana.app/v0alpha1",
		"kind":       "LibraryPanelList",
		"metadata":   map[string]any{},
		"items":      []any{panel},
	})
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := panelJSON
		if r.Method == http.MethodGet && !strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/"+libraryPanelUID) {
			body = listJSON
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	userSvc := &usertest.FakeUserService{ExpectedListUsersByIdOrUid: []*user.User{creator, editor}}
	dashboardsSvc := &dashboards.FakeDashboardService{}
	dashboardsSvc.On("GetDashboardsByLibraryPanelUID", mock.Anything, libraryPanelUID, int64(1)).Return([]*dashboards.DashboardRef{}, nil)

	service := &LibraryElementService{
		Cfg:               cfg,
		AccessControl:     actest.FakeAccessControl{ExpectedEvaluate: true},
		dashboardsService: dashboardsSvc,
		k8sHandler: newLibraryElementsK8sHandler(
			cfg,
			testDirectRestConfigProvider{host: server.URL},
			nil,
			userSvc,
			dashboardsSvc,
		),
	}
	return service, dashboardsSvc
}

func callLibraryHandler(t *testing.T, service *LibraryElementService, method, target string, payload []byte, params map[string]string, viewer *user.SignedInUser, handler func(*LibraryElementService, *contextmodel.ReqContext) response.Response) []byte {
	t.Helper()
	recorder := httptest.NewRecorder()
	resp := invokeLibraryHandler(t, service, recorder, method, target, payload, params, viewer, handler)
	if resp == nil {
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		return recorder.Body.Bytes()
	}
	require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))
	return resp.Body()
}

func callLibraryHandlerResponse(t *testing.T, service *LibraryElementService, method, target string, payload []byte, params map[string]string, viewer *user.SignedInUser, handler func(*LibraryElementService, *contextmodel.ReqContext) response.Response) response.Response {
	t.Helper()
	return invokeLibraryHandler(t, service, httptest.NewRecorder(), method, target, payload, params, viewer, handler)
}

func invokeLibraryHandler(t *testing.T, service *LibraryElementService, recorder *httptest.ResponseRecorder, method, target string, payload []byte, params map[string]string, viewer *user.SignedInUser, handler func(*LibraryElementService, *contextmodel.ReqContext) response.Response) response.Response {
	t.Helper()
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req := httptest.NewRequest(method, target, body)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if params != nil {
		req = web.SetURLParams(req, params)
	}
	reqContext := newLibraryReqContext(recorder, req, viewer)
	return handler(service, reqContext)
}

func newLibraryReqContext(recorder *httptest.ResponseRecorder, req *http.Request, viewer *user.SignedInUser) *contextmodel.ReqContext {
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter("GET", recorder),
		},
		SignedInUser: viewer,
		Logger:       log.NewNopLogger(),
	}
}
