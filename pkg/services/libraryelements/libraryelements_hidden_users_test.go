package libraryelements

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/tracing"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

const (
	hiddenCreatorLogin = "hidden_creator"
	hiddenEditorLogin  = "hidden_editor"
	hiddenCreatorEmail = "hidden.creator@example.com"
	hiddenEditorEmail  = "hidden.editor@example.com"
)

// TestIntegration_LibraryElementResponsesOmitHiddenUsers is the spec for hidden_users
// on library panel responses. A caller who is not a Grafana server admin and is not
// the hidden account must not receive that account's id, login, or avatar URL.
// Org user search already applies this filter; these responses must too.
func TestIntegration_LibraryElementResponsesOmitHiddenUsers(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sc := setupTestScenario(t)
	ctx := context.Background()

	quotaService := quotatest.New(false, nil)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sc.sqlStore), sc.service.Cfg, quotaService)
	require.NoError(t, err)
	usrSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sc.sqlStore), orgSvc, sc.service.Cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	hiddenCreator, err := usrSvc.Create(ctx, &user.CreateUserCommand{
		Email: hiddenCreatorEmail,
		Login: hiddenCreatorLogin,
		Name:  "Hidden Creator",
		OrgID: sc.user.OrgID,
	})
	require.NoError(t, err)
	hiddenEditor, err := usrSvc.Create(ctx, &user.CreateUserCommand{
		Email: hiddenEditorEmail,
		Login: hiddenEditorLogin,
		Name:  "Hidden Editor",
		OrgID: sc.user.OrgID,
	})
	require.NoError(t, err)

	sc.service.Cfg.HiddenUsers = map[string]struct{}{
		hiddenCreator.Login: {},
		hiddenEditor.Login:  {},
	}

	creatorCaller := libraryCallerFrom(sc.reqContext.SignedInUser, hiddenCreator, org.RoleAdmin, false)
	editorCaller := libraryCallerFrom(sc.reqContext.SignedInUser, hiddenEditor, org.RoleEditor, false)
	visibleCaller := sc.reqContext.SignedInUser
	viewer := &user.SignedInUser{
		UserID:  50,
		OrgID:   sc.user.OrgID,
		OrgRole: org.RoleViewer,
		Login:   "viewer",
		Email:   "viewer@example.com",
		Name:    "Viewer",
		Permissions: map[int64]map[string][]string{
			sc.user.OrgID: {
				folder.ActionFoldersRead: {folder.ScopeFoldersAll},
				ActionLibraryPanelsRead:  {ScopeLibraryPanelsAll},
				ac.ActionOrgUsersRead:    {ac.ScopeUsersAll},
			},
		},
	}
	serverAdmin := libraryCallerFrom(sc.reqContext.SignedInUser, &user.User{
		ID:    60,
		Login: "server_admin",
		Email: "server.admin@example.com",
	}, org.RoleAdmin, true)

	sc.defaultGetDashByLP.Unset()
	sc.dashboardSvc.On("GetDashboardsByLibraryPanelUID", mock.Anything, mock.Anything, mock.Anything).
		Return([]*dashboards.DashboardRef{{
			ID:        9,
			UID:       "dash-for-hidden",
			FolderUID: folder.GeneralFolderUID,
		}}, nil)

	hiddenCmd := getCreatePanelCommand(sc.folder.ID, sc.folder.UID, "Hidden Library Panel")
	useLibraryCaller(sc, creatorCaller, map[string]string{}, hiddenCmd)
	createResp := sc.service.createHandler(sc.reqContext)
	hiddenCreated := validateAndUnMarshalResponse(t, createResp)

	visibleCmd := getCreatePanelCommand(sc.folder.ID, sc.folder.UID, "Visible Library Panel")
	useLibraryCaller(sc, visibleCaller, map[string]string{}, visibleCmd)
	visibleCreated := validateAndUnMarshalResponse(t, sc.service.createHandler(sc.reqContext))

	patchCmd := model.PatchLibraryElementCommand{
		FolderID:  sc.folder.ID, // nolint:staticcheck
		FolderUID: &sc.folder.UID,
		Name:      hiddenCreated.Result.Name,
		Model:     hiddenCmd.Model,
		Kind:      int64(model.PanelElement),
		Version:   hiddenCreated.Result.Version,
	}
	useLibraryCaller(sc, visibleCaller, map[string]string{":uid": hiddenCreated.Result.UID}, patchCmd)
	visibleEditorPatch := validateAndUnMarshalResponse(t, sc.service.patchHandler(sc.reqContext))

	patchCmd.Version = visibleEditorPatch.Result.Version
	useLibraryCaller(sc, editorCaller, map[string]string{":uid": hiddenCreated.Result.UID}, patchCmd)
	hiddenEditorPatch := validateAndUnMarshalResponse(t, sc.service.patchHandler(sc.reqContext))

	t.Run("creator create response keeps the caller's own identity", func(t *testing.T) {
		assertIdentityPresent(t, hiddenCreated.Result.Meta.CreatedBy, hiddenCreator)
		assertIdentityPresent(t, hiddenCreated.Result.Meta.UpdatedBy, hiddenCreator)
	})

	t.Run("visible editor patch response omits the hidden creator and keeps the editor", func(t *testing.T) {
		assertIdentityOmitted(t, visibleEditorPatch.Result.Meta.CreatedBy, hiddenCreator, sc.service.Cfg)
		require.Equal(t, visibleCaller.Login, visibleEditorPatch.Result.Meta.UpdatedBy.Name)
		require.Equal(t, visibleCaller.UserID, visibleEditorPatch.Result.Meta.UpdatedBy.Id)
	})

	t.Run("hidden editor patch response omits the other hidden user and keeps self", func(t *testing.T) {
		assertIdentityOmitted(t, hiddenEditorPatch.Result.Meta.CreatedBy, hiddenCreator, sc.service.Cfg)
		assertIdentityPresent(t, hiddenEditorPatch.Result.Meta.UpdatedBy, hiddenEditor)
	})

	t.Run("viewer get by uid omits hidden creator and hidden editor", func(t *testing.T) {
		useLibraryCaller(sc, viewer, map[string]string{":uid": hiddenCreated.Result.UID}, nil)
		body := sc.service.getHandler(sc.reqContext).Body()
		result := unmarshalLibraryElement(t, body)
		assertHiddenPairOmitted(t, result.Result.Meta, hiddenCreator, hiddenEditor, sc.service.Cfg)
		assertRawOmitsHiddenIdentity(t, body, hiddenCreator, hiddenEditor)
	})

	t.Run("viewer get by name omits hidden creator and hidden editor", func(t *testing.T) {
		useLibraryCaller(sc, viewer, map[string]string{":name": hiddenCreated.Result.Name}, nil)
		body := sc.service.getByNameHandler(sc.reqContext).Body()
		result := unmarshalLibraryElementArray(t, body)
		require.Len(t, result.Result, 1)
		assertHiddenPairOmitted(t, result.Result[0].Meta, hiddenCreator, hiddenEditor, sc.service.Cfg)
		assertRawOmitsHiddenIdentity(t, body, hiddenCreator, hiddenEditor)
	})

	t.Run("viewer list omits hidden identities and keeps a visible creator", func(t *testing.T) {
		useLibraryCaller(sc, viewer, map[string]string{}, nil)
		body := sc.service.getAllHandler(sc.reqContext).Body()
		var result libraryElementsSearch
		require.NoError(t, json.Unmarshal(body, &result))
		hiddenEl := findLibraryElement(t, result.Result.Elements, hiddenCreated.Result.UID)
		visibleEl := findLibraryElement(t, result.Result.Elements, visibleCreated.Result.UID)
		assertHiddenPairOmitted(t, hiddenEl.Meta, hiddenCreator, hiddenEditor, sc.service.Cfg)
		require.Equal(t, userInDbName, visibleEl.Meta.CreatedBy.Name)
		require.Equal(t, int64(1), visibleEl.Meta.CreatedBy.Id)
		require.Contains(t, visibleEl.Meta.CreatedBy.AvatarUrl, gravatarHash(t, "user.in.db@test.com"))
		assertRawOmitsHiddenIdentity(t, body, hiddenCreator, hiddenEditor)
	})

	t.Run("viewer connections omit the hidden creator", func(t *testing.T) {
		useLibraryCaller(sc, viewer, map[string]string{":uid": hiddenCreated.Result.UID}, nil)
		body := sc.service.getConnectionsHandler(sc.reqContext).Body()
		var result model.LibraryElementConnectionsResponse
		require.NoError(t, json.Unmarshal(body, &result))
		require.NotEmpty(t, result.Result)
		for _, connection := range result.Result {
			assertIdentityOmitted(t, connection.CreatedBy, hiddenCreator, sc.service.Cfg)
		}
		assertRawOmitsHiddenIdentity(t, body, hiddenCreator, hiddenEditor)
	})

	t.Run("hidden creator still sees self and not the hidden editor", func(t *testing.T) {
		useLibraryCaller(sc, creatorCaller, map[string]string{":uid": hiddenCreated.Result.UID}, nil)
		result := unmarshalLibraryElement(t, sc.service.getHandler(sc.reqContext).Body())
		assertIdentityPresent(t, result.Result.Meta.CreatedBy, hiddenCreator)
		assertIdentityOmitted(t, result.Result.Meta.UpdatedBy, hiddenEditor, sc.service.Cfg)
	})

	t.Run("hidden editor still sees self and not the hidden creator", func(t *testing.T) {
		useLibraryCaller(sc, editorCaller, map[string]string{":uid": hiddenCreated.Result.UID}, nil)
		result := unmarshalLibraryElement(t, sc.service.getHandler(sc.reqContext).Body())
		assertIdentityOmitted(t, result.Result.Meta.CreatedBy, hiddenCreator, sc.service.Cfg)
		assertIdentityPresent(t, result.Result.Meta.UpdatedBy, hiddenEditor)
	})

	t.Run("grafana server admin still receives hidden identities", func(t *testing.T) {
		useLibraryCaller(sc, serverAdmin, map[string]string{":uid": hiddenCreated.Result.UID}, nil)
		result := unmarshalLibraryElement(t, sc.service.getHandler(sc.reqContext).Body())
		assertIdentityPresent(t, result.Result.Meta.CreatedBy, hiddenCreator)
		assertIdentityPresent(t, result.Result.Meta.UpdatedBy, hiddenEditor)

		useLibraryCaller(sc, serverAdmin, map[string]string{}, nil)
		var listed libraryElementsSearch
		require.NoError(t, json.Unmarshal(sc.service.getAllHandler(sc.reqContext).Body(), &listed))
		hiddenEl := findLibraryElement(t, listed.Result.Elements, hiddenCreated.Result.UID)
		assertIdentityPresent(t, hiddenEl.Meta.CreatedBy, hiddenCreator)
		assertIdentityPresent(t, hiddenEl.Meta.UpdatedBy, hiddenEditor)
	})

	t.Run("org user search hides the same logins from the viewer", func(t *testing.T) {
		found, err := orgSvc.SearchOrgUsers(ctx, &org.SearchOrgUsersQuery{
			OrgID:              sc.user.OrgID,
			User:               viewer,
			ExcludeHiddenUsers: true,
			Page:               1,
			Limit:              50,
		})
		require.NoError(t, err)
		logins := make([]string, 0, len(found.OrgUsers))
		for _, orgUser := range found.OrgUsers {
			logins = append(logins, orgUser.Login)
		}
		require.NotContains(t, logins, hiddenCreator.Login)
		require.NotContains(t, logins, hiddenEditor.Login)
		require.Contains(t, logins, userInDbName)
	})

	// The kubernetes library-panel handlers (get, list, get-by-name, patch, connections)
	// copy createdBy and updatedBy through unstructuredToLegacyLibraryPanelDTO.
	visibleAccount, err := usrSvc.GetByLogin(ctx, &user.GetUserByLoginQuery{LoginOrEmail: userInDbName})
	require.NoError(t, err)
	k8sHandler := &libraryElementsK8sHandler{
		cfg:               sc.service.Cfg,
		folderService:     sc.folderSvc,
		dashboardsService: sc.dashboardSvc,
		userService:       usrSvc,
	}

	t.Run("kubernetes response omits a hidden creator for a viewer", func(t *testing.T) {
		dto := convertLibraryPanelDTO(t, k8sHandler, viewer, hiddenCreator.UID, visibleAccount.UID)
		assertIdentityOmitted(t, dto.Meta.CreatedBy, hiddenCreator, sc.service.Cfg)
		assertIdentityPresent(t, dto.Meta.UpdatedBy, visibleAccount)
		raw, err := json.Marshal(dto)
		require.NoError(t, err)
		assertRawOmitsHiddenIdentity(t, raw, hiddenCreator, &user.User{})
	})

	t.Run("kubernetes response omits a hidden editor for a viewer", func(t *testing.T) {
		dto := convertLibraryPanelDTO(t, k8sHandler, viewer, visibleAccount.UID, hiddenEditor.UID)
		assertIdentityPresent(t, dto.Meta.CreatedBy, visibleAccount)
		assertIdentityOmitted(t, dto.Meta.UpdatedBy, hiddenEditor, sc.service.Cfg)
	})

	t.Run("kubernetes response keeps a hidden user's own identity", func(t *testing.T) {
		dto := convertLibraryPanelDTO(t, k8sHandler, creatorCaller, hiddenCreator.UID, visibleAccount.UID)
		assertIdentityPresent(t, dto.Meta.CreatedBy, hiddenCreator)
		assertIdentityPresent(t, dto.Meta.UpdatedBy, visibleAccount)
	})

	t.Run("kubernetes response keeps hidden identities for a grafana server admin", func(t *testing.T) {
		dto := convertLibraryPanelDTO(t, k8sHandler, serverAdmin, hiddenCreator.UID, hiddenEditor.UID)
		assertIdentityPresent(t, dto.Meta.CreatedBy, hiddenCreator)
		assertIdentityPresent(t, dto.Meta.UpdatedBy, hiddenEditor)
	})
}

func convertLibraryPanelDTO(t *testing.T, handler *libraryElementsK8sHandler, caller *user.SignedInUser, createdUID, updatedUID string) *model.LibraryElementDTO {
	t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "dashboard.grafana.app/v0alpha1",
		"kind":       "LibraryPanel",
		"metadata":   map[string]any{"name": "hidden-panel"},
		"spec": map[string]any{
			"type":        "text",
			"title":       "Hidden Panel",
			"options":     map[string]any{},
			"fieldConfig": map[string]any{},
		},
	}}
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	created := time.Now().UTC().Truncate(time.Second)
	updated := created.Add(time.Minute)
	meta.SetCreationTimestamp(metav1.NewTime(created))
	meta.SetCreatedBy("user:" + createdUID)
	meta.SetUpdatedTimestamp(&updated)
	meta.SetUpdatedBy("user:" + updatedUID)

	req := (&http.Request{Header: http.Header{}}).WithContext(identity.WithRequester(context.Background(), caller))
	result, err := handler.unstructuredToLegacyLibraryPanelDTO(&contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: caller,
	}, *obj)
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

func libraryCallerFrom(base *user.SignedInUser, account *user.User, role org.RoleType, grafanaAdmin bool) *user.SignedInUser {
	perms := map[int64]map[string][]string{}
	for orgID, actions := range base.Permissions {
		copied := map[string][]string{}
		for action, scopes := range actions {
			copied[action] = append([]string{}, scopes...)
		}
		perms[orgID] = copied
	}
	return &user.SignedInUser{
		UserID:         account.ID,
		OrgID:          base.OrgID,
		OrgRole:        role,
		Login:          account.Login,
		Email:          account.Email,
		Name:           account.Name,
		IsGrafanaAdmin: grafanaAdmin,
		Permissions:    perms,
	}
}

func useLibraryCaller(sc scenarioContext, caller *user.SignedInUser, params map[string]string, body any) {
	req := sc.ctx.Req.WithContext(identity.WithRequester(sc.ctx.Req.Context(), caller))
	if body != nil {
		req.Body = mockRequestBody(body)
		req.ContentLength = 0
		req.Header.Set("Content-Type", "application/json")
	}
	if len(params) > 0 {
		req = web.SetURLParams(req, params)
	}
	sc.ctx.Req = req
	sc.reqContext.SignedInUser = caller
}

func assertIdentityPresent(t *testing.T, got model.LibraryElementDTOMetaUser, account *user.User) {
	t.Helper()
	require.Equal(t, account.ID, got.Id)
	require.Equal(t, account.Login, got.Name)
	require.Contains(t, got.AvatarUrl, gravatarHash(t, account.Email))
}

func assertIdentityOmitted(t *testing.T, got model.LibraryElementDTOMetaUser, account *user.User, cfg *setting.Cfg) {
	t.Helper()
	require.Empty(t, got.Name)
	require.NotEqual(t, account.Login, got.Name)
	require.Zero(t, got.Id)
	require.NotEqual(t, account.ID, got.Id)
	require.Empty(t, got.AvatarUrl)
	require.NotContains(t, got.AvatarUrl, gravatarHash(t, account.Email))
	require.True(t, dtos.IsHiddenUser(account.Login, &user.SignedInUser{Login: "viewer"}, cfg))
}

func assertHiddenPairOmitted(t *testing.T, meta model.LibraryElementDTOMeta, creator, editor *user.User, cfg *setting.Cfg) {
	t.Helper()
	assertIdentityOmitted(t, meta.CreatedBy, creator, cfg)
	assertIdentityOmitted(t, meta.UpdatedBy, editor, cfg)
}

func assertRawOmitsHiddenIdentity(t *testing.T, body []byte, creator, editor *user.User) {
	t.Helper()
	raw := string(body)
	for _, account := range []*user.User{creator, editor} {
		if account.Login == "" {
			continue
		}
		require.NotContains(t, raw, account.Login)
		require.NotContains(t, raw, gravatarHash(t, account.Email))
		require.NotContains(t, raw, account.Email)
	}
}

func findLibraryElement(t *testing.T, elements []libraryElement, uid string) libraryElement {
	t.Helper()
	for _, element := range elements {
		if element.UID == uid {
			return element
		}
	}
	require.Failf(t, "missing library element", "uid %s not in response", uid)
	return libraryElement{}
}

func unmarshalLibraryElement(t *testing.T, body []byte) libraryElementResult {
	t.Helper()
	var result libraryElementResult
	require.NoError(t, json.Unmarshal(body, &result))
	return result
}

func unmarshalLibraryElementArray(t *testing.T, body []byte) libraryElementArrayResult {
	t.Helper()
	var result libraryElementArrayResult
	require.NoError(t, json.Unmarshal(body, &result))
	return result
}

func gravatarHash(t *testing.T, email string) string {
	t.Helper()
	sum, ok := dtos.GetGravatarHash(email)
	require.True(t, ok)
	return fmt.Sprintf("%x", sum)
}
