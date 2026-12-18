package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	annotationac "github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// Accounts an administrator listed in hidden_users must not have their login, email,
// user id, user uid, or gravatar address returned to a viewer who can read annotations.
// Grafana server admins and the hidden user still receive that identity, and authors
// who are not hidden stay visible. The annotation text itself stays readable.
func TestAnnotationReadHidesHiddenUsers(t *testing.T) {
	const (
		hiddenLogin  = "srvadmin"
		hiddenEmail  = "srvadmin@example.com"
		hiddenUID    = "uid-srvadmin"
		visibleLogin = "editor-one"
		visibleEmail = "editor-one@example.com"
		visibleUID   = "uid-editor-one"

		dashUID = "dash-visible"
		dashID  = int64(7)

		hiddenOrgText  = "hidden organization annotation"
		hiddenDashText = "hidden dashboard annotation"
		visibleOrgText = "visible organization annotation"
	)

	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500
	cfg.HiddenUsers = map[string]struct{}{hiddenLogin: {}}

	sqlStore := db.NewTestStore(t, db.WithCfg(cfg))
	userStore := userimpl.ProvideStore(legacysql.NewDatabaseProvider(sqlStore), cfg)
	ctx := context.Background()

	hiddenID, err := userStore.Insert(ctx, &user.User{
		UID:     hiddenUID,
		Login:   hiddenLogin,
		Email:   hiddenEmail,
		Name:    "Server Admin",
		Created: time.Now(),
		Updated: time.Now(),
	})
	require.NoError(t, err)
	visibleID, err := userStore.Insert(ctx, &user.User{
		UID:     visibleUID,
		Login:   visibleLogin,
		Email:   visibleEmail,
		Name:    "Editor One",
		Created: time.Now(),
		Updated: time.Now(),
	})
	require.NoError(t, err)

	features := featuremgmt.WithFeatures()
	dashSvc := &dashboards.FakeDashboardService{}
	dash := &dashboards.Dashboard{ID: dashID, UID: dashUID, OrgID: 1}
	dashSvc.On("SearchDashboards", mock.Anything, mock.Anything).Return(model.HitList{
		{ID: dashID, UID: dashUID, OrgID: 1},
	}, nil)
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil)

	xormStore := annotationsimpl.NewXormStore(cfg, log.New("annotation.test"), sqlStore, tagimpl.ProvideService(sqlStore), prometheus.NewRegistry())
	repo := annotationsimpl.NewRepositoryImpl(
		annotationac.NewAuthService(sqlStore, features, dashSvc, cfg),
		features,
		xormStore,
		xormStore,
	)

	hiddenOrgID := saveAnnotation(t, repo, &annotations.Item{
		OrgID: 1, UserID: hiddenID, Text: hiddenOrgText, Epoch: 1_700_000_000_000,
	})
	hiddenDashID := saveAnnotation(t, repo, &annotations.Item{
		OrgID: 1, UserID: hiddenID, DashboardID: dashID, DashboardUID: dashUID, Text: hiddenDashText, Epoch: 1_700_000_000_001,
	})
	visibleOrgID := saveAnnotation(t, repo, &annotations.Item{
		OrgID: 1, UserID: visibleID, Text: visibleOrgText, Epoch: 1_700_000_000_002,
	})

	folderSvc := &foldertest.FakeService{}
	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.annotationsRepo = repo
		hs.Features = features
		hs.DashboardService = dashSvc
		hs.folderService = folderSvc
		hs.AccessControl = acimpl.ProvideAccessControl(features)
		hs.AccessControl.RegisterScopeAttributeResolver(AnnotationTypeScopeResolver(hs.annotationsRepo, hs.Features, dashSvc, folderSvc))
		hs.AccessControl.RegisterScopeAttributeResolver(dashboards.NewDashboardUIDScopeResolver(dashSvc, folderSvc))
	})

	viewerPerms := []accesscontrol.Permission{
		// fixed:annotations:reader, granted to the Viewer org role
		{Action: accesscontrol.ActionAnnotationsRead, Scope: accesscontrol.ScopeAnnotationsTypeOrganization},
		// dashboard view also grants annotation read on that dashboard
		{Action: accesscontrol.ActionAnnotationsRead, Scope: dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashUID)},
	}
	viewer := signedInReader("ordinary-viewer", 50, false, viewerPerms)
	serverAdmin := signedInReader("grafana-server-admin", 51, true, viewerPerms)
	hiddenSelf := signedInReader(hiddenLogin, hiddenID, false, viewerPerms)

	hiddenGravatar := dtos.GetGravatarUrl(cfg, hiddenEmail)

	t.Run("viewer list", func(t *testing.T) {
		body := readAnnotationBody(t, server, http.MethodGet, "/api/annotations", viewer)
		require.Contains(t, body, hiddenOrgText)
		require.Contains(t, body, hiddenDashText)
		require.Contains(t, body, visibleOrgText)
		assertIdentityAbsent(t, body, hiddenLogin, hiddenEmail, hiddenUID, hiddenGravatar)

		items := decodeAnnotationList(t, body)
		assertAuthorCleared(t, annotationByText(t, items, hiddenOrgText), hiddenID)
		assertAuthorCleared(t, annotationByText(t, items, hiddenDashText), hiddenID)
		visible := annotationByText(t, items, visibleOrgText)
		require.Equal(t, visibleLogin, visible.Login)
		require.Equal(t, visibleEmail, visible.Email)
		require.Equal(t, visibleUID, visible.UserUID)
	})

	t.Run("viewer annotation by id", func(t *testing.T) {
		for _, id := range []int64{hiddenOrgID, hiddenDashID} {
			body := readAnnotationBody(t, server, http.MethodGet, annotationPath(id), viewer)
			assertIdentityAbsent(t, body, hiddenLogin, hiddenEmail, hiddenUID, hiddenGravatar)
			item := decodeAnnotation(t, body)
			assertAuthorCleared(t, item, hiddenID)
			require.Equal(t, id, item.ID)
		}

		body := readAnnotationBody(t, server, http.MethodGet, annotationPath(visibleOrgID), viewer)
		require.Contains(t, body, visibleLogin)
		require.Contains(t, body, visibleEmail)
		require.Contains(t, body, visibleUID)
	})

	t.Run("grafana admin still sees hidden authors", func(t *testing.T) {
		body := readAnnotationBody(t, server, http.MethodGet, "/api/annotations", serverAdmin)
		require.Contains(t, body, hiddenLogin)
		require.Contains(t, body, hiddenEmail)
		require.Contains(t, body, hiddenUID)
		item := annotationByText(t, decodeAnnotationList(t, body), hiddenOrgText)
		require.Equal(t, hiddenLogin, item.Login)
		require.Equal(t, hiddenEmail, item.Email)
		require.Equal(t, hiddenUID, item.UserUID)
	})

	t.Run("hidden user still sees their own author fields", func(t *testing.T) {
		body := readAnnotationBody(t, server, http.MethodGet, annotationPath(hiddenOrgID), hiddenSelf)
		require.Contains(t, body, hiddenLogin)
		require.Contains(t, body, hiddenEmail)
		require.Contains(t, body, hiddenUID)
	})
}

func saveAnnotation(t *testing.T, repo annotations.Repository, item *annotations.Item) int64 {
	t.Helper()
	require.NoError(t, repo.Save(context.Background(), item))
	require.NotZero(t, item.ID)
	return item.ID
}

func signedInReader(login string, userID int64, grafanaAdmin bool, permissions []accesscontrol.Permission) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:         userID,
		Login:          login,
		OrgID:          1,
		OrgRole:        org.RoleViewer,
		IsGrafanaAdmin: grafanaAdmin,
		Permissions: map[int64]map[string][]string{
			1: accesscontrol.GroupScopesByActionContext(context.Background(), permissions),
		},
	}
}

func annotationPath(id int64) string {
	return fmt.Sprintf("/api/annotations/%d", id)
}

func readAnnotationBody(t *testing.T, server *webtest.Server, method, path string, reader *user.SignedInUser) string {
	t.Helper()
	req := webtest.RequestWithSignedInUser(server.NewRequest(method, path, nil), reader)
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, res.Body.Close()) }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, res.StatusCode, "body: %s", body)
	return string(body)
}

func decodeAnnotationList(t *testing.T, body string) []*annotations.ItemDTO {
	t.Helper()
	var items []*annotations.ItemDTO
	require.NoError(t, json.Unmarshal([]byte(body), &items))
	return items
}

func decodeAnnotation(t *testing.T, body string) *annotations.ItemDTO {
	t.Helper()
	var item annotations.ItemDTO
	require.NoError(t, json.Unmarshal([]byte(body), &item))
	return &item
}

func annotationByText(t *testing.T, items []*annotations.ItemDTO, text string) *annotations.ItemDTO {
	t.Helper()
	for _, item := range items {
		if item.Text == text {
			return item
		}
	}
	require.Failf(t, "annotation not found", "text %q in %#v", text, items)
	return nil
}

func assertIdentityAbsent(t *testing.T, body, login, email, uid, gravatarURL string) {
	t.Helper()
	lower := strings.ToLower(body)
	require.NotContains(t, lower, strings.ToLower(login))
	require.NotContains(t, lower, strings.ToLower(email))
	require.NotContains(t, body, uid)
	require.NotContains(t, body, gravatarURL)
	require.NotEmpty(t, gravatarURL)
}

func assertAuthorCleared(t *testing.T, item *annotations.ItemDTO, authorID int64) {
	t.Helper()
	require.Empty(t, item.Login)
	require.Empty(t, item.Email)
	require.Empty(t, item.UserUID)
	require.NotEqual(t, authorID, item.UserID)
}
