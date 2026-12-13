package acimpl

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/api"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	scopeTestOrgID              int64 = 1
	scopeTestVictimUserID       int64 = 1
	scopeTestAllowedUserID      int64 = 2
	scopeTestVictimAccountID    int64 = 9
	scopeTestVictimDashboard          = "dashboards:uid:victim-dashboard"
	scopeTestVictimDatasource         = "datasources:uid:victim-datasource"
	scopeTestVictimAlertFolder        = "folders:uid:victim-alert-folder"
	scopeTestVictimAccountScope       = "datasources:uid:victim-service-account"
	scopeTestAllowedFolder            = "folders:uid:allowed-folder"
	scopeTestVictimUID                = "victim-user-uid"
)

// victimPermissionMarkers are grants that belong to an account the caller is not
// allowed to inspect: folder, dashboard, datasource, and alerting scopes, plus the
// fixed permission carried by the Grafana server administrator role.
func victimPermissionMarkers() []string {
	return []string{
		scopeTestVictimDashboard,
		scopeTestVictimDatasource,
		scopeTestVictimAlertFolder,
		scopeTestVictimAccountScope,
		accesscontrol.ActionUsersCreate,
	}
}

func TestIntegrationSearchUsersPermissions_EnforcesCallerScope(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	svc := setupTestEnv(t, false)
	svc.roles[accesscontrol.RoleGrafanaAdmin].Permissions = []accesscontrol.Permission{
		{Action: accesscontrol.ActionUsersCreate},
	}
	svc.store = actest.FakeStore{
		ExpectedUsersRoles: map[int64][]string{
			scopeTestVictimUserID:    {accesscontrol.RoleGrafanaAdmin},
			scopeTestAllowedUserID:   {"Editor"},
			scopeTestVictimAccountID: {"None"},
		},
		ExpectedUsersPermissions: map[int64][]accesscontrol.Permission{
			scopeTestVictimUserID: {
				{Action: "dashboards:read", Scope: scopeTestVictimDashboard},
				{Action: "datasources:read", Scope: scopeTestVictimDatasource},
				{Action: accesscontrol.ActionAlertingRuleRead, Scope: scopeTestVictimAlertFolder},
			},
			scopeTestAllowedUserID: {
				{Action: "folders:read", Scope: scopeTestAllowedFolder},
			},
			scopeTestVictimAccountID: {
				{Action: "datasources:read", Scope: scopeTestVictimAccountScope},
			},
		},
	}

	userSvc := &usertest.FakeUserService{ExpectedUser: &user.User{ID: scopeTestVictimUserID, UID: scopeTestVictimUID}}
	accessAPI := api.NewAccessControlAPI(routing.NewRouteRegister(), ProvideAccessControlTest(), svc, userSvc)
	accessAPI.RegisterAPIEndpoints()
	server := webtest.NewServer(t, accessAPI.RouteRegister)

	scopedCaller := callerWithScopes(scopeTestOrgID, "users:id:"+strconv.FormatInt(scopeTestAllowedUserID, 10))
	victimCaller := callerWithScopes(scopeTestOrgID, "users:id:"+strconv.FormatInt(scopeTestVictimUserID, 10))
	accountCaller := callerWithScopes(scopeTestOrgID, "users:id:"+strconv.FormatInt(scopeTestVictimAccountID, 10))
	wildcardCaller := callerWithScopes(scopeTestOrgID, "users:*")
	idWildcardCaller := callerWithScopes(scopeTestOrgID, "users:id:*")
	unprivilegedCaller := callerWithScopes(scopeTestOrgID)

	t.Run("org-wide search stays limited to the granted user", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?actionPrefix=dashboards:", scopedCaller)
		require.Equal(t, http.StatusOK, status)
		requireNoMarkers(t, body, scopeTestVictimDashboard, scopeTestVictimDatasource, scopeTestVictimAlertFolder)
	})

	t.Run("namespaced user outside the granted scope is hidden", func(t *testing.T) {
		_, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), scopedCaller)
		requireNoMarkers(t, body, victimPermissionMarkers()...)
	})

	t.Run("action filter does not bypass the user scope", func(t *testing.T) {
		_, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10)+"&action=dashboards:read", scopedCaller)
		requireNoMarkers(t, body, scopeTestVictimDashboard)
	})

	t.Run("action prefix filter does not bypass the user scope", func(t *testing.T) {
		_, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10)+"&actionPrefix=datasources:", scopedCaller)
		requireNoMarkers(t, body, scopeTestVictimDatasource)
	})

	t.Run("service account outside the granted scope is hidden", func(t *testing.T) {
		_, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=service-account:"+strconv.FormatInt(scopeTestVictimAccountID, 10), scopedCaller)
		requireNoMarkers(t, body, scopeTestVictimAccountScope)
	})

	t.Run("uid outside the granted scope is hidden", func(t *testing.T) {
		_, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+scopeTestVictimUID, scopedCaller)
		requireNoMarkers(t, body, scopeTestVictimDashboard, accesscontrol.ActionUsersCreate)
	})

	t.Run("granted user remains visible", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestAllowedUserID, 10), scopedCaller)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, scopeTestAllowedFolder)
		requireNoMarkers(t, body, scopeTestVictimDashboard, scopeTestVictimDatasource, scopeTestVictimAccountScope)
	})

	t.Run("caller scoped to the requested user can read that user", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), victimCaller)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, scopeTestVictimDashboard)
		require.Contains(t, body, accesscontrol.ActionUsersCreate)
	})

	t.Run("caller scoped to the service account can read that account", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=service-account:"+strconv.FormatInt(scopeTestVictimAccountID, 10), accountCaller)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, scopeTestVictimAccountScope)
	})

	t.Run("wildcard scope can read another user", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), wildcardCaller)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, scopeTestVictimDashboard)
		require.Contains(t, body, accesscontrol.ActionUsersCreate)
	})

	t.Run("id wildcard scope can read another user", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), idWildcardCaller)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, scopeTestVictimDatasource)
	})

	t.Run("caller without the action learns nothing", func(t *testing.T) {
		_, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), unprivilegedCaller)
		requireNoMarkers(t, body, victimPermissionMarkers()...)
	})

	t.Run("cached single-user result is not reused for a narrower caller", func(t *testing.T) {
		status, body := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), wildcardCaller)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, scopeTestVictimDashboard)

		// A later lookup must not return the cached account when the caller lacks that scope,
		// even if the store can no longer answer.
		svc.store = actest.FakeStore{ExpectedErr: errStoreClosed}

		_, cachedBody := getSearch(t, server, "/api/access-control/users/permissions/search?namespacedId=user:"+strconv.FormatInt(scopeTestVictimUserID, 10), scopedCaller)
		requireNoMarkers(t, cachedBody, scopeTestVictimDashboard, scopeTestVictimDatasource, scopeTestVictimAlertFolder, accesscontrol.ActionUsersCreate)
	})
}

var errStoreClosed = errors.New("permission store unavailable")

func callerWithScopes(orgID int64, scopes ...string) *user.SignedInUser {
	permissions := map[string][]string{}
	if len(scopes) > 0 {
		permissions[accesscontrol.ActionUsersPermissionsRead] = scopes
	}
	return &user.SignedInUser{
		UserID: 50,
		OrgID:  orgID,
		Permissions: map[int64]map[string][]string{
			orgID: permissions,
		},
	}
}

func getSearch(t *testing.T, server *webtest.Server, url string, caller *user.SignedInUser) (int, string) {
	t.Helper()
	req := server.NewGetRequest(url)
	webtest.RequestWithSignedInUser(req, caller)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, res.Body.Close()) }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(body)
}

func requireNoMarkers(t *testing.T, body string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		require.NotContains(t, body, marker)
	}
}
