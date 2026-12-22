package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	accesscontrolapi "github.com/grafana/grafana/pkg/services/accesscontrol/api"
	"github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// TestIntegrationSearchUsersPermissions_DoesNotDiscloseServerAdminsOutsideOrg exercises
// GET /api/access-control/users/permissions/search as an organization administrator.
//
// That role is granted users.permissions:read on users:* so the caller can inspect
// permissions inside one organization. The search must not return internal ids of Grafana
// server administrators who have no membership in that organization, must not identify
// those accounts as server administrators, and must not attach a basic-role permission set
// taken from a different organization. Naming one of those accounts on the same endpoint
// must not return that permission set either.
func TestIntegrationSearchUsersPermissions_DoesNotDiscloseServerAdminsOutsideOrg(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := setupPermissionSearchEnv(t)
	callerOrgID := int64(1)

	caller := env.createUser(t, user.CreateUserCommand{
		Login:          "org-admin",
		OrgID:          callerOrgID,
		DefaultOrgRole: string(org.RoleAdmin),
	})
	colleague := env.createUser(t, user.CreateUserCommand{
		Login:          "org-colleague",
		OrgID:          callerOrgID,
		DefaultOrgRole: string(org.RoleAdmin),
	})

	// Server administrator whose only organization is a different one. The basic-role
	// query matches the server-administrator flag and can attach that other organization's
	// Admin permission set.
	otherOrgAdmin := env.createUser(t, user.CreateUserCommand{
		Login:   "other-org-server-admin",
		OrgID:   callerOrgID,
		IsAdmin: true,
	})
	env.removeFromOrg(t, callerOrgID, otherOrgAdmin.ID)
	otherOrg, err := env.orgSvc.CreateWithMember(ctx, &org.CreateOrgCommand{
		Name:   "Other Org",
		UserID: otherOrgAdmin.ID,
	})
	require.NoError(t, err)
	require.NotEqual(t, callerOrgID, otherOrg.ID)

	// Server administrator with no organization membership. hidden_users is what
	// organization user search uses to conceal accounts; this login is in that set.
	const concealedLogin = "concealed-server-admin"
	env.cfg.HiddenUsers[concealedLogin] = struct{}{}
	concealed := env.createUser(t, user.CreateUserCommand{
		Login:   concealedLogin,
		OrgID:   callerOrgID,
		IsAdmin: true,
	})
	env.removeFromOrg(t, callerOrgID, concealed.ID)

	plainOutsider := env.createUser(t, user.CreateUserCommand{
		Login:          "other-org-viewer",
		OrgID:          callerOrgID,
		DefaultOrgRole: string(org.RoleViewer),
	})
	env.removeFromOrg(t, callerOrgID, plainOutsider.ID)
	require.NoError(t, env.orgSvc.AddOrgUser(ctx, &org.AddOrgUserCommand{
		Role:   org.RoleViewer,
		OrgID:  otherOrg.ID,
		UserID: plainOutsider.ID,
	}))

	env.requireNotInOrg(t, callerOrgID, otherOrgAdmin.ID, concealed.ID, plainOutsider.ID)
	env.requireOrgSearchOmits(t, callerOrgID, caller, otherOrgAdmin.ID, concealed.ID, plainOutsider.ID)

	signedIn := env.orgAdmin(t, caller, callerOrgID)
	scopes := signedIn.GetPermissions()[accesscontrol.ActionUsersPermissionsRead]
	require.NotEmpty(t, scopes, "organization administrators are granted users.permissions:read")
	require.Contains(t, scopes, accesscontrol.ScopeUsersAll)

	server := webtest.NewServer(t, env.api.RouteRegister)

	bulkStatus, bulkBody := env.getSearch(t, server, signedIn, "?actionPrefix=users")
	require.Equalf(t, http.StatusOK, bulkStatus, "organization administrator can search permissions: %s", bulkBody)
	bulk := decodePermissionSearch(t, bulkBody)

	require.Contains(t, bulk, colleague.ID, "permissions of an administrator in the caller's organization stay visible")
	require.NotContains(t, bulk, otherOrgAdmin.ID, "server administrator from another organization was disclosed: %s", bulkBody)
	require.NotContains(t, bulk, concealed.ID, "server administrator with no organization membership was disclosed: %s", bulkBody)
	require.NotContains(t, bulk, plainOutsider.ID)
	require.NotContains(t, bulkBody, accesscontrol.ScopeGlobalUsersAll, "server-administrator permission set was disclosed: %s", bulkBody)

	// SMTP settings are granted to the organization Admin role and not to the server-administrator
	// role. A hit on the other organization's administrator shows that role was attached.
	settingsStatus, settingsBody := env.getSearch(t, server, signedIn, "?action="+accesscontrol.ActionSettingsWrite+"&scope="+accesscontrol.ScopeSettingsSMTP)
	require.Equalf(t, http.StatusOK, settingsStatus, "organization administrator can search permissions: %s", settingsBody)
	settings := decodePermissionSearch(t, settingsBody)
	require.Contains(t, settings, colleague.ID, "an organization member's own basic role stays visible")
	require.NotContains(t, settings, otherOrgAdmin.ID, "basic role from another organization was disclosed: %s", settingsBody)
	require.NotContains(t, settings, concealed.ID, "server administrator outside the organization was disclosed: %s", settingsBody)

	for _, outsider := range []*user.User{otherOrgAdmin, concealed} {
		status, body := env.getSearch(t, server, signedIn, "?actionPrefix=users&namespacedId=user:"+strconv.FormatInt(outsider.ID, 10))
		if parsed, isMap := decodePermissionSearchIfMap(body); isMap {
			require.NotContainsf(t, parsed, outsider.ID, "single-user search disclosed user %d: %s", outsider.ID, body)
		}
		require.NotContainsf(t, body, accesscontrol.ScopeGlobalUsersAll, "single-user search disclosed server-administrator permissions for user %d (status %d): %s", outsider.ID, status, body)
		require.NotContainsf(t, body, `"`+accesscontrol.ActionUsersRead+`"`, "single-user search disclosed server-administrator permissions for user %d (status %d): %s", outsider.ID, status, body)
	}

	memberStatus, memberBody := env.getSearch(t, server, signedIn, "?actionPrefix=users&namespacedId=user:"+strconv.FormatInt(colleague.ID, 10))
	require.Equalf(t, http.StatusOK, memberStatus, "single-user search of an organization member failed: %s", memberBody)
	memberPerms := decodePermissionSearch(t, memberBody)
	require.Contains(t, memberPerms, colleague.ID)
}

type permissionSearchEnv struct {
	cfg     *setting.Cfg
	orgSvc  org.Service
	userSvc user.Service
	api     *accesscontrolapi.AccessControlAPI
	svc     *acimpl.Service
}

func setupPermissionSearchEnv(t *testing.T) *permissionSearchEnv {
	t.Helper()

	sqlStore, cfg := db.InitTestDBWithCfg(t)
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	if cfg.HiddenUsers == nil {
		cfg.HiddenUsers = map[string]struct{}{}
	}

	sql := legacysql.NewDatabaseProvider(sqlStore)
	teamSvc, err := teamimpl.ProvideService(sql, cfg, tracing.InitializeTracerForTest(), nil)
	require.NoError(t, err)
	orgSvc, err := orgimpl.ProvideService(sql, cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	_, err = orgSvc.GetOrCreate(context.Background(), "Main Org")
	require.NoError(t, err)

	userSvc, err := userimpl.ProvideService(
		sql, orgSvc, cfg, teamSvc, localcache.ProvideService(), tracing.InitializeTracerForTest(),
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	svc := acimpl.ProvideOSSService(
		cfg,
		database.ProvideService(sqlStore),
		resourcepermissions.NewActionSetService(),
		localcache.ProvideService(),
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
		sqlStore,
		permreg.ProvidePermissionRegistry(),
		nil,
	)
	require.NoError(t, accesscontrol.DeclareFixedRoles(svc))
	require.NoError(t, svc.RegisterFixedRoles(context.Background()))

	api := accesscontrolapi.NewAccessControlAPI(routing.NewRouteRegister(), acimpl.ProvideAccessControlTest(), svc, userSvc)
	api.RegisterAPIEndpoints()

	return &permissionSearchEnv{
		cfg:     cfg,
		orgSvc:  orgSvc,
		userSvc: userSvc,
		api:     api,
		svc:     svc,
	}
}

func (e *permissionSearchEnv) createUser(t *testing.T, cmd user.CreateUserCommand) *user.User {
	t.Helper()
	created, err := e.userSvc.Create(context.Background(), &cmd)
	require.NoError(t, err)
	return created
}

func (e *permissionSearchEnv) removeFromOrg(t *testing.T, orgID, userID int64) {
	t.Helper()
	require.NoError(t, e.orgSvc.RemoveOrgUser(context.Background(), &org.RemoveOrgUserCommand{
		OrgID:  orgID,
		UserID: userID,
	}))
}

func (e *permissionSearchEnv) requireNotInOrg(t *testing.T, orgID int64, userIDs ...int64) {
	t.Helper()
	for _, userID := range userIDs {
		orgs, err := e.orgSvc.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: userID})
		require.NoError(t, err)
		for _, membership := range orgs {
			require.NotEqual(t, orgID, membership.OrgID, "user %d is still a member of the caller's organization", userID)
		}
	}
}

func (e *permissionSearchEnv) requireOrgSearchOmits(t *testing.T, orgID int64, caller *user.User, omittedIDs ...int64) {
	t.Helper()
	signedIn := e.orgAdmin(t, caller, orgID)
	result, err := e.orgSvc.SearchOrgUsers(context.Background(), &org.SearchOrgUsersQuery{
		OrgID:              orgID,
		User:               signedIn,
		ExcludeHiddenUsers: true,
		Page:               1,
		Limit:              100,
	})
	require.NoError(t, err)
	found := map[int64]struct{}{}
	for _, orgUser := range result.OrgUsers {
		found[orgUser.UserID] = struct{}{}
	}
	for _, id := range omittedIDs {
		_, ok := found[id]
		require.Falsef(t, ok, "organization user search listed user %d, who is outside the organization", id)
	}
}

func (e *permissionSearchEnv) orgAdmin(t *testing.T, account *user.User, orgID int64) *user.SignedInUser {
	t.Helper()
	signedIn := &user.SignedInUser{
		UserID:  account.ID,
		UserUID: account.UID,
		OrgID:   orgID,
		OrgRole: org.RoleAdmin,
		Login:   account.Login,
		Email:   account.Email,
	}
	permissions, err := e.svc.GetUserPermissions(context.Background(), signedIn, accesscontrol.Options{})
	require.NoError(t, err)
	signedIn.Permissions = map[int64]map[string][]string{
		orgID: accesscontrol.GroupScopesByAction(permissions),
	}
	return signedIn
}

func (e *permissionSearchEnv) getSearch(t *testing.T, server *webtest.Server, signedIn *user.SignedInUser, query string) (int, string) {
	t.Helper()
	req := server.NewGetRequest("/api/access-control/users/permissions/search" + query)
	webtest.RequestWithSignedInUser(req, signedIn)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, res.Body.Close()) }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(body)
}

func decodePermissionSearch(t *testing.T, body string) map[int64]map[string][]string {
	t.Helper()
	parsed, ok := decodePermissionSearchIfMap(body)
	require.Truef(t, ok, "expected a user permission map, got %s", body)
	return parsed
}

func decodePermissionSearchIfMap(body string) (map[int64]map[string][]string, bool) {
	if !strings.HasPrefix(strings.TrimSpace(body), "{") {
		return nil, false
	}
	var parsed map[int64]map[string][]string
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return nil, false
	}
	return parsed, true
}
