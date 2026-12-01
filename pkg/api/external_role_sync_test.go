package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	secretstest "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/ssosettings/strategies"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// shippedOAuthAuthn answers the authn lookups isExternallySynced makes.
// Google's config is the OAuthInfo parsed from the shipped ini, not a hard-coded flag.
type shippedOAuthAuthn struct {
	*authntest.FakeService
	google       *social.OAuthInfo
	googleClient string
}

func (a shippedOAuthAuthn) GetClientConfig(_ context.Context, name string) (authn.SSOClientConfig, bool) {
	if a.google != nil && name == a.googleClient {
		return a.google, true
	}
	return nil, false
}

func (a shippedOAuthAuthn) IsClientEnabled(_ context.Context, name string) bool {
	return a.google != nil && a.google.Enabled && name == a.googleClient
}

func TestIntegrationExternalRoleSyncUsesEveryLogin(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	cfg := loadShippedConfig(t)
	// An administrator enables the two providers. Role-sync flags stay at the shipped values:
	// LDAP keeps skip_org_role_sync off, Google keeps it on.
	cfg.LDAPAuthEnabled = true
	require.False(t, cfg.LDAPSkipOrgRoleSync, "shipped LDAP config syncs organization roles")
	googleSection := cfg.Raw.Section("auth.google")
	_, err := googleSection.NewKey("enabled", "true")
	if err != nil {
		googleSection.Key("enabled").SetValue("true")
	}
	cfg.RBAC.SingleOrganization = true

	googleInfo := googleOAuthInfoFromConfig(t, ctx, cfg)
	require.True(t, googleInfo.Enabled)
	require.True(t, googleInfo.SkipOrgRoleSync, "shipped Google config does not sync organization roles")
	require.False(t, googleInfo.AllowAssignGrafanaAdmin, "shipped Google config does not sync the server administrator flag")

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	dbProvider := legacysql.NewDatabaseProvider(sqlStore)
	secrets := secretstest.NewFakeSecretsService()
	authStore, err := authinfoimpl.ProvideStore(ctx, dbProvider, secrets)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secrets)

	orgSvc, err := orgimpl.ProvideService(dbProvider, cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		dbProvider, orgSvc, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	_, err = orgSvc.GetOrCreate(ctx, "Main Org.")
	require.NoError(t, err)

	admin := createMember(t, ctx, userSvc, "org-admin", true)
	ldapOnly := createMember(t, ctx, userSvc, "ldap-only", false)
	googleOnly := createMember(t, ctx, userSvc, "google-only", false)
	googleNewer := createMember(t, ctx, userSvc, "google-newer", false)
	googleNewerByOrg := createMember(t, ctx, userSvc, "google-newer-by-org", false)
	ldapNewer := createMember(t, ctx, userSvc, "ldap-newer", false)
	bystander := createMember(t, ctx, userSvc, "bystander", false)

	require.Equal(t, org.RoleAdmin, orgRole(t, ctx, orgSvc, admin.ID))
	require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, googleNewer.ID))
	require.False(t, mustUser(t, ctx, userSvc, googleNewer.ID).IsAdmin)

	prevNow := authinfoimpl.GetTime
	t.Cleanup(func() { authinfoimpl.GetTime = prevNow })

	// Sign-in writes the same rows the login sync writes. A later sign-in refreshes that row's created time.
	signIn(t, ctx, authInfo, ldapOnly, login.LDAPAuthModule, "ldap-subject-ldap-only", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), false)
	signIn(t, ctx, authInfo, googleOnly, login.GoogleAuthModule, "google-subject-google-only", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), false)

	signIn(t, ctx, authInfo, googleNewer, login.LDAPAuthModule, "ldap-subject-google-newer", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), false)
	signIn(t, ctx, authInfo, googleNewer, login.GoogleAuthModule, "google-subject-google-newer", time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC), false)
	// A later Google sign-in updates the existing Google row and makes it the newest record.
	signIn(t, ctx, authInfo, googleNewer, login.GoogleAuthModule, "google-subject-google-newer", time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC), true)
	signIn(t, ctx, authInfo, googleNewerByOrg, login.LDAPAuthModule, "ldap-subject-google-newer-by-org", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), false)
	signIn(t, ctx, authInfo, googleNewerByOrg, login.GoogleAuthModule, "google-subject-google-newer-by-org", time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC), false)
	signIn(t, ctx, authInfo, googleNewerByOrg, login.GoogleAuthModule, "google-subject-google-newer-by-org", time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC), true)

	signIn(t, ctx, authInfo, ldapNewer, login.GoogleAuthModule, "google-subject-ldap-newer", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), false)
	signIn(t, ctx, authInfo, ldapNewer, login.LDAPAuthModule, "ldap-subject-ldap-newer", time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC), false)
	signIn(t, ctx, authInfo, ldapNewer, login.LDAPAuthModule, "ldap-subject-ldap-newer", time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC), true)

	// The user-id lookup used by the member update keeps one row. After the Google sign-in, that row is Google.
	newest, err := authInfo.GetAuthInfo(ctx, &login.GetAuthInfoQuery{UserId: googleNewer.ID})
	require.NoError(t, err)
	require.Equal(t, login.GoogleAuthModule, newest.AuthModule)
	modules, err := authStore.GetUserAuthModules(ctx, googleNewer.ID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{login.LDAPAuthModule, login.GoogleAuthModule}, modules)

	caller := orgAdminCaller(admin)
	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		// Route registration follows this flag. The role checks under test do not.
		hs.Cfg.PublicDashboardsEnabled = false
		hs.log = log.New("test")
		hs.authInfoService = authInfo
		hs.userService = userSvc
		hs.orgService = orgSvc
		hs.accesscontrolService = &actest.FakeService{}
		hs.authnService = shippedOAuthAuthn{
			FakeService:  &authntest.FakeService{},
			google:       googleInfo,
			googleClient: authn.ClientWithPrefix("google"),
		}
	})

	t.Run("ldap is the only login and the organization role stays", func(t *testing.T) {
		patchOrgRole(t, server, caller, ldapOnly.ID, http.StatusForbidden)
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, ldapOnly.ID))
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, bystander.ID))
	})

	t.Run("google is the only login and the organization role can change", func(t *testing.T) {
		patchOrgRole(t, server, caller, googleOnly.ID, http.StatusOK)
		require.Equal(t, org.RoleAdmin, orgRole(t, ctx, orgSvc, googleOnly.ID))
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, bystander.ID))
		require.Equal(t, org.RoleAdmin, orgRole(t, ctx, orgSvc, admin.ID))
	})

	t.Run("ldap is the newest login and the organization role stays", func(t *testing.T) {
		newestLDAP, err := authInfo.GetAuthInfo(ctx, &login.GetAuthInfoQuery{UserId: ldapNewer.ID})
		require.NoError(t, err)
		require.Equal(t, login.LDAPAuthModule, newestLDAP.AuthModule)
		patchOrgRole(t, server, caller, ldapNewer.ID, http.StatusForbidden)
		patchOrgRoleByOrg(t, server, caller, admin.OrgID, ldapNewer.ID, http.StatusForbidden)
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, ldapNewer.ID))
	})

	t.Run("google is the newest login and a synced ldap record still blocks the current organization role", func(t *testing.T) {
		patchOrgRole(t, server, caller, googleNewer.ID, http.StatusForbidden)
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, googleNewer.ID))
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, bystander.ID))
		require.Equal(t, org.RoleAdmin, orgRole(t, ctx, orgSvc, admin.ID))
		stillThere, err := authStore.GetUserAuthModules(ctx, googleNewer.ID)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{login.LDAPAuthModule, login.GoogleAuthModule}, stillThere)
	})

	t.Run("google is the newest login and a synced ldap record still blocks the organization role by org id", func(t *testing.T) {
		patchOrgRoleByOrg(t, server, caller, admin.OrgID, googleNewerByOrg.ID, http.StatusForbidden)
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, googleNewerByOrg.ID))
		require.Equal(t, org.RoleViewer, orgRole(t, ctx, orgSvc, bystander.ID))
		stillThere, err := authStore.GetUserAuthModules(ctx, googleNewerByOrg.ID)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{login.LDAPAuthModule, login.GoogleAuthModule}, stillThere)
	})

	t.Run("google is the newest login and a synced ldap record still blocks server administrator", func(t *testing.T) {
		putGrafanaAdmin(t, server, caller, googleNewer.ID, http.StatusForbidden)
		require.False(t, mustUser(t, ctx, userSvc, googleNewer.ID).IsAdmin)
		require.True(t, mustUser(t, ctx, userSvc, admin.ID).IsAdmin)
		require.False(t, mustUser(t, ctx, userSvc, bystander.ID).IsAdmin)
	})

	t.Run("ldap is the only login and server administrator stays unset", func(t *testing.T) {
		putGrafanaAdmin(t, server, caller, ldapOnly.ID, http.StatusForbidden)
		require.False(t, mustUser(t, ctx, userSvc, ldapOnly.ID).IsAdmin)
	})

	t.Run("profile marks the user synced when any login syncs", func(t *testing.T) {
		synced := getUserProfile(t, server, caller, googleNewerByOrg.ID)
		require.True(t, synced.IsExternallySynced)
		require.True(t, synced.IsGrafanaAdminExternallySynced)

		unsynced := getUserProfile(t, server, caller, googleOnly.ID)
		require.False(t, unsynced.IsExternallySynced)
		require.False(t, unsynced.IsGrafanaAdminExternallySynced)
	})

	t.Run("member list marks the user synced when any login syncs", func(t *testing.T) {
		members := searchOrgUsers(t, server, caller)
		var synced, unsynced *org.OrgUserDTO
		for _, member := range members.OrgUsers {
			switch member.UserID {
			case googleNewerByOrg.ID:
				synced = member
			case googleOnly.ID:
				unsynced = member
			}
		}
		require.NotNil(t, synced)
		require.True(t, synced.IsExternallySynced)
		require.NotNil(t, unsynced)
		require.False(t, unsynced.IsExternallySynced)
	})
}

func loadShippedConfig(t *testing.T) *setting.Cfg {
	t.Helper()
	cfg, err := setting.NewCfgFromArgs(setting.CommandLineArgs{
		HomePath: "../../",
		Config:   "../../conf/defaults.ini",
	})
	require.NoError(t, err)
	require.True(t, cfg.AutoAssignOrg)
	require.Equal(t, "Viewer", cfg.AutoAssignOrgRole)
	return cfg
}

func googleOAuthInfoFromConfig(t *testing.T, ctx context.Context, cfg *setting.Cfg) *social.OAuthInfo {
	t.Helper()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	settings, err := strategies.NewOAuthStrategy(cfgProvider).GetProviderConfig(ctx, social.GoogleProviderName)
	require.NoError(t, err)
	info, err := connectors.CreateOAuthInfoFromKeyValues(settings)
	require.NoError(t, err)
	return info
}

func createMember(t *testing.T, ctx context.Context, userSvc user.Service, loginName string, serverAdmin bool) *user.User {
	t.Helper()
	created, err := userSvc.Create(ctx, &user.CreateUserCommand{
		Login:   loginName,
		Email:   loginName + "@example.com",
		Name:    loginName,
		OrgID:   1,
		IsAdmin: serverAdmin,
	})
	require.NoError(t, err)
	return created
}

func signIn(t *testing.T, ctx context.Context, authInfo *authinfoimpl.Service, usr *user.User, module, authID string, at time.Time, update bool) {
	t.Helper()
	authinfoimpl.GetTime = func() time.Time { return at }
	if update {
		require.NoError(t, authInfo.UpdateAuthInfo(ctx, &login.UpdateAuthInfoCommand{
			UserId:     usr.ID,
			AuthModule: module,
			AuthId:     authID,
		}))
		return
	}
	require.NoError(t, authInfo.SetAuthInfo(ctx, &login.SetAuthInfoCommand{
		UserId:     usr.ID,
		UserUID:    usr.UID,
		AuthModule: module,
		AuthId:     authID,
	}))
}

func orgAdminCaller(admin *user.User) *user.SignedInUser {
	perms := map[string][]string{
		accesscontrol.ActionOrgUsersRead:           {accesscontrol.ScopeUsersAll},
		accesscontrol.ActionOrgUsersWrite:          {accesscontrol.ScopeUsersAll},
		accesscontrol.ActionUsersRead:              {accesscontrol.ScopeGlobalUsersAll},
		accesscontrol.ActionUsersPermissionsUpdate: {accesscontrol.ScopeGlobalUsersAll},
	}
	return &user.SignedInUser{
		UserID:         admin.ID,
		UserUID:        admin.UID,
		OrgID:          admin.OrgID,
		OrgRole:        org.RoleAdmin,
		Login:          admin.Login,
		IsGrafanaAdmin: true,
		Permissions: map[int64]map[string][]string{
			admin.OrgID:               perms,
			accesscontrol.GlobalOrgID: perms,
		},
	}
}

func orgRole(t *testing.T, ctx context.Context, orgSvc org.Service, userID int64) org.RoleType {
	t.Helper()
	memberships, err := orgSvc.GetUserOrgList(ctx, &org.GetUserOrgListQuery{UserID: userID})
	require.NoError(t, err)
	require.Len(t, memberships, 1)
	return memberships[0].Role
}

func mustUser(t *testing.T, ctx context.Context, userSvc user.Service, userID int64) *user.User {
	t.Helper()
	usr, err := userSvc.GetByID(ctx, &user.GetUserByIDQuery{ID: userID})
	require.NoError(t, err)
	return usr
}

func patchOrgRole(t *testing.T, server *webtest.Server, caller *user.SignedInUser, userID int64, want int) {
	t.Helper()
	req := server.NewRequest(http.MethodPatch, "/api/org/users/"+strconv.FormatInt(userID, 10), strings.NewReader(`{"role":"Admin"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := server.Send(webtest.RequestWithSignedInUser(req, caller))
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	require.Equal(t, want, res.StatusCode, string(body))
}

func patchOrgRoleByOrg(t *testing.T, server *webtest.Server, caller *user.SignedInUser, orgID, userID int64, want int) {
	t.Helper()
	req := server.NewRequest(http.MethodPatch, "/api/orgs/"+strconv.FormatInt(orgID, 10)+"/users/"+strconv.FormatInt(userID, 10), strings.NewReader(`{"role":"Admin"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := server.Send(webtest.RequestWithSignedInUser(req, caller))
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	require.Equal(t, want, res.StatusCode, string(body))
}

func putGrafanaAdmin(t *testing.T, server *webtest.Server, caller *user.SignedInUser, userID int64, want int) {
	t.Helper()
	req := server.NewRequest(http.MethodPut, "/api/admin/users/"+strconv.FormatInt(userID, 10)+"/permissions", strings.NewReader(`{"isGrafanaAdmin":true}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := server.Send(webtest.RequestWithSignedInUser(req, caller))
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	require.Equal(t, want, res.StatusCode, string(body))
}

func getUserProfile(t *testing.T, server *webtest.Server, caller *user.SignedInUser, userID int64) user.UserProfileDTO {
	t.Helper()
	req := server.NewRequest(http.MethodGet, "/api/users/"+strconv.FormatInt(userID, 10), nil)
	res, err := server.Send(webtest.RequestWithSignedInUser(req, caller))
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	require.Equal(t, http.StatusOK, res.StatusCode, string(body))
	var profile user.UserProfileDTO
	require.NoError(t, json.Unmarshal(body, &profile))
	return profile
}

func searchOrgUsers(t *testing.T, server *webtest.Server, caller *user.SignedInUser) org.SearchOrgUsersQueryResult {
	t.Helper()
	req := server.NewRequest(http.MethodGet, "/api/org/users/search", nil)
	res, err := server.Send(webtest.RequestWithSignedInUser(req, caller))
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	require.Equal(t, http.StatusOK, res.StatusCode, string(body))
	var result org.SearchOrgUsersQueryResult
	require.NoError(t, json.Unmarshal(body, &result))
	return result
}
