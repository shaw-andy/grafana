package resourcepermissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	serviceaccountsretriever "github.com/grafana/grafana/pkg/services/serviceaccounts/retriever"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/team/teamimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Team grants are cached for the permission-cache TTL and sign-in loads them with
// cache reload disabled. These tests assert the security property: after a team
// grant is removed or lowered, the next request from a member whose permissions
// were already loaded must be denied for the revoked action. A teammate who never
// hit the cache, and a direct read of the permission store, are the control that
// the database no longer allows the action.

const (
	teamCacheDashUID = "dash-locked"
	teamCacheDSUID   = "ds-locked"
)

func TestIntegrationTeamPermissionCache_RevokedGrantIsDeniedOnNextRequest(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dashWrite := dashboards.ActionDashboardsWrite
	dashRead := dashboards.ActionDashboardsRead
	dashScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(teamCacheDashUID)
	dsQuery := datasources.ActionQuery
	dsScope := datasources.ScopeProvider.GetResourceScopeUID(teamCacheDSUID)

	t.Run("removing the team grant does not authorize the old dashboard write", func(t *testing.T) {
		f := newTeamPermissionCacheFixture(t)
		ctx := context.Background()

		require.False(t, f.requestAllows(t, dashWrite, dashScope), "a viewer cannot write the dashboard before the team is granted edit")

		_, err := f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "Edit")
		require.NoError(t, err)
		require.True(t, f.requestAllows(t, dashWrite, dashScope), "the loaded team edit grant authorizes dashboard write")

		_, err = f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "")
		require.NoError(t, err)

		require.False(t, f.storedTeamAllows(t, dashWrite, dashScope), "the team grant is gone from the permission store")
		require.False(t, f.requestAllows(t, dashWrite, dashScope), "the next request must not authorize the revoked dashboard write")
	})

	t.Run("reloading permissions after a full revoke still denies the next request", func(t *testing.T) {
		f := newTeamPermissionCacheFixture(t)
		ctx := context.Background()

		_, err := f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "Edit")
		require.NoError(t, err)
		require.True(t, f.requestAllows(t, dashWrite, dashScope))

		_, err = f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "")
		require.NoError(t, err)
		require.False(t, f.storedTeamAllows(t, dashWrite, dashScope))

		// A reload that does not replace a cached allow with an empty team list
		// leaves the following request authorized.
		_, err = f.ac.GetUserPermissions(ctx, f.member, accesscontrol.Options{ReloadCache: true})
		require.NoError(t, err)
		require.False(t, f.requestAllows(t, dashWrite, dashScope), "a request after reloading an empty team grant must not authorize the revoked write")
	})

	t.Run("lowering the team grant does not authorize the removed write", func(t *testing.T) {
		f := newTeamPermissionCacheFixture(t)
		ctx := context.Background()

		_, err := f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "Edit")
		require.NoError(t, err)
		require.True(t, f.requestAllows(t, dashWrite, dashScope))

		_, err = f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "View")
		require.NoError(t, err)

		require.False(t, f.storedTeamAllows(t, dashWrite, dashScope))
		require.True(t, f.storedTeamAllows(t, dashRead, dashScope), "view remains stored")
		require.False(t, f.requestAllows(t, dashWrite, dashScope), "the next request must not authorize dashboard write after the grant is lowered to view")
		require.True(t, f.requestAllows(t, dashRead, dashScope), "the next request may still read")
	})

	t.Run("batch permission update does not authorize a removed team grant", func(t *testing.T) {
		f := newTeamPermissionCacheFixture(t)
		ctx := context.Background()

		_, err := f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "Edit")
		require.NoError(t, err)
		_, err = f.datasources.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDSUID, "Query")
		require.NoError(t, err)
		require.True(t, f.requestAllows(t, dashWrite, dashScope))
		require.True(t, f.requestAllows(t, dsQuery, dsScope))

		_, err = f.dashboards.SetPermissions(ctx, f.orgID, teamCacheDashUID, accesscontrol.SetResourcePermissionCommand{
			TeamID:     f.teamID,
			Permission: "",
		})
		require.NoError(t, err)

		require.False(t, f.storedTeamAllows(t, dashWrite, dashScope))
		require.True(t, f.storedTeamAllows(t, dsQuery, dsScope), "the datasource grant is untouched")
		require.False(t, f.requestAllows(t, dashWrite, dashScope), "the next request must not authorize the dashboard write removed by the batch update")
		require.True(t, f.requestAllows(t, dsQuery, dsScope), "the next request still authorizes the datasource query that was not revoked")
	})

	t.Run("deleting team permissions does not authorize the old grants", func(t *testing.T) {
		f := newTeamPermissionCacheFixture(t)
		ctx := context.Background()

		_, err := f.dashboards.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDashUID, "Edit")
		require.NoError(t, err)
		_, err = f.datasources.SetTeamPermission(ctx, f.orgID, f.teamID, teamCacheDSUID, "Query")
		require.NoError(t, err)
		require.True(t, f.requestAllows(t, dashWrite, dashScope))
		require.True(t, f.requestAllows(t, dsQuery, dsScope))

		require.NoError(t, f.ac.DeleteTeamPermissions(ctx, f.orgID, f.teamID))

		require.False(t, f.storedTeamAllows(t, dashWrite, dashScope))
		require.False(t, f.storedTeamAllows(t, dsQuery, dsScope))
		require.False(t, f.requestAllows(t, dashWrite, dashScope), "the next request must not authorize a dashboard write deleted with the team permissions")
		require.False(t, f.requestAllows(t, dsQuery, dsScope), "the next request must not authorize a datasource query deleted with the team permissions")
	})
}

type teamPermissionCacheFixture struct {
	ac          *acimpl.Service
	evaluator   *acimpl.AccessControl
	store       *database.AccessControlStore
	actionSets  ActionSetService
	dashboards  *Service
	datasources *Service
	member      *user.SignedInUser
	orgID       int64
	teamID      int64
}

func newTeamPermissionCacheFixture(t *testing.T) *teamPermissionCacheFixture {
	t.Helper()
	ctx := context.Background()

	sql := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	// conf/defaults.ini sets [rbac] permission_cache = true. NewCfg does not load that file.
	cfg.RBAC.PermissionCache = true

	tracer := tracing.InitializeTracerForTest()
	features := featuremgmt.WithFeatures()
	actionSets := NewActionSetService()
	store := database.ProvideService(sql)
	ac := acimpl.ProvideOSSService(
		cfg, store, actionSets, localcache.ProvideService(), features, tracer,
		sql, permreg.ProvidePermissionRegistry(), nil,
	)
	evaluator := acimpl.ProvideAccessControl(features)

	teamSvc, err := teamimpl.ProvideService(legacysql.NewDatabaseProvider(sql), cfg, tracer, nil)
	require.NoError(t, err)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sql), cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sql), orgSvc, cfg, teamSvc, nil, tracer,
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	serviceAccounts := serviceaccountsretriever.ProvideService(sql, nil, nil, userSvc, orgSvc)
	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", "accesscontrol.enforcement").Return(true).Maybe()

	router := routing.NewRouteRegister()
	dashboardsSvc, err := New(cfg, dashboardTeamPermissionOptions(), features, router, license, evaluator, ac, sql, teamSvc, userSvc, serviceAccounts, actionSets)
	require.NoError(t, err)
	datasourcesSvc, err := New(cfg, datasourceTeamPermissionOptions(), features, router, license, evaluator, ac, sql, teamSvc, userSvc, serviceAccounts, actionSets)
	require.NoError(t, err)

	// The first user creates the organization and is its admin. The caller under
	// test is a separate viewer, so dashboard write comes only from the team grant.
	admin, err := userSvc.Create(ctx, &user.CreateUserCommand{
		Login: "org-admin",
		Email: "org-admin@example.com",
	})
	require.NoError(t, err)
	cfg.AutoAssignOrg = true
	created, err := userSvc.Create(ctx, &user.CreateUserCommand{
		Login:          "team-member",
		Email:          "team-member@example.com",
		OrgID:          admin.OrgID,
		DefaultOrgRole: string(org.RoleViewer),
	})
	require.NoError(t, err)
	createdTeam, err := teamSvc.CreateTeam(ctx, &team.CreateTeamCommand{
		Name:  "locked-down",
		Email: "locked-down@example.com",
		OrgID: created.OrgID,
	})
	require.NoError(t, err)
	addTeamMember(t, sql, created.OrgID, createdTeam.ID, created.ID)

	member, err := userSvc.GetSignedInUser(ctx, &user.GetSignedInUserQuery{UserID: created.ID, OrgID: created.OrgID})
	require.NoError(t, err)
	require.Equal(t, org.RoleViewer, member.OrgRole)
	require.Contains(t, member.TeamIDs, createdTeam.ID)

	return &teamPermissionCacheFixture{
		ac:          ac,
		evaluator:   evaluator,
		store:       store,
		actionSets:  actionSets,
		dashboards:  dashboardsSvc,
		datasources: datasourcesSvc,
		member:      member,
		orgID:       created.OrgID,
		teamID:      createdTeam.ID,
	}
}

func dashboardTeamPermissionOptions() Options {
	read := []string{dashboards.ActionDashboardsRead}
	edit := []string{
		dashboards.ActionDashboardsRead,
		dashboards.ActionDashboardsWrite,
		dashboards.ActionDashboardsDelete,
		accesscontrol.ActionAnnotationsRead,
		accesscontrol.ActionAnnotationsWrite,
		accesscontrol.ActionAnnotationsDelete,
		accesscontrol.ActionAnnotationsCreate,
	}
	admin := append(append([]string{}, edit...), dashboards.ActionDashboardsPermissionsRead, dashboards.ActionDashboardsPermissionsWrite)
	return Options{
		Resource:          "dashboards",
		ResourceAttribute: "uid",
		Assignments:       Assignments{Users: true, Teams: true, BuiltInRoles: true},
		PermissionsToActions: map[string][]string{
			"View":  read,
			"Edit":  edit,
			"Admin": admin,
		},
		ReaderRoleName: "Dashboard permission reader",
		WriterRoleName: "Dashboard permission writer",
		RoleGroup:      "dashboards",
	}
}

func datasourceTeamPermissionOptions() Options {
	query := []string{datasources.ActionRead, datasources.ActionQuery}
	return Options{
		Resource:          datasources.ScopeRoot,
		ResourceAttribute: "uid",
		Assignments:       Assignments{Users: true, Teams: true, BuiltInRoles: true},
		PermissionsToActions: map[string][]string{
			"Query": query,
			"Edit":  append(append([]string{}, query...), datasources.ActionWrite, datasources.ActionDelete),
		},
		ReaderRoleName: "Datasource permission reader",
		WriterRoleName: "Datasource permission writer",
		RoleGroup:      "datasources",
	}
}

func addTeamMember(t *testing.T, sql db.DB, orgID, teamID, userID int64) {
	t.Helper()
	ctx := context.Background()
	dbHelper, err := legacysql.NewDatabaseProvider(sql)(ctx)
	require.NoError(t, err)
	err = sql.WithTransactionalDbSession(ctx, func(sess *db.Session) error {
		return teamimpl.AddOrUpdateTeamMemberHook(dbHelper, sess, userID, orgID, teamID, false, team.PermissionTypeMember)
	})
	require.NoError(t, err)
}

// requestAllows is the permission load used for an ordinary request: reload is
// disabled, scopes are grouped onto the caller, and the access-control evaluator
// decides the action.
func (f *teamPermissionCacheFixture) requestAllows(t *testing.T, action, scope string) bool {
	t.Helper()
	ctx := context.Background()
	permissions, err := f.ac.GetUserPermissions(ctx, f.member, accesscontrol.Options{ReloadCache: false})
	require.NoError(t, err)
	return f.evaluate(t, permissions, action, scope)
}

func (f *teamPermissionCacheFixture) evaluate(t *testing.T, permissions []accesscontrol.Permission, action, scope string) bool {
	t.Helper()
	ctx := context.Background()
	ident := *f.member
	ident.Permissions = map[int64]map[string][]string{
		ident.OrgID: accesscontrol.GroupScopesByActionContext(ctx, permissions),
	}
	allowed, err := f.evaluator.Evaluate(ctx, &ident, accesscontrol.EvalPermission(action, scope))
	require.NoError(t, err)
	return allowed
}

// storedTeamAllows reads the team grant from the permission store, expanding
// action sets the same way a cache miss does, and does not consult the cache.
func (f *teamPermissionCacheFixture) storedTeamAllows(t *testing.T, action, scope string) bool {
	t.Helper()
	ctx := context.Background()
	stored, err := f.store.GetTeamsPermissions(ctx, accesscontrol.GetUserPermissionsQuery{
		TeamIDs:      []int64{f.teamID},
		OrgID:        f.orgID,
		RolePrefixes: acimpl.OSSRolesPrefixes,
	})
	require.NoError(t, err)
	return f.evaluate(t, f.actionSets.ExpandActionSets(stored[f.teamID]), action, scope)
}
