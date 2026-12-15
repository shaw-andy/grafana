package resourcepermissions_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	serviceaccountsretriever "github.com/grafana/grafana/pkg/services/serviceaccounts/retriever"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamimpl"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// builtinRoleCacheEnv wires the resource-permission writers to the access-control
// service that session authentication uses to assemble a user's permissions.
type builtinRoleCacheEnv struct {
	sql        db.DB
	cfg        *setting.Cfg
	features   featuremgmt.FeatureToggles
	actionSets resourcepermissions.ActionSetService
	svc        *resourcepermissions.Service
	ac         *acimpl.Service
	evaluator  *acimpl.AccessControl
	rbac       *sync.RBACSync
}

func TestIntegrationBuiltInRoleRevokeRemovesCachedAccess(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := setupBuiltinRoleCacheEnv(t)
	scope := accesscontrol.Scope(dashboards.ScopeDashboardsRoot, "uid", "locked-dash")

	grantBuiltInRole(t, env, org.RoleViewer, "locked-dash", "Edit")
	require.True(t, env.authorize(t, org.RoleViewer, 11, dashboards.ActionDashboardsWrite, scope))

	_, err := env.svc.SetBuiltInRolePermission(context.Background(), 1, string(org.RoleViewer), "locked-dash", "")
	require.NoError(t, err)

	require.False(t, env.authorizeFresh(t, org.RoleViewer, 12, dashboards.ActionDashboardsWrite, scope))
	require.False(t, env.authorize(t, org.RoleViewer, 13, dashboards.ActionDashboardsWrite, scope))
}

func TestIntegrationBuiltInRoleDowngradeRemovesCachedWrite(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := setupBuiltinRoleCacheEnv(t)
	scope := accesscontrol.Scope(dashboards.ScopeDashboardsRoot, "uid", "locked-dash")

	grantBuiltInRole(t, env, org.RoleEditor, "locked-dash", "Edit")
	require.True(t, env.authorize(t, org.RoleEditor, 21, dashboards.ActionDashboardsWrite, scope))
	require.True(t, env.authorize(t, org.RoleEditor, 22, dashboards.ActionDashboardsRead, scope))

	_, err := env.svc.SetBuiltInRolePermission(context.Background(), 1, string(org.RoleEditor), "locked-dash", "View")
	require.NoError(t, err)

	require.False(t, env.authorizeFresh(t, org.RoleEditor, 23, dashboards.ActionDashboardsWrite, scope))
	require.True(t, env.authorizeFresh(t, org.RoleEditor, 24, dashboards.ActionDashboardsRead, scope))
	require.False(t, env.authorize(t, org.RoleEditor, 25, dashboards.ActionDashboardsWrite, scope))
	require.True(t, env.authorize(t, org.RoleEditor, 26, dashboards.ActionDashboardsRead, scope))
}

func TestIntegrationBatchBuiltInRoleRevokeRemovesCachedAccess(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := setupBuiltinRoleCacheEnv(t)
	scope := accesscontrol.Scope(dashboards.ScopeDashboardsRoot, "uid", "locked-dash")

	grantBuiltInRole(t, env, org.RoleAdmin, "locked-dash", "Edit")
	require.True(t, env.authorize(t, org.RoleAdmin, 31, dashboards.ActionDashboardsWrite, scope))

	_, err := env.svc.SetPermissions(context.Background(), 1, "locked-dash", accesscontrol.SetResourcePermissionCommand{
		BuiltinRole: string(org.RoleAdmin),
		Permission:  "",
	})
	require.NoError(t, err)

	require.False(t, env.authorizeFresh(t, org.RoleAdmin, 32, dashboards.ActionDashboardsWrite, scope))
	require.False(t, env.authorize(t, org.RoleAdmin, 33, dashboards.ActionDashboardsWrite, scope))
}

func TestIntegrationDeleteResourcePermissionsRemovesCachedBuiltInAccess(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := setupBuiltinRoleCacheEnv(t)
	scope := accesscontrol.Scope(dashboards.ScopeDashboardsRoot, "uid", "locked-dash")

	grantBuiltInRole(t, env, org.RoleViewer, "locked-dash", "Edit")
	require.True(t, env.authorize(t, org.RoleViewer, 41, dashboards.ActionDashboardsWrite, scope))

	require.NoError(t, env.svc.DeleteResourcePermissions(context.Background(), 1, "locked-dash"))

	require.False(t, env.authorizeFresh(t, org.RoleViewer, 42, dashboards.ActionDashboardsWrite, scope))
	require.False(t, env.authorize(t, org.RoleViewer, 43, dashboards.ActionDashboardsWrite, scope))
}

func grantBuiltInRole(t *testing.T, env *builtinRoleCacheEnv, role org.RoleType, resourceID, permission string) {
	t.Helper()
	_, err := env.svc.SetBuiltInRolePermission(context.Background(), 1, string(role), resourceID, permission)
	require.NoError(t, err)
}

// authorize loads permissions the way a signed-in request does and evaluates the action.
// A different user id is used for each call so the result comes from the shared built-in
// role cache rather than a per-user entry.
func (e *builtinRoleCacheEnv) authorize(t *testing.T, role org.RoleType, userID int64, action, scope string) bool {
	t.Helper()
	return e.authorizeWith(t, e.ac, e.rbac, role, userID, action, scope)
}

// authorizeFresh loads permissions through a new cache so the result reflects the database.
func (e *builtinRoleCacheEnv) authorizeFresh(t *testing.T, role org.RoleType, userID int64, action, scope string) bool {
	t.Helper()
	ac := newAccessControlService(e.cfg, e.features, e.actionSets, e.sql, localcache.ProvideService())
	rbac := sync.ProvideRBACSync(e.cfg, ac, tracing.InitializeTracerForTest(), permreg.ProvidePermissionRegistry())
	return e.authorizeWith(t, ac, rbac, role, userID, action, scope)
}

func (e *builtinRoleCacheEnv) authorizeWith(t *testing.T, ac *acimpl.Service, rbac *sync.RBACSync, role org.RoleType, userID int64, action, scope string) bool {
	t.Helper()
	ident := &authn.Identity{
		ID:    strconv.FormatInt(userID, 10),
		Type:  claims.TypeUser,
		OrgID: 1,
		OrgRoles: map[int64]org.RoleType{
			1: role,
		},
		ClientParams: authn.ClientParams{SyncPermissions: true},
	}
	require.NoError(t, rbac.SyncPermissionsHook(context.Background(), ident, &authn.Request{}))
	allowed, err := e.evaluator.Evaluate(context.Background(), ident, accesscontrol.EvalPermission(action, scope))
	require.NoError(t, err)
	return allowed
}

func setupBuiltinRoleCacheEnv(t *testing.T) *builtinRoleCacheEnv {
	t.Helper()

	sql := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	// Permission caching is on unless an operator turns it off.
	cfg.RBAC.PermissionCache = true
	features := featuremgmt.WithFeatures()
	actionSets := resourcepermissions.NewActionSetService()
	ac := newAccessControlService(cfg, features, actionSets, sql, localcache.ProvideService())

	tracer := tracing.InitializeTracerForTest()
	teamSvc, err := teamimpl.ProvideService(legacysql.NewDatabaseProvider(sql), cfg, tracer, nil)
	require.NoError(t, err)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sql), cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sql), orgSvc, cfg, teamSvc, nil, tracer,
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", "accesscontrol.enforcement").Return(true).Maybe()
	svc, err := resourcepermissions.New(
		cfg,
		resourcepermissions.Options{
			Resource:          dashboards.ScopeDashboardsRoot,
			ResourceAttribute: "uid",
			Assignments:       resourcepermissions.Assignments{Users: true, Teams: true, BuiltInRoles: true},
			PermissionsToActions: map[string][]string{
				"View": {dashboards.ActionDashboardsRead},
				"Edit": {dashboards.ActionDashboardsRead, dashboards.ActionDashboardsWrite},
			},
			ReaderRoleName: "Dashboard permission reader",
			WriterRoleName: "Dashboard permission writer",
			RoleGroup:      "Dashboards",
		},
		features,
		routing.NewRouteRegister(),
		license,
		acimpl.ProvideAccessControl(features),
		ac,
		sql,
		teamSvc,
		userSvc,
		serviceaccountsretriever.ProvideService(sql, nil, nil, userSvc, orgSvc),
		actionSets,
	)
	require.NoError(t, err)

	return &builtinRoleCacheEnv{
		sql:        sql,
		cfg:        cfg,
		features:   features,
		actionSets: actionSets,
		svc:        svc,
		ac:         ac,
		evaluator:  acimpl.ProvideAccessControl(features),
		rbac:       sync.ProvideRBACSync(cfg, ac, tracer, permreg.ProvidePermissionRegistry()),
	}
}

func newAccessControlService(cfg *setting.Cfg, features featuremgmt.FeatureToggles, actionSets resourcepermissions.ActionSetService, sql db.DB, cache *localcache.CacheService) *acimpl.Service {
	return acimpl.ProvideOSSService(
		cfg,
		database.ProvideService(sql),
		actionSets,
		cache,
		features,
		tracing.InitializeTracerForTest(),
		sql,
		permreg.ProvidePermissionRegistry(),
		nil,
	)
}
