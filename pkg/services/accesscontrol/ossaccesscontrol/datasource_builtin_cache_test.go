package ossaccesscontrol_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/accesscontrol/ossaccesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

func TestIntegrationDatasourceBuiltInRoleDeleteRemovesCachedQuery(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sql := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.RBAC.PermissionCache = true
	features := featuremgmt.WithFeatures()
	actionSets := resourcepermissions.NewActionSetService()
	ac := newDatasourceAccessControl(cfg, features, actionSets, sql, localcache.ProvideService())
	evaluator := acimpl.ProvideAccessControl(features)
	rbac := sync.ProvideRBACSync(cfg, ac, tracing.InitializeTracerForTest(), permreg.ProvidePermissionRegistry())
	ds := ossaccesscontrol.ProvideDatasourcePermissionsService(cfg, features, sql)

	const resourceID = "prom"
	scope := accesscontrol.Scope(datasources.ScopeRoot, "uid", resourceID)
	_, err := ds.SetPermissions(context.Background(), 1, resourceID, accesscontrol.SetResourcePermissionCommand{
		BuiltinRole: string(org.RoleViewer),
		Permission:  "Query",
	})
	require.NoError(t, err)
	require.True(t, authorizeDatasource(t, rbac, evaluator, 51, datasources.ActionQuery, scope))

	require.NoError(t, ds.DeleteResourcePermissions(context.Background(), 1, resourceID))

	fresh := newDatasourceAccessControl(cfg, features, actionSets, sql, localcache.ProvideService())
	freshRBAC := sync.ProvideRBACSync(cfg, fresh, tracing.InitializeTracerForTest(), permreg.ProvidePermissionRegistry())
	require.False(t, authorizeDatasource(t, freshRBAC, evaluator, 52, datasources.ActionQuery, scope))
	require.False(t, authorizeDatasource(t, rbac, evaluator, 53, datasources.ActionQuery, scope))
}

func authorizeDatasource(t *testing.T, rbac *sync.RBACSync, evaluator *acimpl.AccessControl, userID int64, action, scope string) bool {
	t.Helper()
	ident := &authn.Identity{
		ID:    strconv.FormatInt(userID, 10),
		Type:  claims.TypeUser,
		OrgID: 1,
		OrgRoles: map[int64]org.RoleType{
			1: org.RoleViewer,
		},
		ClientParams: authn.ClientParams{SyncPermissions: true},
	}
	require.NoError(t, rbac.SyncPermissionsHook(context.Background(), ident, &authn.Request{}))
	allowed, err := evaluator.Evaluate(context.Background(), ident, accesscontrol.EvalPermission(action, scope))
	require.NoError(t, err)
	return allowed
}

func newDatasourceAccessControl(cfg *setting.Cfg, features featuremgmt.FeatureToggles, actionSets resourcepermissions.ActionSetService, sql db.DB, cache *localcache.CacheService) *acimpl.Service {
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
