package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// TestIntegrationUserQuotaWriteDoesNotOverwriteOtherQuotasThroughZeroUserID checks that a caller who
// holds only users.quotas:write cannot change an organization quota by calling the user quota
// update route with user id 0.
//
// Organization quota rows are stored with user id 0. The user id resolver accepts a numeric
// zero without requiring the user to exist, and the fixed user-writer scope global.users:*
// matches that id. The saved organization limit must stay in place, and quota enforcement
// for that organization must keep using it.
func TestIntegrationUserQuotaWriteDoesNotOverwriteOtherQuotasThroughZeroUserID(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		orgA      int64 = 4
		orgB      int64 = 5
		orgALimit int64 = 25
		orgBLimit int64 = 40
	)

	ctx := context.Background()
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // quota rows have to be read back through the real store
	cfg := setting.NewCfg()
	cfg.Quota.Enabled = true
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	quotaService := quotaimpl.ProvideService(ctx, legacysql.NewDatabaseProvider(sqlStore), cfgProvider)
	orgTag, err := quota.NewTag(dashboards.QuotaTargetSrv, dashboards.QuotaTarget, quota.OrgScope)
	require.NoError(t, err)
	defaults := &quota.Map{}
	defaults.Set(orgTag, 100)
	require.NoError(t, quotaService.RegisterQuotaReporter(&quota.NewUsageReporter{
		TargetSrv:     dashboards.QuotaTargetSrv,
		DefaultLimits: defaults,
		Reporter: func(_ context.Context, scopeParams *quota.ScopeParameters) (*quota.Map, error) {
			usage := &quota.Map{}
			if scopeParams != nil && scopeParams.OrgID != 0 {
				usage.Set(orgTag, 0)
			}
			return usage, nil
		},
	}))

	require.NoError(t, quotaService.Update(ctx, &quota.UpdateQuotaCmd{
		OrgID:  orgA,
		Target: string(dashboards.QuotaTarget),
		Limit:  orgALimit,
	}))
	require.NoError(t, quotaService.Update(ctx, &quota.UpdateQuotaCmd{
		OrgID:  orgB,
		Target: string(dashboards.QuotaTarget),
		Limit:  orgBLimit,
	}))

	// Caller is not a Grafana server admin and has no organization quota permission.
	// The only grant is user quota write on every user, which is the fixed user writer scope.
	caller := &user.SignedInUser{
		UserID:         1,
		OrgID:          1,
		IsGrafanaAdmin: false,
		Permissions: map[int64]map[string][]string{
			1: {},
		},
	}
	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.QuotaService = quotaService
		hs.authnService = &authntest.FakeService{ExpectedIdentity: &authn.Identity{
			ID:    "user:1",
			OrgID: caller.OrgID,
			Permissions: map[int64]map[string][]string{
				accesscontrol.GlobalOrgID: {
					accesscontrol.ActionUsersQuotasUpdate: {accesscontrol.ScopeGlobalUsersAll},
				},
			},
		}}
	})

	req := server.NewRequest(http.MethodPut, "/api/admin/users/0/quotas/"+string(dashboards.QuotaTarget), strings.NewReader(`{"limit":0}`))
	res, err := server.SendJSON(webtest.RequestWithSignedInUser(req, caller))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, res.Body.Close()) })
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	orgAQuota := quotaLimit(t, quotaService, quota.OrgScope, orgA, dashboards.QuotaTarget)
	orgBQuota := quotaLimit(t, quotaService, quota.OrgScope, orgB, dashboards.QuotaTarget)
	require.Equal(t, orgALimit, orgAQuota, "organization quota changed after user-quota update for user id 0 (status %d body %s)", res.StatusCode, body)
	require.Equal(t, orgBLimit, orgBQuota, "organization quota changed after user-quota update for user id 0 (status %d body %s)", res.StatusCode, body)

	for _, orgID := range []int64{orgA, orgB} {
		reached, err := quotaService.CheckQuotaReached(ctx, dashboards.QuotaTargetSrv, &quota.ScopeParameters{OrgID: orgID})
		require.NoError(t, err)
		require.False(t, reached, "organization %d quota enforcement rejected new resources after the user id 0 update (status %d body %s)", orgID, res.StatusCode, body)
	}
}

func quotaLimit(t *testing.T, quotaService quota.Service, scope quota.Scope, id int64, target quota.Target) int64 {
	t.Helper()
	quotas, err := quotaService.GetQuotasByScope(context.Background(), scope, id)
	require.NoError(t, err)
	for _, item := range quotas {
		if item.Target == string(target) && item.Scope == string(scope) {
			return item.Limit
		}
	}
	t.Fatalf("quota %s/%s for id %d was not found", scope, target, id)
	return 0
}
