package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/apikey/apikeyimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/database"
	satests "github.com/grafana/grafana/pkg/services/serviceaccounts/tests"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// routeTokenService is the real token store behind POST /api/serviceaccounts/{id}/tokens.
type routeTokenService struct {
	satests.FakeServiceAccountService
	store *database.ServiceAccountsStoreImpl
}

func (s *routeTokenService) AddServiceAccountToken(ctx context.Context, id int64, cmd *serviceaccounts.AddServiceAccountTokenCommand) (*apikey.APIKey, error) {
	return s.store.AddServiceAccountToken(ctx, id, cmd)
}

func (s *routeTokenService) RetrieveServiceAccount(ctx context.Context, query *serviceaccounts.GetServiceAccountQuery) (*serviceaccounts.ServiceAccountProfileDTO, error) {
	return s.store.RetrieveServiceAccount(ctx, query)
}

func TestIntegration_ServiceAccountTokenHTTPQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// defaults.ini sets org_api_key to 10. The token route is registered with
	// the service-account write check and without quota middleware.
	env := newHTTPQuotaEnv(t, true, 10, -1)
	sa := env.createServiceAccount(t, "sa-http-quota")
	server := env.server(t, sa)

	for i := 1; i <= 10; i++ {
		status := postToken(t, server, env.caller(sa), sa.ID, fmt.Sprintf("http-token-%d", i))
		if status != http.StatusOK {
			t.Fatalf("token %d within the org api_key cap returned status %d", i, status)
		}
	}
	reached, err := env.quota.CheckQuotaReached(context.Background(), apikey.QuotaTargetSrv, &quota.ScopeParameters{OrgID: sa.OrgID})
	require.NoError(t, err)
	require.True(t, reached)
	require.Equal(t, int64(10), env.count(t, sa.OrgID))

	status := postToken(t, server, env.caller(sa), sa.ID, "http-token-over")
	rows := env.count(t, sa.OrgID)
	if status < 400 || rows != 10 {
		t.Fatalf("POST /api/serviceaccounts/{id}/tokens past the api_key cap: status=%d rows=%d", status, rows)
	}
}

func TestIntegration_ServiceAccountTokenHTTPQuotaDisabled(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newHTTPQuotaEnv(t, false, 1, -1)
	sa := env.createServiceAccount(t, "sa-http-disabled")
	server := env.server(t, sa)
	for _, name := range []string{"disabled-http-1", "disabled-http-2"} {
		status := postToken(t, server, env.caller(sa), sa.ID, name)
		if status != http.StatusOK {
			t.Fatalf("token create with quotas disabled returned status %d", status)
		}
	}
	require.Equal(t, int64(2), env.count(t, sa.OrgID))
}

type httpQuotaEnv struct {
	db    db.DB
	cfg   *setting.Cfg
	quota quota.Service
	store *database.ServiceAccountsStoreImpl
	users user.Service
}

func newHTTPQuotaEnv(t *testing.T, enabled bool, orgLimit, globalLimit int64) *httpQuotaEnv {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.ApiKeyMaxSecondsToLive = -1
	cfg.Quota.Enabled = enabled
	cfg.Quota.Org.User = 10
	cfg.Quota.Org.DataSource = 10
	cfg.Quota.Org.Dashboard = 10
	cfg.Quota.Org.ApiKey = orgLimit
	cfg.Quota.Org.AlertRule = 100
	cfg.Quota.User.Org = 10
	cfg.Quota.Global.User = -1
	cfg.Quota.Global.Org = -1
	cfg.Quota.Global.DataSource = -1
	cfg.Quota.Global.Dashboard = -1
	cfg.Quota.Global.ApiKey = globalLimit
	cfg.Quota.Global.Session = -1
	cfg.Quota.Global.File = -1
	cfg.Quota.Global.AlertRule = -1
	cfg.Quota.Global.Correlations = -1

	sqlStore := db.NewTestStore(t, sqlstore.WithCfg(cfg))
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaSvc := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), provider)
	keys, err := apikeyimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	orgs, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	users, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgs, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	store := database.ProvideServiceAccountsStore(cfg, sqlStore, keys, kvstore.ProvideService(sqlStore), users, orgs)
	return &httpQuotaEnv{db: sqlStore, cfg: cfg, quota: quotaSvc, store: store, users: users}
}

func (e *httpQuotaEnv) createServiceAccount(t *testing.T, login string) *user.User {
	t.Helper()
	sa, err := e.users.Create(context.Background(), &user.CreateUserCommand{
		Login:            login,
		Name:             login,
		OrgID:            1,
		IsServiceAccount: true,
		DefaultOrgRole:   string(org.RoleViewer),
	})
	require.NoError(t, err)
	return sa
}

func (e *httpQuotaEnv) caller(sa *user.User) *user.SignedInUser {
	// fixed:serviceaccounts:writer grants this scope to the organization Admin role.
	permissions := []accesscontrol.Permission{{
		Action: serviceaccounts.ActionWrite,
		Scope:  serviceaccounts.ScopeAll,
	}}
	return &user.SignedInUser{
		OrgID:       sa.OrgID,
		OrgRole:     org.RoleAdmin,
		Permissions: map[int64]map[string][]string{sa.OrgID: accesscontrol.GroupScopesByActionContext(context.Background(), permissions)},
	}
}

func (e *httpQuotaEnv) server(t *testing.T, sa *user.User) *webtest.Server {
	t.Helper()
	_ = sa
	api := &ServiceAccountsAPI{
		cfg:                  e.cfg,
		service:              &routeTokenService{store: e.store},
		accesscontrolService: &actest.FakeService{},
		accesscontrol:        acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		RouterRegister:       routing.NewRouteRegister(),
		log:                  log.NewNopLogger(),
		permissionService:    &actest.FakePermissionsService{},
	}
	api.RegisterAPIEndpoints()
	return webtest.NewServer(t, api.RouterRegister)
}

func (e *httpQuotaEnv) count(t *testing.T, orgID int64) int64 {
	t.Helper()
	var n int64
	err := e.db.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		n, err = sess.Table("api_key").Where("org_id = ?", orgID).Count()
		return err
	})
	require.NoError(t, err)
	return n
}

func postToken(t *testing.T, server *webtest.Server, caller *user.SignedInUser, saID int64, name string) int {
	t.Helper()
	req := server.NewRequest(http.MethodPost, fmt.Sprintf("/api/serviceaccounts/%d/tokens", saID), strings.NewReader(fmt.Sprintf(`{"name":%q,"secondsToLive":3600}`, name)))
	webtest.RequestWithSignedInUser(req, caller)
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	payload, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	if res.StatusCode >= 400 {
		return res.StatusCode
	}
	var parsed struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil || parsed.ID == 0 {
		t.Fatalf("token create returned status %d without a token id", res.StatusCode)
	}
	for i := range payload {
		payload[i] = 0
	}
	return res.StatusCode
}
