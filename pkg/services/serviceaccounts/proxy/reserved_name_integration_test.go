package proxy

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	acdb "github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/apikey/apikeyimpl"
	"github.com/grafana/grafana/pkg/services/extsvcauth"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/database"
	secretsmanager "github.com/grafana/grafana/pkg/services/secrets/manager"
	sa "github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/extsvcaccounts"
	"github.com/grafana/grafana/pkg/services/serviceaccounts/manager"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// reservedNameEnv wires the service-account HTTP proxy in front of the real
// store and the external-service registration path that plugins use.
type reservedNameEnv struct {
	sql    db.DB
	orgID  int64
	proxy  *ServiceAccountsProxy
	extsvc *extsvcaccounts.ExtSvcAccountsService
}

func setupReservedNameEnv(t *testing.T) *reservedNameEnv {
	t.Helper()
	ctx := context.Background()

	sqlStore, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg.ManagedServiceAccountsEnabled = true
	features := featuremgmt.WithFeatures(featuremgmt.FlagExternalServiceAccounts)
	tracer := tracing.InitializeTracerForTest()
	quotaService := quotatest.New(false, nil)

	sql := legacysql.NewDatabaseProvider(sqlStore)
	orgService, err := orgimpl.ProvideService(sql, cfg, quotaService)
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		sql, orgService, cfg, nil, nil, tracer, quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	orgResult, err := orgService.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "reserved-name-org"})
	require.NoError(t, err)
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = int(orgResult.ID)

	apiKeyService, err := apikeyimpl.ProvideService(sql, cfg, quotaService)
	require.NoError(t, err)
	acSvc := acimpl.ProvideOSSService(
		cfg,
		acdb.ProvideService(sqlStore),
		&resourcepermissions.FakeActionSetSvc{},
		localcache.New(0, 0),
		features,
		tracer,
		sqlStore,
		permreg.ProvidePermissionRegistry(),
		nil,
	)
	saSvc, err := manager.ProvideServiceAccountsService(
		cfg,
		&usagestats.UsageStatsMock{T: t},
		sqlStore,
		apiKeyService,
		kvstore.ProvideService(sqlStore),
		userSvc,
		orgService,
		acSvc,
		&actest.FakePermissionsService{},
		nil,
	)
	require.NoError(t, err)

	secretsSvc := secretsmanager.SetupTestService(t, database.ProvideSecretsStore(sqlStore))
	extSvc := extsvcaccounts.ProvideExtSvcAccountsService(
		acSvc, cfg, bus.ProvideBus(tracer), sqlStore, features, prometheus.NewRegistry(), saSvc, secretsSvc, tracer,
	)

	return &reservedNameEnv{
		sql:    sqlStore,
		orgID:  orgResult.ID,
		extsvc: extSvc,
		proxy: &ServiceAccountsProxy{
			log:            log.New("test"),
			proxiedService: saSvc,
			isProxyEnabled: true,
		},
	}
}

func attackNames(slug string) []string {
	return []string{
		"ExtSvc-" + slug,
		"EXTSVC-" + slug,
		"eXtSvC-" + slug,
		// A space is folded into the reserved dash when the login is generated.
		"ExtSvc " + slug,
		"eXtSvC " + slug,
	}
}

// serviceAccountByLogin reads the user table directly. The user service's
// login lookup excludes service accounts, so it cannot see this row.
func (e *reservedNameEnv) serviceAccountByLogin(t *testing.T, login string) (int64, string, bool) {
	t.Helper()
	var rows []struct {
		ID   int64  `xorm:"id"`
		Name string `xorm:"name"`
	}
	err := e.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL(
			"SELECT id, name FROM "+e.sql.GetDialect().Quote("user")+" WHERE login = ?",
			login,
		).Find(&rows)
	})
	require.NoError(t, err)
	if len(rows) == 0 {
		return 0, "", false
	}
	require.Len(t, rows, 1)
	return rows[0].ID, rows[0].Name, true
}

func (e *reservedNameEnv) roleHolders(t *testing.T, roleName string) []int64 {
	t.Helper()
	var rows []struct {
		UserID int64 `xorm:"user_id"`
	}
	err := e.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL(
			`SELECT ur.user_id AS user_id FROM user_role ur INNER JOIN role r ON r.id = ur.role_id WHERE r.name = ?`,
			roleName,
		).Find(&rows)
	})
	require.NoError(t, err)
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.UserID)
	}
	return ids
}

func (e *reservedNameEnv) tokenAccountIDs(t *testing.T, orgID int64) []int64 {
	t.Helper()
	var rows []struct {
		ServiceAccountID int64 `xorm:"service_account_id"`
	}
	err := e.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL(
			`SELECT service_account_id FROM api_key WHERE org_id = ? AND service_account_id IS NOT NULL`,
			orgID,
		).Find(&rows)
	})
	require.NoError(t, err)
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ServiceAccountID)
	}
	return ids
}

// TestIntegrationReservedExternalPrefixCannotBeClaimed is the spec for the
// case-sensitive external-service prefix check. A caller who can create or
// rename service accounts must not be able to store the login plugin
// registration uses. Registration must then create that account itself and
// attach the plugin role and token to it.
func TestIntegrationReservedExternalPrefixCannotBeClaimed(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := setupReservedNameEnv(t)
	ctx := context.Background()
	const slug = "sampleplugin"
	canonicalName := sa.ExtSvcPrefix + slug
	reservedLogin := sa.GenerateLogin(sa.ServiceAccountPrefix, env.orgID, canonicalName)
	require.True(t, sa.IsExternalServiceAccount(reservedLogin), "fixture login must be the plugin login")

	viewer := org.RoleViewer
	for _, name := range attackNames(slug) {
		t.Run("create/"+name, func(t *testing.T) {
			created, err := env.proxy.CreateServiceAccount(ctx, env.orgID, &sa.CreateServiceAccountForm{
				Name: name,
				Role: &viewer,
			})
			login := ""
			if created != nil {
				login = created.Login
			}
			require.ErrorIsf(t, err, extsvcaccounts.ErrInvalidName, "name %q was stored as login %q", name, login)
			require.Nil(t, created)
		})
	}

	// The reserved login must not exist before plugin registration, including
	// when a rejected create wrote the row before returning the error.
	_, _, found := env.serviceAccountByLogin(t, reservedLogin)
	require.False(t, found, "reserved login %s was stored before plugin registration", reservedLogin)

	// Lowercase forms that the proxy already rejects must keep failing, and
	// must not leave the reserved login behind either.
	for _, name := range []string{canonicalName, "extsvc " + slug} {
		created, err := env.proxy.CreateServiceAccount(ctx, env.orgID, &sa.CreateServiceAccountForm{
			Name: name,
			Role: &viewer,
		})
		require.ErrorIs(t, err, extsvcaccounts.ErrInvalidName)
		require.Nil(t, created)
	}
	_, _, found = env.serviceAccountByLogin(t, reservedLogin)
	require.False(t, found, "reserved login %s was stored before plugin registration", reservedLogin)

	benign, err := env.proxy.CreateServiceAccount(ctx, env.orgID, &sa.CreateServiceAccountForm{
		Name: "plugin-reader",
		Role: &viewer,
	})
	require.NoError(t, err)
	require.False(t, sa.IsExternalServiceAccount(benign.Login))

	for _, name := range attackNames(slug) {
		t.Run("rename/"+name, func(t *testing.T) {
			renamed := name
			_, err := env.proxy.UpdateServiceAccount(ctx, env.orgID, benign.Id, &sa.UpdateServiceAccountForm{
				Name: &renamed,
			})
			require.ErrorIs(t, err, extsvcaccounts.ErrInvalidName)

			got, err := env.proxy.RetrieveServiceAccount(ctx, &sa.GetServiceAccountQuery{
				OrgID: env.orgID,
				ID:    benign.Id,
			})
			require.NoError(t, err)
			require.Equal(t, benign.Name, got.Name)
			require.Equal(t, benign.Login, got.Login)
			require.False(t, sa.IsExternalServiceAccount(got.Login))
		})
	}
	_, _, found = env.serviceAccountByLogin(t, reservedLogin)
	require.False(t, found, "reserved login %s was stored before plugin registration", reservedLogin)

	// Plugin registration looks the account up by the canonical lowercase name
	// and, when that misses, creates it. The role and token must land on that
	// new account.
	registered, err := env.extsvc.SaveExternalService(ctx, &extsvcauth.ExternalServiceRegistration{
		Name: slug,
		Self: extsvcauth.SelfCfg{
			Enabled: true,
			Permissions: []ac.Permission{{
				Action: ac.ActionUsersRead,
				Scope:  ac.ScopeUsersAll,
			}},
		},
		AuthProvider: extsvcauth.ServiceAccounts,
	})
	require.NoError(t, err)
	require.NotNil(t, registered)
	require.NotEmpty(t, registered.Secret)

	ownerID, ownerName, found := env.serviceAccountByLogin(t, reservedLogin)
	require.True(t, found)
	require.Equal(t, canonicalName, ownerName)
	require.NotEqual(t, benign.Id, ownerID)

	roleName := ac.ExternalServiceRolePrefix + slug + ":permissions"
	require.Equal(t, []int64{ownerID}, env.roleHolders(t, roleName))
	require.Equal(t, []int64{ownerID}, env.tokenAccountIDs(t, env.orgID))

	// The public token API still refuses to mint a token for that login.
	// Registration above uses the service-account manager, not this API.
	_, err = env.proxy.AddServiceAccountToken(ctx, ownerID, &sa.AddServiceAccountTokenCommand{
		Name:  "caller-token",
		OrgId: env.orgID,
	})
	require.ErrorIs(t, err, extsvcaccounts.ErrCannotCreateToken)
	require.Equal(t, []int64{ownerID}, env.tokenAccountIDs(t, env.orgID))
}
