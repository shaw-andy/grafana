package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrations"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrations/usermig"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// TestIntegrationServiceAccountLoginCollisionDoesNotAbortStartup is the spec for the
// service-account login migration. A signed-in local viewer can store the login the
// migration will assign, on the shipped SMTP and email-verification defaults, before
// that migration is recorded. Startup must still commit a unique login for every
// service account and leave the viewer's login in place.
func TestIntegrationServiceAccountLoginCollisionDoesNotAbortStartup(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	store := sqlstore.NewTestStore(t)

	// Shipped defaults: conf/defaults.ini [smtp] enabled=false and
	// [users] verify_email_enabled=false, auto_assign_org=true, auto_assign_org_id=1,
	// auto_assign_org_role=Viewer. NewCfg does not load that file, so set the same values.
	cfg := setting.NewCfg()
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	cfg.VerifyEmailEnabled = false
	cfg.Smtp.Enabled = false
	require.False(t, cfg.Smtp.Enabled)
	require.False(t, cfg.VerifyEmailEnabled)

	dbProvider := legacysql.NewDatabaseProvider(store)
	quotaSvc := quotatest.New(false, nil)
	orgSvc, err := orgimpl.ProvideService(dbProvider, cfg, quotaSvc)
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		dbProvider, orgSvc, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	secretsSvc := fakes.NewFakeSecretsService()
	authStore, err := authinfoimpl.ProvideStore(ctx, dbProvider, secretsSvc)
	require.NoError(t, err)
	authSvc := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secretsSvc)

	mainOrg := &org.Org{Name: "Main Org.", Created: time.Now(), Updated: time.Now()}
	otherOrg := &org.Org{Name: "Other Org.", Created: time.Now(), Updated: time.Now()}
	_, err = store.GetEngine().Insert(mainOrg, otherOrg)
	require.NoError(t, err)
	require.Equal(t, int64(1), mainOrg.ID)
	require.NotEqual(t, mainOrg.ID, otherOrg.ID)

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.SQLStore = store
		hs.userService = userSvc
		hs.authInfoService = authSvc
	})

	type account struct {
		id       int64
		original string
	}

	createServiceAccount := func(loginName string, orgID int64) account {
		t.Helper()
		created, err := userSvc.CreateServiceAccount(ctx, &user.CreateUserCommand{
			Login:          loginName,
			Name:           loginName,
			OrgID:          orgID,
			DefaultOrgRole: string(org.RoleViewer),
		})
		require.NoError(t, err)
		require.Equal(t, loginName, created.Login)
		require.True(t, created.IsServiceAccount)
		return account{id: created.ID, original: created.Login}
	}

	// Logins a database can hold before the org-prefix migration is recorded.
	// "sa-mybot" is the attack path. "plainbot" and "dup" take the branch that
	// rewrites a login which does not already start with "sa-".
	prefixed := createServiceAccount("sa-mybot", mainOrg.ID)
	unprefixed := createServiceAccount("plainbot", mainOrg.ID)
	sharedOrg1 := createServiceAccount("sa-shared", mainOrg.ID)
	// The login column is already globally unique, so a second org cannot store the
	// same login. This account is the row in the same UPDATE that nobody is holding.
	otherOrgAccount := createServiceAccount("sa-other", otherOrg.ID)
	dupPrefixed := createServiceAccount("sa-dup", mainOrg.ID)
	dupPlain := createServiceAccount("dup", mainOrg.ID)
	free := createServiceAccount("sa-freebot", mainOrg.ID)

	claim := func(name, mixedCaseLogin string) *user.User {
		t.Helper()
		created, err := userSvc.Create(ctx, &user.CreateUserCommand{
			Email:   name + "@localhost",
			Login:   name,
			Name:    name,
			IsAdmin: false,
		})
		require.NoError(t, err)
		require.False(t, created.IsServiceAccount)

		// Password sign-in persists this module. It is not an external provider,
		// so the signed-in user is allowed to change their own login.
		require.NoError(t, authSvc.SetAuthInfo(ctx, &login.SetAuthInfoCommand{
			UserId:     created.ID,
			UserUID:    created.UID,
			AuthModule: login.PasswordAuthModule,
			AuthId:     created.UID,
		}))

		body := fmt.Sprintf(`{"login":%q}`, mixedCaseLogin)
		req := server.NewRequest(http.MethodPut, "/api/user", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = webtest.RequestWithSignedInUser(req, &user.SignedInUser{
			UserID:      created.ID,
			OrgID:       created.OrgID,
			OrgRole:     org.RoleViewer,
			Login:       created.Login,
			Permissions: map[int64]map[string][]string{},
		})
		res, err := server.Send(req)
		require.NoError(t, err)
		payload, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, http.StatusOK, res.StatusCode, string(payload))

		stored, err := userSvc.GetByID(ctx, &user.GetUserByIDQuery{ID: created.ID})
		require.NoError(t, err)
		require.Equal(t, strings.ToLower(mixedCaseLogin), stored.Login)
		require.False(t, stored.IsServiceAccount)
		return stored
	}

	holderMyBot := claim("viewer-mybot", "SA-1-MyBot")
	holderPlain := claim("viewer-plain", "SA-1-PlainBot")
	holderShared := claim("viewer-shared", "SA-1-Shared")

	// Startup applies this migration only when migration_log has no successful row for it.
	_, err = store.GetEngine().Exec(`DELETE FROM migration_log WHERE migration_id = ?`, usermig.AllowSameLoginCrossOrgs)
	require.NoError(t, err)

	runStartupMigrations := func() error {
		t.Helper()
		mg := migrator.NewMigrator(store.GetEngine(), cfg)
		migrations.ProvideOSSMigrations(featuremgmt.WithFeatures()).AddMigration(mg)
		// conf/defaults.ini [database] migration_locking defaults to true.
		return mg.Start(true, 0)
	}

	require.NoError(t, runStartupMigrations())

	logins := map[int64]string{}
	var rows []user.User
	require.NoError(t, store.GetEngine().Table("user").Find(&rows))
	for _, row := range rows {
		logins[row.ID] = row.Login
	}
	seen := map[string]int64{}
	for id, loginName := range logins {
		prev, taken := seen[loginName]
		require.Falsef(t, taken, "login %q is used by users %d and %d", loginName, prev, id)
		seen[loginName] = id
	}

	require.Equal(t, "sa-1-mybot", logins[holderMyBot.ID])
	require.Equal(t, "sa-1-plainbot", logins[holderPlain.ID])
	require.Equal(t, "sa-1-shared", logins[holderShared.ID])

	requireRewritten := func(acc account, orgID int64, namePart string, blocked string) {
		t.Helper()
		got := logins[acc.id]
		require.NotEqual(t, acc.original, got)
		require.NotEqual(t, blocked, got)
		require.Truef(t, strings.HasPrefix(got, fmt.Sprintf("sa-%d-", orgID)), "login %q", got)
		require.Contains(t, got, namePart)
	}

	requireRewritten(prefixed, mainOrg.ID, "mybot", logins[holderMyBot.ID])
	requireRewritten(unprefixed, mainOrg.ID, "plainbot", logins[holderPlain.ID])
	requireRewritten(sharedOrg1, mainOrg.ID, "shared", logins[holderShared.ID])
	require.Equal(t, fmt.Sprintf("sa-%d-other", otherOrg.ID), logins[otherOrgAccount.id])
	require.Equal(t, fmt.Sprintf("sa-%d-freebot", mainOrg.ID), logins[free.id])

	requireRewritten(dupPrefixed, mainOrg.ID, "dup", "")
	requireRewritten(dupPlain, mainOrg.ID, "dup", "")
	require.NotEqual(t, logins[dupPrefixed.id], logins[dupPlain.id])
	// One of the two accounts can keep the uncontested target. The other must not.
	exactDup := fmt.Sprintf("sa-%d-dup", mainOrg.ID)
	require.Truef(t,
		logins[dupPrefixed.id] == exactDup || logins[dupPlain.id] == exactDup,
		"one service account should receive %s, got %q and %q",
		exactDup, logins[dupPrefixed.id], logins[dupPlain.id],
	)

	var migrationLog migrator.MigrationLog
	has, err := store.GetEngine().Where("migration_id = ?", usermig.AllowSameLoginCrossOrgs).Get(&migrationLog)
	require.NoError(t, err)
	require.True(t, has)
	require.True(t, migrationLog.Success)
	require.Empty(t, migrationLog.Error)

	// A later start must see the recorded migration and leave the disambiguated logins in place.
	require.NoError(t, runStartupMigrations())
	var after []user.User
	require.NoError(t, store.GetEngine().Table("user").Find(&after))
	for _, row := range after {
		require.Equal(t, logins[row.ID], row.Login)
	}
}
