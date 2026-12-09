package sync

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func init() {
	// This package's TestMain does not open the test database. The collision
	// test below is the only test here that needs it.
	sqlstore.SetupTestDB()
}

func TestIntegrationExternalLookupDoesNotBindEmailToAttackerWhenLoginIsOwned(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	// The package test provider panics unless a test installs flags. The user
	// service reads kubernetesUsersRedirect, which stays off with these flags.
	provider.UsingFlags(t, defaultFeatureFlags)

	ss, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(ss), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(ss), cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(ss), orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	ctx := context.Background()
	// Rows are inserted directly so a write-side rejection cannot skip the lookup.
	insertLookupUser(t, ss, "victim-sync.contact@example.com", "victim-sync@example.com")
	insertLookupUser(t, ss, "victim-sync@example.com", "attacker-sync")
	victim, err := userService.GetByEmail(ctx, &user.GetUserByEmailQuery{Email: "victim-sync.contact@example.com"})
	require.NoError(t, err)
	attacker, err := userService.GetByLogin(ctx, &user.GetUserByLoginQuery{LoginOrEmail: "attacker-sync"})
	require.NoError(t, err)

	syncer := &UserSync{
		userService: userService,
		tracer:      tracing.InitializeTracerForTest(),
	}

	shared := "victim-sync@example.com"
	// Auth proxy and an external provider that copies organization roles look the
	// account up by email before login. The match must not be the attacker who
	// stored the victim's login in the email column.
	t.Run("email and login", func(t *testing.T) {
		provider.UsingFlags(t, defaultFeatureFlags)
		matched, err := syncer.lookupByOneOf(ctx, login.UserLookupParams{
			Email: &shared,
			Login: &shared,
		})
		require.NoError(t, err)
		require.Equal(t, victim.ID, matched.ID)
		require.NotEqual(t, attacker.ID, matched.ID)
	})

	t.Run("email only", func(t *testing.T) {
		provider.UsingFlags(t, defaultFeatureFlags)
		emailOnly, err := syncer.lookupByOneOf(ctx, login.UserLookupParams{Email: &shared})
		if err != nil {
			require.ErrorIs(t, err, user.ErrUserNotFound)
			return
		}
		require.NotEqual(t, attacker.ID, emailOnly.ID)
	})
}

func insertLookupUser(t *testing.T, ss *sqlstore.SQLStore, email, login string) {
	t.Helper()

	err := ss.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		rawSQL := fmt.Sprintf(
			"INSERT INTO %s (email, login, org_id, version, is_admin, is_service_account, created, updated) VALUES (?,?,?,0,%s,%s,?,?)",
			ss.Quote("user"),
			ss.GetDialect().BooleanStr(false),
			ss.GetDialect().BooleanStr(false),
		)
		now := time.Now()
		_, execErr := sess.Exec(rawSQL, email, login, int64(1), now, now)
		return execErr
	})
	require.NoError(t, err)
}
