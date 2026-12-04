package quotaimpl

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gchaincl/sqlhooks"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/middleware"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/correlations"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrations"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/sqlite"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/util/xorm/core"
	"github.com/grafana/grafana/pkg/web"
)

// quotaCountGate stalls every quota usage read (SELECT COUNT) until each
// concurrent caller has issued that same read. Releasing them together forces
// every check — including a second unlocked read added between the check and
// the insert — to observe the pre-insert count. A reservation taken with a
// write lock before the read does not pile up N counts, so the wait expires
// and those callers serialize.
type quotaCountGate struct {
	mu      sync.Mutex
	armed   bool
	parties int
	wait    time.Duration
	groups  map[string]*countGroup
}

type countGroup struct {
	release chan struct{}
	once    sync.Once
	waiting int
}

var quotaGate = &quotaCountGate{wait: 3 * time.Second}

func init() {
	sql.Register("sqlite3WithHooks", sqlhooks.Wrap(&sqlite.Driver{}, quotaGate))
	core.RegisterDriver("sqlite3WithHooks", sqliteHooksDriver{})
}

type sqliteHooksDriver struct{}

func (sqliteHooksDriver) Parse(driverName, dataSourceName string) (*core.Uri, error) {
	if i := strings.Index(dataSourceName, "?"); i >= 0 {
		dataSourceName = dataSourceName[:i]
	}
	return &core.Uri{DbType: core.SQLITE, DbName: dataSourceName}, nil
}

func (g *quotaCountGate) arm(parties int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.armed = true
	g.parties = parties
	g.groups = map[string]*countGroup{}
}

func (g *quotaCountGate) disarm() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.armed = false
	for _, grp := range g.groups {
		grp.once.Do(func() { close(grp.release) })
	}
	g.groups = nil
}

func (g *quotaCountGate) Before(ctx context.Context, query string, _ ...any) (context.Context, error) {
	if g.gateQuery(query) {
		g.barrier(query)
	}
	return ctx, nil
}

func (g *quotaCountGate) After(ctx context.Context, query string, _ ...any) (context.Context, error) {
	// Hold the result until every caller has finished this read. Inserts happen
	// only after After returns, so none of them are visible to the other reads.
	if g.gateQuery(query) {
		g.barrier(query)
	}
	return ctx, nil
}

func (g *quotaCountGate) barrier(query string) {
	key := strings.Join(strings.Fields(strings.ToLower(query)), " ")

	g.mu.Lock()
	if g.groups == nil {
		g.mu.Unlock()
		return
	}
	grp := g.groups[key]
	if grp == nil {
		grp = &countGroup{release: make(chan struct{})}
		g.groups[key] = grp
	}
	grp.waiting++
	n := grp.waiting
	need := g.parties
	ch := grp.release
	if n >= need {
		delete(g.groups, key)
	}
	g.mu.Unlock()

	if n >= need {
		grp.once.Do(func() { close(ch) })
	}

	timer := time.NewTimer(g.wait)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		g.mu.Lock()
		if g.groups[key] == grp {
			delete(g.groups, key)
		}
		g.mu.Unlock()
		grp.once.Do(func() { close(ch) })
	}
}

func (g *quotaCountGate) OnError(ctx context.Context, err error, _ string, _ ...any) error {
	if errors.Is(err, driver.ErrSkip) {
		return nil
	}
	return err
}

func (g *quotaCountGate) gateQuery(query string) bool {
	g.mu.Lock()
	armed := g.armed
	g.mu.Unlock()
	if !armed {
		return false
	}
	return strings.Contains(strings.ToLower(query), "count(")
}

var errQuotaDenied = errors.New("quota reached")

const raceParties = 8

// TestIntegrationQuotaCheckThenCreateRace drives the create paths that consult
// quota and then insert the row in another database session. Usage starts one
// below a finite limit. The stored count must not pass that limit.
func TestIntegrationQuotaCheckThenCreateRace(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newQuotaRaceEnv(t)

	t.Run("datasources", func(t *testing.T) {
		env.proveAndRace(t, 1, func() int64 {
			return env.count(t, "SELECT COUNT(*) AS count FROM data_source")
		}, func(i int) error {
			if err := env.middlewareAllows(datasources.QuotaTargetSrv, env.admin.OrgID, env.admin.ID); err != nil {
				return err
			}
			_, err := env.ds.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
				OrgID: env.admin.OrgID,
				Name:  fmt.Sprintf("race-ds-%d", i),
				Type:  datasources.DS_TESTDATA,
			})
			return err
		}, func() {
			env.exec(t, "DELETE FROM data_source")
		})
	})

	t.Run("org users", func(t *testing.T) {
		members := func() int64 {
			return env.count(t, "SELECT COUNT(*) AS count FROM org_user WHERE org_id=?", env.admin.OrgID)
		}
		env.proveAndRace(t, 2, members, func(i int) error {
			if err := env.middlewareAllows(quota.TargetSrv(user.QuotaTargetSrv), env.admin.OrgID, env.admin.ID); err != nil {
				return err
			}
			if err := env.middlewareAllows(quota.TargetSrv(org.QuotaTargetSrv), env.admin.OrgID, env.admin.ID); err != nil {
				return err
			}
			created, err := env.users.Create(context.Background(), &user.CreateUserCommand{
				Login:        fmt.Sprintf("race-member-%d", i),
				Email:        fmt.Sprintf("race-member-%d@example.com", i),
				SkipOrgSetup: true,
			})
			if err != nil {
				return err
			}
			return env.orgs.AddOrgUser(context.Background(), &org.AddOrgUserCommand{
				OrgID:  env.admin.OrgID,
				UserID: created.ID,
				Role:   org.RoleViewer,
			})
		}, func() {
			env.exec(t, "DELETE FROM org_user WHERE org_id=? AND user_id<>?", env.admin.OrgID, env.admin.ID)
			env.exec(t, "DELETE FROM "+env.store.GetDialect().Quote("user")+" WHERE id<>?", env.admin.ID)
		})
	})

	t.Run("orgs", func(t *testing.T) {
		env.proveAndRace(t, 2, func() int64 {
			return env.count(t, "SELECT COUNT(*) AS count FROM org")
		}, func(i int) error {
			if err := env.middlewareAllows(quota.TargetSrv(org.QuotaTargetSrv), env.admin.OrgID, env.admin.ID); err != nil {
				return err
			}
			_, err := env.orgs.CreateWithMember(context.Background(), &org.CreateOrgCommand{
				Name:   fmt.Sprintf("race-org-%d", i),
				UserID: env.admin.ID,
			})
			return err
		}, func() {
			env.exec(t, "DELETE FROM org_user WHERE org_id<>?", env.admin.OrgID)
			env.exec(t, "DELETE FROM org WHERE id<>?", env.admin.OrgID)
		})
	})

	t.Run("sessions", func(t *testing.T) {
		env.proveAndRace(t, 1, func() int64 {
			return env.count(t, "SELECT COUNT(*) AS count FROM user_auth_token WHERE revoked_at=0")
		}, func(i int) error {
			if err := env.middlewareAllows(auth.QuotaTargetSrv, env.admin.OrgID, env.admin.ID); err != nil {
				return err
			}
			_, err := env.sessions.CreateToken(context.Background(), &auth.CreateTokenCommand{
				User:      &user.User{ID: env.admin.ID},
				ClientIP:  net.IPv4(127, 0, 0, 1),
				UserAgent: "quota-race",
			})
			return err
		}, func() {
			env.exec(t, "DELETE FROM user_auth_token")
		})
	})

	t.Run("correlations", func(t *testing.T) {
		ds, err := env.ds.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
			OrgID: env.admin.OrgID,
			Name:  "correlation-source",
			Type:  datasources.DS_TESTDATA,
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			env.exec(t, "DELETE FROM correlation")
			env.exec(t, "DELETE FROM data_source WHERE id=?", ds.ID)
		})

		env.proveAndRace(t, 1, func() int64 {
			return env.count(t, "SELECT COUNT(*) AS count FROM correlation")
		}, func(i int) error {
			_, err := env.correlations.CreateCorrelation(context.Background(), correlations.CreateCorrelationCommand{
				SourceUID: ds.UID,
				OrgId:     env.admin.OrgID,
				Label:     fmt.Sprintf("race-correlation-%d", i),
				Type:      correlations.CorrelationType("external"),
				Config:    correlations.CorrelationConfig{Field: "message"},
			})
			return err
		}, func() {
			env.exec(t, "DELETE FROM correlation")
		})
	})
}

// proveAndRace checks that a single caller is stopped once usage reaches the
// limit, then that callers who all passed the check while usage was still one
// below the limit cannot all commit.
func (e *quotaRaceEnv) proveAndRace(t *testing.T, limit int64, count func() int64, create func(i int) error, reset func()) {
	t.Helper()
	quotaGate.disarm()
	// The race is expected to leave rows behind. Drop them before the next
	// resource, whose quota check counts the same tables.
	t.Cleanup(func() {
		quotaGate.disarm()
		reset()
	})

	before := count()
	require.Equal(t, limit-1, before, "usage must start one below the limit")

	require.NoError(t, create(0))
	require.Equal(t, limit, count())
	require.Error(t, create(1))
	require.Equal(t, limit, count(), "a rejected create must not insert a row")

	reset()
	require.Equal(t, limit-1, count())

	succeeded := e.race(t, create)
	after := count()
	if after > limit {
		t.Fatalf("quota limit %d exceeded after %d concurrent creates (%d succeeded): stored count is %d", limit, raceParties, succeeded, after)
	}
}

func (e *quotaRaceEnv) race(t *testing.T, create func(i int) error) int {
	t.Helper()
	quotaGate.arm(raceParties)
	defer quotaGate.disarm()

	var wg sync.WaitGroup
	var mu sync.Mutex
	succeeded := 0
	start := make(chan struct{})
	wg.Add(raceParties)
	for i := 0; i < raceParties; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			if err := create(i + 100); err == nil {
				mu.Lock()
				succeeded++
				mu.Unlock()
			}
		}(i)
	}
	close(start)
	wg.Wait()
	return succeeded
}

func (e *quotaRaceEnv) middlewareAllows(target quota.TargetSrv, orgID, userID int64) error {
	handler := middleware.Quota(e.quota)(string(target)).(func(*contextmodel.ReqContext))
	reqCtx := e.reqCtx(orgID, userID)
	handler(reqCtx)
	if reqCtx.Resp.Status() == http.StatusForbidden || reqCtx.Resp.Status() == http.StatusInternalServerError {
		return errQuotaDenied
	}
	return nil
}

func (e *quotaRaceEnv) reqCtx(orgID, userID int64) *contextmodel.ReqContext {
	req := httptest.NewRequest(http.MethodPost, "/api/quota-race", nil)
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodPost, httptest.NewRecorder()),
		},
		SignedInUser: &user.SignedInUser{UserID: userID, OrgID: orgID},
		IsSignedIn:   true,
		Logger:       log.New("quota-race"),
	}
}

type quotaRaceEnv struct {
	store        *sqlstore.SQLStore
	quota        quota.Service
	orgs         org.Service
	users        user.Service
	ds           *dsservice.Service
	sessions     *authimpl.UserAuthTokenService
	correlations *correlations.CorrelationsService
	admin        *user.User
}

func newQuotaRaceEnv(t *testing.T) *quotaRaceEnv {
	t.Helper()
	quotaGate.disarm()

	dbPath := filepath.Join(t.TempDir(), "quota-race.db")
	cfg := setting.NewCfg()
	cfg.DataPath = filepath.Dir(dbPath)
	cfg.AdminUser = "quota-race-admin"
	cfg.AdminEmail = "quota-race-admin@example.com"
	// Match the lifetimes a loaded configuration uses so a new session token
	// is included in the quota count.
	cfg.LoginMaxLifetime = 30 * 24 * time.Hour
	cfg.LoginMaxInactiveLifetime = 7 * 24 * time.Hour
	// NewCfg leaves auto-assign off, so the bootstrap admin would land in a
	// personal org and a second "Main Org." would be created afterwards.
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.Quota = setting.QuotaSettings{
		Enabled: true,
		Org: setting.OrgQuota{
			User:       2,
			DataSource: 1,
			Dashboard:  -1,
			ApiKey:     -1,
			AlertRule:  -1,
		},
		User: setting.UserQuota{Org: -1},
		Global: setting.GlobalQuota{
			Org:          2,
			User:         -1,
			DataSource:   -1,
			Dashboard:    -1,
			ApiKey:       -1,
			Session:      1,
			AlertRule:    -1,
			File:         -1,
			Correlations: 1,
		},
	}

	dbSec, err := cfg.Raw.NewSection("database")
	require.NoError(t, err)
	_, err = dbSec.NewKey("type", "sqlite3WithHooks")
	require.NoError(t, err)
	_, err = dbSec.NewKey("connection_string", "file:"+dbPath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_time_format=sqlite")
	require.NoError(t, err)
	_, err = dbSec.NewKey("path", dbPath)
	require.NoError(t, err)
	_, err = dbSec.NewKey("migration_locking", "false")
	require.NoError(t, err)

	features := featuremgmt.WithFeatures()
	tracer := tracing.InitializeTracerForTest()
	store, err := sqlstore.ProvideService(cfg, features, migrations.ProvideOSSMigrations(features), bus.ProvideBus(tracer), tracer)
	require.NoError(t, err)
	t.Cleanup(func() {
		quotaGate.disarm()
		_ = store.GetEngine().Close()
	})

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := ProvideService(context.Background(), legacysql.NewDatabaseProvider(store), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(store), orgService, cfg, nil, nil, tracer,
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(store, secretsService, log.New("quota-race"))
	dsService, err := dsservice.ProvideService(
		store, secretsService, secretsStore, cfg, features, acmock.New(), acmock.NewMockedPermissionsService(),
		quotaService, &pluginstore.FakePluginStore{}, nil, nil, dsservice.ProvideDataSourceRetriever(store, features),
	)
	require.NoError(t, err)

	sessions, err := authimpl.ProvideUserAuthTokenService(
		context.Background(), legacysql.NewDatabaseProvider(store), nil, quotaService,
		fakes.NewFakeSecretsService(), cfgProvider, tracer, features,
	)
	require.NoError(t, err)

	corr, err := correlations.ProvideLegacyService(store, routing.NewRouteRegister(), dsService, acmock.New(), quotaService)
	require.NoError(t, err)
	corrLimits := &quota.Map{}
	tag, err := quota.NewTag(correlations.QuotaTargetSrv, correlations.QuotaTarget, quota.GlobalScope)
	require.NoError(t, err)
	corrLimits.Set(tag, cfg.Quota.Global.Correlations)
	require.NoError(t, quotaService.RegisterQuotaReporter(&quota.NewUsageReporter{
		TargetSrv:     correlations.QuotaTargetSrv,
		DefaultLimits: corrLimits,
		Reporter:      corr.Usage,
	}))

	admin, err := userService.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: cfg.AdminUser})
	require.NoError(t, err)
	mainOrg, err := orgService.GetByName(context.Background(), &org.GetOrgByNameQuery{Name: orgimpl.MainOrgName})
	require.NoError(t, err)
	admin.OrgID = mainOrg.ID

	return &quotaRaceEnv{
		store:        store,
		quota:        quotaService,
		orgs:         orgService,
		users:        userService,
		ds:           dsService,
		sessions:     sessions,
		correlations: corr,
		admin:        admin,
	}
}

func (e *quotaRaceEnv) count(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	quotaGate.disarm()
	var row struct {
		Count int64
	}
	err := e.store.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.SQL(query, args...).Get(&row)
		return err
	})
	require.NoError(t, err)
	return row.Count
}

func (e *quotaRaceEnv) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	quotaGate.disarm()
	err := e.store.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.Exec(append([]any{query}, args...)...)
		return err
	})
	require.NoError(t, err)
}
