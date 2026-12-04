package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/correlations"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	dsprovisioning "github.com/grafana/grafana/pkg/services/provisioning/datasources"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// securePlaceholder is an obvious stand-in for a datasource credential.
// Tests assert that a rejected create does not persist it.
const securePlaceholder = "placeholder"

func TestIntegrationAddDataSourceEnforcesOrgQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, 1, -1)

	_, err := env.service.AddDataSource(ctx, addCmd(1, "within-org-quota", nil))
	require.NoError(t, err)

	before := env.countDatasources(t)
	beforeSecrets := env.countSecrets(t)
	_, err = env.service.AddDataSource(ctx, addCmd(1, "over-org-quota", map[string]string{"password": securePlaceholder}))
	requireQuotaError(t, err)
	require.Equal(t, before, env.countDatasources(t), "rejected create must not insert a datasource")
	require.Equal(t, beforeSecrets, env.countSecrets(t), "rejected create must not store datasource credentials")
	_, err = env.service.GetDataSource(ctx, &datasources.GetDataSourceQuery{OrgID: 1, Name: "over-org-quota"})
	require.ErrorIs(t, err, datasources.ErrDataSourceNotFound)
}

func TestIntegrationAddDataSourceEnforcesOrgQuotaZero(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, 0, -1)

	_, err := env.service.AddDataSource(ctx, addCmd(1, "none-allowed", map[string]string{"password": securePlaceholder}))
	requireQuotaError(t, err)
	require.Zero(t, env.countDatasources(t))
	require.Zero(t, env.countSecrets(t))
}

func TestIntegrationAddDataSourceEnforcesGlobalQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, -1, 1)

	_, err := env.service.AddDataSource(ctx, addCmd(1, "within-global-quota", nil))
	require.NoError(t, err)

	before := env.countDatasources(t)
	beforeSecrets := env.countSecrets(t)
	_, err = env.service.AddDataSource(ctx, addCmd(2, "over-global-quota", map[string]string{"password": securePlaceholder}))
	requireQuotaError(t, err)
	require.Equal(t, before, env.countDatasources(t))
	require.Equal(t, beforeSecrets, env.countSecrets(t))
}

func TestIntegrationAddDataSourceEnforcesGlobalQuotaZero(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, -1, 0)

	_, err := env.service.AddDataSource(ctx, addCmd(1, "global-none", map[string]string{"password": securePlaceholder}))
	requireQuotaError(t, err)
	require.Zero(t, env.countDatasources(t))
	require.Zero(t, env.countSecrets(t))
}

func TestIntegrationAddDataSourceOrgQuotaDoesNotBlockAnotherOrg(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, 1, -1)

	_, err := env.service.AddDataSource(ctx, addCmd(1, "org-one", nil))
	require.NoError(t, err)
	_, err = env.service.AddDataSource(ctx, addCmd(1, "org-one-again", nil))
	requireQuotaError(t, err)

	_, err = env.service.AddDataSource(ctx, addCmd(2, "org-two", nil))
	require.NoError(t, err)
	_, err = env.service.AddDataSource(ctx, addCmd(2, "org-two-again", nil))
	requireQuotaError(t, err)
}

func TestIntegrationAddDataSourceEnforcesCustomOrgQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, 10, -1)
	err := env.quota.Update(ctx, &quota.UpdateQuotaCmd{
		Target: string(datasources.QuotaTarget),
		Limit:  1,
		OrgID:  1,
	})
	require.NoError(t, err)

	_, err = env.service.AddDataSource(ctx, addCmd(1, "custom-within", nil))
	require.NoError(t, err)
	before := env.countDatasources(t)
	_, err = env.service.AddDataSource(ctx, addCmd(1, "custom-over", map[string]string{"password": securePlaceholder}))
	requireQuotaError(t, err)
	require.Equal(t, before, env.countDatasources(t))
	require.Equal(t, before, env.countSecrets(t))
}

func TestIntegrationAddDataSourceQuotaDisabledDoesNotEnforceConfiguredNumbers(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, 1, 1)
	env.cfg.Quota.Enabled = false
	// The quota service reads the enabled flag when it is constructed.
	disabled := newQuotaEnvWithCfg(t, env.cfg)

	_, err := disabled.service.AddDataSource(ctx, addCmd(1, "first", nil))
	require.NoError(t, err)
	_, err = disabled.service.AddDataSource(ctx, addCmd(1, "second", nil))
	require.NoError(t, err)
	require.Equal(t, 2, disabled.countDatasources(t))
}

func TestIntegrationAddDataSourceQuotaIsAtomicWithInsert(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// A check that reads the row count and inserts in separate steps lets
	// overlapping creates all observe an empty table. Repeat the race so a
	// fix still fails unless the read and the insert are serialized.
	const (
		limit    = 1
		attempts = 8
		rounds   = 5
	)
	ctx := context.Background()
	env := newQuotaEnv(t, limit, -1)

	for round := 0; round < rounds; round++ {
		env.deleteDatasourcesAndSecrets(t)
		successes, errs := env.parallelAdds(ctx, attempts, 1, "round")
		rows := env.countDatasources(t)
		require.LessOrEqualf(t, successes, limit, "round %d stored %d datasources", round, rows)
		require.Equal(t, successes, rows, "round %d persisted a datasource whose create returned an error", round)
		require.Equal(t, limit, successes, "round %d should fill the quota exactly", round)
		for _, err := range errs {
			if isDatabaseLock(err) {
				t.Fatalf("round %d hit a database lock instead of a quota rejection: %v", round, err)
			}
			requireQuotaError(t, err)
		}
	}
}

func TestIntegrationProvisioningAddDataSourceEnforcesQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	env := newQuotaEnv(t, 1, -1)
	_, err := env.service.AddDataSource(ctx, addCmd(1, "already-there", nil))
	require.NoError(t, err)

	dir := t.TempDir()
	body := []byte("apiVersion: 1\ndatasources:\n  - name: provisioned-over-quota\n    type: grafana-testdata-datasource\n    access: proxy\n    orgId: 1\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "datasources.yaml"), body, 0o600))

	before := env.countDatasources(t)
	err = dsprovisioning.Provision(ctx, dir, env.service, nopCorrelations{}, &orgtest.FakeOrgService{
		ExpectedOrg: &org.Org{ID: 1, Name: "Main"},
	})
	requireQuotaError(t, err)
	require.Equal(t, before, env.countDatasources(t))
	_, err = env.service.GetDataSource(ctx, &datasources.GetDataSourceQuery{OrgID: 1, Name: "provisioned-over-quota"})
	require.ErrorIs(t, err, datasources.ErrDataSourceNotFound)
}

type nopCorrelations struct{}

func (nopCorrelations) DeleteCorrelationsBySourceUID(context.Context, correlations.DeleteCorrelationsBySourceUIDCommand) error {
	return nil
}

func (nopCorrelations) CreateCorrelation(context.Context, correlations.CreateCorrelationCommand) (correlations.Correlation, error) {
	return correlations.Correlation{}, nil
}

type quotaEnv struct {
	t       *testing.T
	cfg     *setting.Cfg
	store   db.DB
	service *Service
	quota   quota.Service
}

func newQuotaEnv(t *testing.T, orgLimit, globalLimit int64) *quotaEnv {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.Quota = setting.QuotaSettings{
		Enabled: true,
		Org: setting.OrgQuota{
			User:       -1,
			DataSource: orgLimit,
			Dashboard:  -1,
			ApiKey:     -1,
			AlertRule:  -1,
		},
		User: setting.UserQuota{Org: -1},
		Global: setting.GlobalQuota{
			Org:          -1,
			User:         -1,
			DataSource:   globalLimit,
			Dashboard:    -1,
			ApiKey:       -1,
			Session:      -1,
			AlertRule:    -1,
			File:         -1,
			Correlations: -1,
		},
	}
	return newQuotaEnvWithCfg(t, cfg)
}

func newQuotaEnvWithCfg(t *testing.T, cfg *setting.Cfg) *quotaEnv {
	t.Helper()
	if cfg.Raw == nil {
		cfg.Raw = ini.Empty()
	}
	sqlStore := db.NewTestStore(t)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), cfgProvider)
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test.quota"))
	features := featuremgmt.WithFeatures()
	dsService, err := ProvideService(
		sqlStore,
		secretsService,
		secretsStore,
		cfg,
		features,
		actest.FakeAccessControl{},
		nil,
		quotaService,
		&pluginstore.FakePluginStore{},
		nil,
		nil,
		ProvideDataSourceRetriever(sqlStore, features),
	)
	require.NoError(t, err)
	return &quotaEnv{t: t, cfg: cfg, store: sqlStore, service: dsService, quota: quotaService}
}

func addCmd(orgID int64, name string, secure map[string]string) *datasources.AddDataSourceCommand {
	return &datasources.AddDataSourceCommand{
		OrgID:          orgID,
		Name:           name,
		Type:           "grafana-testdata-datasource",
		Access:         datasources.DS_ACCESS_PROXY,
		SecureJsonData: secure,
	}
}

func (e *quotaEnv) countDatasources(t *testing.T) int {
	t.Helper()
	var row struct {
		Count int64
	}
	err := e.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL("SELECT COUNT(*) AS count FROM data_source").Get(&row)
		return err
	})
	require.NoError(t, err)
	return int(row.Count)
}

func (e *quotaEnv) countSecrets(t *testing.T) int {
	t.Helper()
	var row struct {
		Count int64
	}
	err := e.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL("SELECT COUNT(*) AS count FROM secrets").Get(&row)
		return err
	})
	require.NoError(t, err)
	return int(row.Count)
}

func (e *quotaEnv) deleteDatasourcesAndSecrets(t *testing.T) {
	t.Helper()
	err := e.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		if _, err := sess.Exec("DELETE FROM data_source"); err != nil {
			return err
		}
		_, err := sess.Exec("DELETE FROM secrets")
		return err
	})
	require.NoError(t, err)
}

func (e *quotaEnv) parallelAdds(ctx context.Context, attempts int, orgID int64, prefix string) (int, []error) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	var errs []error
	wg.Add(attempts)
	for i := 0; i < attempts; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := e.service.AddDataSource(ctx, addCmd(orgID, prefix+"-"+itoa(i), nil))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
				return
			}
			errs = append(errs, err)
		}(i)
	}
	close(start)
	wg.Wait()
	return successes, errs
}

func requireQuotaError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "quota")
}

func isDatabaseLock(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") || strings.Contains(msg, "sqlite_busy")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
