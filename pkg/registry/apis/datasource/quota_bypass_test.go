package datasource

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	datasourceV0 "github.com/grafana/grafana/pkg/apis/datasource/v0alpha1"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// securePlaceholder is an obvious stand-in for a datasource credential.
const securePlaceholder = "placeholder"

func TestIntegrationLegacyStorageCreateEnforcesOrgQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newLegacyQuotaEnv(t, 1, -1)
	ctx := orgAdminContext()

	_, err := env.store.Create(ctx, datasourceObject("within", "within-quota", false), nil, &metav1.CreateOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, env.countDatasources(t))
	stored, err := env.service.GetDataSource(ctx, &datasources.GetDataSourceQuery{OrgID: 1, UID: "within"})
	require.NoError(t, err)
	require.Equal(t, int64(1), stored.OrgID)

	beforeSecrets := env.countSecrets(t)
	_, err = env.store.Create(ctx, datasourceObject("over", "over-quota", true), nil, &metav1.CreateOptions{})
	requireQuotaError(t, err)
	require.Equal(t, 1, env.countDatasources(t), "rejected create must not insert a datasource")
	require.Equal(t, beforeSecrets, env.countSecrets(t), "rejected create must not store datasource credentials")
	_, err = env.service.GetDataSource(ctx, &datasources.GetDataSourceQuery{OrgID: 1, UID: "over"})
	require.ErrorIs(t, err, datasources.ErrDataSourceNotFound)
}

func TestIntegrationLegacyStorageCreateEnforcesGlobalQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newLegacyQuotaEnv(t, -1, 1)
	ctx := orgAdminContext()

	_, err := env.store.Create(ctx, datasourceObject("globalok", "global-ok", false), nil, &metav1.CreateOptions{})
	require.NoError(t, err)

	before := env.countDatasources(t)
	beforeSecrets := env.countSecrets(t)
	_, err = env.store.Create(ctx, datasourceObject("globalover", "global-over", true), nil, &metav1.CreateOptions{})
	requireQuotaError(t, err)
	require.Equal(t, before, env.countDatasources(t))
	require.Equal(t, beforeSecrets, env.countSecrets(t))
}

func TestIntegrationLegacyStorageCreateQuotaIsAtomicWithInsert(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// Overlapping creates must not all observe a count below the limit.
	const (
		limit    = 1
		attempts = 8
		rounds   = 5
	)
	env := newLegacyQuotaEnv(t, limit, -1)
	ctx := orgAdminContext()

	for round := 0; round < rounds; round++ {
		env.deleteDatasourcesAndSecrets(t)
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
				name := "c" + itoa(round) + "n" + itoa(i)
				_, err := env.store.Create(ctx, datasourceObject(name, name, false), nil, &metav1.CreateOptions{})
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

		rows := env.countDatasources(t)
		require.LessOrEqualf(t, successes, limit, "round %d stored %d datasources", round, rows)
		require.Equal(t, successes, rows, "round %d persisted a datasource whose create returned an error", round)
		require.Equal(t, limit, successes, "round %d should fill the quota exactly", round)
		for _, err := range errs {
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "database is locked") || strings.Contains(msg, "sqlite_busy") {
				t.Fatalf("round %d hit a database lock instead of a quota rejection: %v", round, err)
			}
			requireQuotaError(t, err)
		}
	}
}

type legacyQuotaEnv struct {
	store   *legacyStorage
	service *dsservice.Service
	db      db.DB
}

func newLegacyQuotaEnv(t *testing.T, orgLimit, globalLimit int64) *legacyQuotaEnv {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.Quota = setting.QuotaSettings{
		Enabled: true,
		Org: setting.OrgQuota{
			User: -1, DataSource: orgLimit, Dashboard: -1, ApiKey: -1, AlertRule: -1,
		},
		User: setting.UserQuota{Org: -1},
		Global: setting.GlobalQuota{
			Org: -1, User: -1, DataSource: globalLimit, Dashboard: -1, ApiKey: -1,
			Session: -1, AlertRule: -1, File: -1, Correlations: -1,
		},
	}
	sqlStore := db.NewTestStore(t)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), cfgProvider)
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test.quota"))
	features := featuremgmt.WithFeatures()
	dsService, err := dsservice.ProvideService(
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
		dsservice.ProvideDataSourceRetriever(sqlStore, features),
	)
	require.NoError(t, err)

	provider := ProvideDefaultPluginConfigs(dsService, nil, nil, cfg).GetDatasourceProvider(plugins.JSONData{
		ID:   "grafana-testdata-datasource",
		Type: plugins.TypeDataSource,
	})
	return &legacyQuotaEnv{
		store:   &legacyStorage{datasources: provider},
		service: dsService,
		db:      sqlStore,
	}
}

func orgAdminContext() context.Context {
	return identity.WithRequester(context.Background(), &user.SignedInUser{
		UserID: 1,
		OrgID:  1,
		Login:  "org-admin",
	})
}

func datasourceObject(uid, title string, withSecure bool) runtime.Object {
	ds := &datasourceV0.DataSource{
		ObjectMeta: metav1.ObjectMeta{Name: uid, Namespace: "default"},
	}
	ds.Spec.SetTitle(title)
	if withSecure {
		ds.Secure = common.InlineSecureValues{
			"password": {Create: securePlaceholder},
		}
	}
	return ds
}

func (e *legacyQuotaEnv) countDatasources(t *testing.T) int {
	t.Helper()
	var row struct {
		Count int64
	}
	err := e.db.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL("SELECT COUNT(*) AS count FROM data_source").Get(&row)
		return err
	})
	require.NoError(t, err)
	return int(row.Count)
}

func (e *legacyQuotaEnv) countSecrets(t *testing.T) int {
	t.Helper()
	var row struct {
		Count int64
	}
	err := e.db.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL("SELECT COUNT(*) AS count FROM secrets").Get(&row)
		return err
	})
	require.NoError(t, err)
	return int(row.Count)
}

func (e *legacyQuotaEnv) deleteDatasourcesAndSecrets(t *testing.T) {
	t.Helper()
	err := e.db.WithDbSession(context.Background(), func(sess *db.Session) error {
		if _, err := sess.Exec("DELETE FROM data_source"); err != nil {
			return err
		}
		_, err := sess.Exec("DELETE FROM secrets")
		return err
	})
	require.NoError(t, err)
}

func requireQuotaError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "quota")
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
