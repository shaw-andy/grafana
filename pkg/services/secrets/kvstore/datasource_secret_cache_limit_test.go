package kvstore_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/secrets/kvstore"
	"github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// Same contract as decryption_cache_limit_test.go. Datasource create and update
// are the entry points an organization administrator uses.
const (
	maxSecretPlaintextBytes  = 256 << 10
	maxDecryptedCacheEntries = 32
	decryptedSecretCacheTTL  = 2 * time.Second
)

func TestIntegrationDatasourceSecureJSON_SecondSaveDoesNotPinPlaintext(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	svc, store := newDatasourceService(t)

	created := addDatasource(t, svc, "prom-0", "placeholder-secret")
	updated := strings.Repeat("x", 1024)
	updateDatasource(t, svc, created, updated)

	time.Sleep(decryptedSecretCacheTTL + 500*time.Millisecond)
	innerEntries, _, outerItems := kvstore.RetainedPlaintext(store)
	require.Zero(t, innerEntries, "datasource update left plaintext in the decryption cache")
	require.Zero(t, outerItems, "datasource update left plaintext in the outer cache")
	require.False(t, kvstore.PlaintextCached(store, mustJSON(updated)))

	got, _, err := svc.DecryptedValue(ctx, created, "credential")
	require.NoError(t, err)
	require.Equal(t, updated, got)
}

func TestIntegrationDatasourceSecureJSON_ManyDatasourcesStayWithinCacheBound(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	svc, store := newDatasourceService(t)
	const n = maxDecryptedCacheEntries + 8
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("prom-%d", i)
		ds := addDatasource(t, svc, name, "placeholder-v1")
		updateDatasource(t, svc, ds, fmt.Sprintf("placeholder-v2-%d", i))
	}

	innerEntries, innerBytes, outerItems := kvstore.RetainedPlaintext(store)
	require.LessOrEqualf(t, innerEntries, maxDecryptedCacheEntries,
		"decryption cache retained %d datasource secrets", innerEntries)
	require.LessOrEqualf(t, outerItems, maxDecryptedCacheEntries,
		"outer cache retained %d datasource secrets", outerItems)
	require.LessOrEqualf(t, innerBytes, maxDecryptedCacheEntries*maxSecretPlaintextBytes,
		"decryption cache retained %d plaintext bytes", innerBytes)
}

func TestIntegrationDatasourceSecureJSON_OversizedFieldIsRejectedBeforeItIsCached(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	svc, store := newDatasourceService(t)
	created := addDatasource(t, svc, "prom-oversize", "placeholder-secret")

	oversized := strings.Repeat("x", maxSecretPlaintextBytes+1)
	body := `{"name":"prom-oversize","type":"prometheus","access":"proxy","secureJsonData":{"credential":"` + oversized + `"}}`
	req := httptest.NewRequest(http.MethodPut, "/api/datasources/uid/"+created.UID, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	cmd := datasources.UpdateDataSourceCommand{}
	require.NoError(t, web.Bind(req, &cmd), "JSON bodies under the 100MiB bind limit are accepted")
	require.Greater(t, len(cmd.SecureJsonData["credential"]), maxSecretPlaintextBytes)

	cmd.ID = created.ID
	cmd.UID = created.UID
	cmd.OrgID = created.OrgID
	_, err := svc.UpdateDataSource(ctx, &cmd)
	cached, _ := jsonSecretCached(store, oversized)
	if err == nil || cached {
		t.Fatalf("oversized secureJsonData was saved or cached, err=%v cached=%v", err, cached)
	}

	got, _, readErr := svc.DecryptedValue(ctx, created, "credential")
	require.NoError(t, readErr)
	require.Equal(t, "placeholder-secret", got, "rejected update must keep the previous secure field")
	require.False(t, kvstore.PlaintextCached(store, oversized))
}

func TestIntegrationDatasourceSecureJSON_DeleteDropsCachedPlaintext(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	svc, store := newDatasourceService(t)
	const plaintext = "placeholder-to-delete"
	created := addDatasource(t, svc, "prom-delete", "placeholder-first")
	updateDatasource(t, svc, created, plaintext)

	require.NoError(t, svc.DeleteDataSource(ctx, &datasources.DeleteDataSourceCommand{
		UID:   created.UID,
		Name:  created.Name,
		OrgID: created.OrgID,
	}))
	cached, marshaled := jsonSecretCached(store, plaintext)
	require.False(t, cached, "deleted datasource secret must leave the cache")
	require.False(t, kvstore.PlaintextCached(store, marshaled))
}

func newDatasourceService(t *testing.T) (*dsservice.Service, kvstore.SecretsKVStore) {
	t.Helper()
	cfg := &setting.Cfg{}
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	secretsService := manager.SetupTestService(t, fakes.NewFakeSecretsStore())
	store, err := kvstore.ProvideService(sqlStore, secretsService)
	require.NoError(t, err)
	features := featuremgmt.WithFeatures()
	svc, err := dsservice.ProvideService(
		sqlStore,
		secretsService,
		store,
		cfg,
		features,
		actest.FakeAccessControl{},
		&actest.FakePermissionsService{},
		quotatest.New(false, nil),
		&pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{{
			JSONData: plugins.JSONData{ID: "prometheus", Type: plugins.TypeDataSource, Name: "Prometheus"},
		}}},
		&pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()),
		dsservice.ProvideDataSourceRetriever(sqlStore, features),
	)
	require.NoError(t, err)
	return svc, store
}

func addDatasource(t *testing.T, svc *dsservice.Service, name, credential string) *datasources.DataSource {
	t.Helper()
	ds, err := svc.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
		OrgID:  1,
		Name:   name,
		Type:   datasources.DS_PROMETHEUS,
		Access: datasources.DS_ACCESS_PROXY,
		SecureJsonData: map[string]string{
			"credential": credential,
		},
	})
	require.NoError(t, err)
	return ds
}

func updateDatasource(t *testing.T, svc *dsservice.Service, ds *datasources.DataSource, credential string) {
	t.Helper()
	_, err := svc.UpdateDataSource(context.Background(), &datasources.UpdateDataSourceCommand{
		ID:     ds.ID,
		UID:    ds.UID,
		OrgID:  ds.OrgID,
		Name:   ds.Name,
		Type:   ds.Type,
		Access: datasources.DS_ACCESS_PROXY,
		SecureJsonData: map[string]string{
			"credential": credential,
		},
	})
	require.NoError(t, err)
}

func mustJSON(credential string) string {
	return `{"credential":"` + credential + `"}`
}

func jsonSecretCached(store kvstore.SecretsKVStore, credential string) (bool, string) {
	marshaled := `{"credential":"` + credential + `"}`
	return kvstore.PlaintextCached(store, marshaled), marshaled
}
