package statscollector

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana/pkg/api/pluginproxy"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	usservice "github.com/grafana/grafana/pkg/infra/usagestats/service"
	"github.com/grafana/grafana/pkg/infra/usagestats/validator"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/sandbox"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/stats"
	"github.com/grafana/grafana/pkg/services/stats/statstest"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Bodies match POST /api/datasources. API version is omitted so datasource
// admission does not run. The loopback URL is unused: the panic happens while
// building the HTTP client, before any request is sent.
const sigV4AzureCreateBody = `{
	"name": "azure-prom-sigv4",
	"type": "grafana-azureprometheus-datasource",
	"access": "proxy",
	"url": "http://127.0.0.1:9",
	"uid": "azuresigv4",
	"jsonData": {"sigV4Auth": true}
}`

const sigV4UnknownCreateBody = `{
	"name": "unmapped-sigv4",
	"type": "not-a-sigv4-datasource",
	"access": "proxy",
	"url": "http://127.0.0.1:9",
	"uid": "unmapsigv4",
	"jsonData": {"sigV4Auth": true}
}`

const sigV4AzureUpdateFromBody = `{
	"name": "azure-prom-later",
	"type": "grafana-azureprometheus-datasource",
	"access": "proxy",
	"url": "http://127.0.0.1:9",
	"uid": "azurelater",
	"jsonData": {"sigV4Auth": false}
}`

type sigV4Env struct {
	cfg      *setting.Cfg
	ds       *dsservice.Service
	usage    *usservice.UsageStats
	provider httpclient.Provider
}

func newSigV4Env(t *testing.T, sigV4Enabled bool) *sigV4Env {
	t.Helper()

	sqlStore, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg.SigV4AuthEnabled = sigV4Enabled
	cfg.ReportingEnabled = true

	pluginStore := &pluginstore.FakePluginStore{
		PluginList: []pluginstore.Plugin{
			{JSONData: plugins.JSONData{ID: datasources.DS_PROMETHEUS, Type: plugins.TypeDataSource}},
			{JSONData: plugins.JSONData{ID: datasources.DS_AZURE_PROMETHEUS, Type: plugins.TypeDataSource}},
		},
	}
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test.sigv4"))
	features := featuremgmt.WithManager()
	// Empty admission handlers: a save with no apiVersion must not consult the plugin.
	pluginClient := &pluginfakes.FakePluginClient{
		ValidateAdmissionFunc: func(context.Context, *backend.AdmissionRequest) (*backend.ValidationResponse, error) {
			t.Fatal("ValidateAdmission ran for a datasource saved without apiVersion")
			return nil, nil
		},
		MutateAdmissionFunc: func(context.Context, *backend.AdmissionRequest) (*backend.MutationResponse, error) {
			t.Fatal("MutateAdmission ran for a datasource saved without apiVersion")
			return nil, nil
		},
	}
	ds, err := dsservice.ProvideService(
		sqlStore,
		secretsService,
		secretsStore,
		cfg,
		features,
		acmock.New(),
		acmock.NewMockedPermissionsService(),
		quotatest.New(false, nil),
		pluginStore,
		pluginClient,
		nil,
		dsservice.ProvideDataSourceRetriever(sqlStore, features),
	)
	require.NoError(t, err)

	usage, err := usservice.ProvideService(
		cfg,
		kvstore.ProvideService(sqlStore),
		routing.NewRouteRegister(),
		tracing.InitializeTracerForTest(),
		acimpl.ProvideAccessControl(features),
		supportbundlestest.NewFakeBundleService(),
	)
	require.NoError(t, err)

	statsService := statstest.NewFakeService()
	statsService.ExpectedSystemStats = &stats.SystemStats{}
	statsService.ExpectedDataSourceStats = []*stats.DataSourceStats{}
	statsService.ExpectedDataSourcesAccessStats = []*stats.DataSourceAccessStats{}
	statsService.ExpectedNotifierUsageStats = []*stats.NotifierUsageStats{}

	ProvideService(
		usage,
		&validator.FakeUsageStatsValidator{},
		statsService,
		cfg,
		sqlStore,
		&mockSocial{},
		pluginStore,
		features,
		ds,
		httpclient.NewProvider(),
		sandbox.ProvideService(cfg),
		&mockAdvisor{},
	)

	return &sigV4Env{
		cfg:      cfg,
		ds:       ds,
		usage:    usage,
		provider: httpclient.NewProvider(),
	}
}

func (e *sigV4Env) addFromJSON(t *testing.T, body string) *datasources.DataSource {
	t.Helper()
	var cmd datasources.AddDataSourceCommand
	require.NoError(t, json.Unmarshal([]byte(body), &cmd))
	require.Empty(t, cmd.APIVersion)
	// The HTTP handler overwrites org and user from the signed-in organization admin.
	cmd.OrgID = 1
	cmd.UserID = 1
	created, err := e.ds.AddDataSource(context.Background(), &cmd)
	require.NoError(t, err)
	return created
}

func (e *sigV4Env) reload(t *testing.T, uid string) *datasources.DataSource {
	t.Helper()
	stored, err := e.ds.GetDataSource(context.Background(), &datasources.GetDataSourceQuery{
		OrgID: 1,
		UID:   uid,
	})
	require.NoError(t, err)
	return stored
}

func requireSigV4TransportError(t *testing.T, dsSvc *dsservice.Service, provider httpclient.Provider, stored *datasources.DataSource) {
	t.Helper()
	require.True(t, stored.JsonData.Get("sigV4Auth").MustBool(), "stored jsonData.sigV4Auth")
	var err error
	require.NotPanics(t, func() {
		_, err = dsSvc.GetHTTPTransport(context.Background(), stored, provider)
	})
	require.Error(t, err)
}

// TestIntegrationSigV4UnmappedDatasourceDoesNotCrashUsageStats stores the
// datasource the usage-statistics collector later loads and requires every
// caller of the SigV4 service-name lookup to fail with an error.
//
// The test fails while awsServiceNamespace panics for types it does not map.
// GetUsageReport runs that lookup on an errgroup goroutine with no recover, so
// that subtest terminates the process until the panic is gone.
func TestIntegrationSigV4UnmappedDatasourceDoesNotCrashUsageStats(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newSigV4Env(t, true)
	created := env.addFromJSON(t, sigV4AzureCreateBody)
	require.Equal(t, datasources.DS_AZURE_PROMETHEUS, created.Type)
	require.Equal(t, "azuresigv4", created.UID)
	require.True(t, created.JsonData.Get("sigV4Auth").MustBool())

	plain := env.addFromJSON(t, sigV4AzureUpdateFromBody)
	require.False(t, plain.JsonData.Get("sigV4Auth").MustBool())
	updated, err := env.ds.UpdateDataSource(context.Background(), &datasources.UpdateDataSourceCommand{
		ID:       plain.ID,
		UID:      plain.UID,
		OrgID:    plain.OrgID,
		Name:     plain.Name,
		Type:     plain.Type,
		Access:   plain.Access,
		URL:      plain.URL,
		JsonData: simplejson.NewFromAny(map[string]any{"sigV4Auth": true}),
	})
	require.NoError(t, err)
	require.Equal(t, plain.UID, updated.UID)
	require.True(t, updated.JsonData.Get("sigV4Auth").MustBool())

	unknown := env.addFromJSON(t, sigV4UnknownCreateBody)
	require.Equal(t, "not-a-sigv4-datasource", unknown.Type)
	require.True(t, unknown.JsonData.Get("sigV4Auth").MustBool())

	// Background collection has no requester, so it sees every organization's rows.
	listed, err := env.ds.GetDataSourcesByType(context.Background(), &datasources.GetDataSourcesByTypeQuery{
		Type: datasources.DS_AZURE_PROMETHEUS,
	})
	require.NoError(t, err)
	require.Len(t, listed, 2)

	byUID := map[string]*datasources.DataSource{}
	for _, ds := range listed {
		byUID[ds.UID] = ds
		require.True(t, ds.JsonData.Get("sigV4Auth").MustBool())
	}
	require.Contains(t, byUID, created.UID)
	require.Contains(t, byUID, updated.UID)

	t.Run("http transport for the created azure datasource", func(t *testing.T) {
		requireSigV4TransportError(t, env.ds, env.provider, byUID[created.UID])
	})

	t.Run("http transport for the updated azure datasource", func(t *testing.T) {
		requireSigV4TransportError(t, env.ds, env.provider, byUID[updated.UID])
	})

	t.Run("http transport for another unmapped type", func(t *testing.T) {
		requireSigV4TransportError(t, env.ds, env.provider, env.reload(t, unknown.UID))
	})

	t.Run("datasource proxy loader uses the stored azure datasource", func(t *testing.T) {
		stored := byUID[created.UID]
		loader, err := pluginproxy.NewDataSourceLoader(stored, env.ds)
		require.NoError(t, err)
		var transportErr error
		require.NotPanics(t, func() {
			_, transportErr = loader.GetHTTPTransport(context.Background(), env.provider)
		})
		require.Error(t, transportErr)
		require.Equal(t, stored.Type, loader.PluginType())
		loaded, err := loader.DataSource(context.Background())
		require.NoError(t, err)
		require.Equal(t, stored.UID, loaded.Name)
	})

	t.Run("mapped prometheus sigv4 still resolves the aps namespace", func(t *testing.T) {
		var configured sdkhttpclient.Options
		provider := httpclient.NewProvider(sdkhttpclient.ProviderOptions{
			ConfigureTransport: func(opts sdkhttpclient.Options, _ *http.Transport) {
				configured = opts
			},
		})
		promBody := `{
			"name": "prom-sigv4",
			"type": "prometheus",
			"access": "proxy",
			"url": "http://127.0.0.1:9",
			"uid": "promsigv4",
			"jsonData": {"sigV4Auth": true}
		}`
		prom := env.addFromJSON(t, promBody)
		stored := env.reload(t, prom.UID)
		require.True(t, stored.JsonData.Get("sigV4Auth").MustBool())
		_, err := env.ds.GetHTTPTransport(context.Background(), stored, provider)
		require.NoError(t, err)
		require.NotNil(t, configured.SigV4)
		require.Equal(t, "aps", configured.SigV4.Service)
	})

	t.Run("usage report collector", func(t *testing.T) {
		// GetUsageReport is what the daily reporting job calls. The flavor
		// collector's errgroup goroutine has no recover, so a panic here exits
		// the process instead of failing the assertion below.
		report, err := env.usage.GetUsageReport(context.Background())
		require.NoError(t, err)
		errCount, ok := report.Metrics["stats.usagestats.debug.collect.error.count"].(uint64)
		require.True(t, ok)
		require.GreaterOrEqual(t, errCount, uint64(1))
	})
}

func TestIntegrationSigV4DisabledDoesNotUseUnmappedNamespace(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newSigV4Env(t, false)
	created := env.addFromJSON(t, sigV4AzureCreateBody)
	stored := env.reload(t, created.UID)
	require.True(t, stored.JsonData.Get("sigV4Auth").MustBool())

	var configured sdkhttpclient.Options
	provider := httpclient.NewProvider(sdkhttpclient.ProviderOptions{
		ConfigureTransport: func(opts sdkhttpclient.Options, _ *http.Transport) {
			configured = opts
		},
	})
	_, err := env.ds.GetHTTPTransport(context.Background(), stored, provider)
	require.NoError(t, err)
	require.Nil(t, configured.SigV4)

	report, err := env.usage.GetUsageReport(context.Background())
	require.NoError(t, err)
	errCount, ok := report.Metrics["stats.usagestats.debug.collect.error.count"].(uint64)
	require.True(t, ok)
	require.Zero(t, errCount)
}
