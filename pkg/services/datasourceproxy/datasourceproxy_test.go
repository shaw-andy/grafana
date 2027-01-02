package datasourceproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/datasources/guardian"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

func TestDataProxy(t *testing.T) {
	t.Run("extractProxyPath", func(t *testing.T) {
		testCases := []struct {
			originalRawPath string
			exp             string
		}{
			{
				"/api/datasources/proxy/1",
				"",
			},
			{
				"/api/datasources/proxy/1/some/thing",
				"some/thing",
			},
			{
				"/api/datasources/proxy/54/api/services/afsd%2Fafsd/operations",
				"api/services/afsd%2Fafsd/operations",
			},
			{
				"/api/datasources/proxy/uid/26MI0wZ7k",
				"",
			},
			{
				"/api/datasources/proxy/uid/26MI0wZ7k/some/thing",
				"some/thing",
			},
			{
				"/api/datasources/proxy/uid/pUWo-no4k/search",
				"search",
			},
			{
				"/api/datasources/proxy/uid/pUWo_no4k/search",
				"search",
			},
			{
				"/api/datasources/proxy/uid/26MI0wZ7k/api/services/afsd%2Fafsd/operations",
				"api/services/afsd%2Fafsd/operations",
			},
			{
				"/api/datasources/proxy/uid/26MI0wZ7k/api/services/afsd%2Fafsd/operations/",
				"api/services/afsd%2Fafsd/operations/",
			},
		}
		for _, tc := range testCases {
			t.Run("Given raw path, should extract expected proxy path", func(t *testing.T) {
				assert.Equal(t, tc.exp, extractProxyPath(tc.originalRawPath))
			})
		}
	})
}

// Tests request to datasource proxy service
func TestDatasourceProxy_proxyDatasourceRequest(t *testing.T) {
	tcs := []struct {
		name  string
		dsURL string
	}{
		{
			name:  "Empty datasource URL will return a 400 HTTP status code",
			dsURL: "",
		},
		{
			name:  "Invalid datasource URL will return a 400 HTTP status code",
			dsURL: "://host/path",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			pluginID := datasources.DS_PROMETHEUS

			pluginStore := &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{
				{JSONData: plugins.JSONData{ID: pluginID}},
			}}

			p := DataSourceProxyService{
				DataSourceRequestValidator: &fakeDataSourceRequestValidator{},
				pluginStore:                pluginStore,
			}

			responseRecorder := httptest.NewRecorder()
			c := &contextmodel.ReqContext{
				Context: &web.Context{
					Req:  &http.Request{URL: &url.URL{}},
					Resp: web.NewResponseWriter("GET", responseRecorder),
				},
				Logger: log.NewNopLogger(),
			}

			p.proxyDatasourceRequest(c, &datasources.DataSource{
				Type: pluginID,
				URL:  tc.dsURL,
			})

			resp := responseRecorder.Result()
			body := resp.Body

			b, err := io.ReadAll(body)
			require.NoError(t, err)
			require.NoError(t, body.Close())

			jsonBody := make(map[string]string)
			err = json.Unmarshal(b, &jsonBody)
			require.NoError(t, err)

			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			require.Equal(t, fmt.Sprintf("Invalid data source URL: %q", tc.dsURL), jsonBody["message"])
		})
	}
}

func TestIntegrationDatasourceProxy_RenamedDataSourceMetrics(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(backend.Close)

	sqlStore := db.NewTestStore(t)
	cfg := &setting.Cfg{}
	features := featuremgmt.WithFeatures()
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test"))
	pluginStore := &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{{
		JSONData: plugins.JSONData{ID: "test", Type: plugins.TypeDataSource, Name: "test"},
	}}}
	dsService, err := datasourceservice.ProvideService(
		sqlStore, secretsService, secretsStore, cfg, features,
		actest.FakeAccessControl{}, &actest.FakePermissionsService{},
		quotatest.New(false, nil), pluginStore, &pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()),
		datasourceservice.ProvideDataSourceRetriever(sqlStore, features),
	)
	require.NoError(t, err)

	tracer := tracing.InitializeTracerForTest()
	cache := datasourceservice.ProvideCacheService(localcache.ProvideService(), sqlStore, guardian.ProvideGuardian())
	proxySvc := ProvideService(
		cache, &validations.OSSDataSourceRequestValidator{}, pluginStore, cfg,
		httpclientprovider.New(cfg, &validations.OSSDataSourceRequestURLValidator{}, tracer),
		&oauthtoken.Service{}, dsService, tracer, secretsService, features,
	)

	signedIn := &user.SignedInUser{UserID: 1, OrgID: 1, OrgRole: identity.RoleAdmin}
	names := []string{"renamedproxydsone", "renamedproxydstwo", "renamedproxydsthree"}

	ds, err := dsService.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
		OrgID:    signedIn.OrgID,
		Name:     names[0],
		Type:     "test",
		Access:   datasources.DS_ACCESS_PROXY,
		URL:      backend.URL,
		JsonData: simplejson.New(),
	})
	require.NoError(t, err)

	requestsBefore := gatheredCounterTotal(t, "grafana_datasource_request_total")
	for i, name := range names {
		if i > 0 {
			// The cached transport is only rebuilt when Updated changes, and the
			// column can have second precision.
			time.Sleep(1100 * time.Millisecond)
			ds, err = dsService.UpdateDataSource(context.Background(), &datasources.UpdateDataSourceCommand{
				ID:       ds.ID,
				UID:      ds.UID,
				OrgID:    ds.OrgID,
				Name:     name,
				Type:     "test",
				Access:   datasources.DS_ACCESS_PROXY,
				URL:      backend.URL,
				Version:  ds.Version,
				JsonData: simplejson.New(),
			})
			require.NoError(t, err)
		}

		req := httptest.NewRequest(http.MethodGet, "/api/datasources/proxy/uid/"+ds.UID+"/query", nil)
		req = web.SetURLParams(req, map[string]string{":uid": ds.UID})
		req = req.WithContext(identity.WithRequester(req.Context(), signedIn))
		recorder := httptest.NewRecorder()
		proxySvc.ProxyDatasourceRequestWithUID(&contextmodel.ReqContext{
			Context:      &web.Context{Req: req, Resp: web.NewResponseWriter(http.MethodGet, recorder)},
			SignedInUser: signedIn,
			SkipDSCache:  true,
			Logger:       log.NewNopLogger(),
		}, "")
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	}

	require.Greater(t, gatheredCounterTotal(t, "grafana_datasource_request_total"), requestsBefore)

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				require.NotContainsf(t, label.GetValue(), "renamedproxyds",
					"data source name exported as %s label of %s", label.GetName(), family.GetName())
			}
		}
	}
}

func gatheredCounterTotal(t *testing.T, name string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	var total float64
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			total += metric.GetCounter().GetValue()
		}
	}
	return total
}

type fakeDataSourceRequestValidator struct{}

func (rv *fakeDataSourceRequestValidator) Validate(_ string, _ map[string]any, _ *http.Request) error {
	return nil
}
