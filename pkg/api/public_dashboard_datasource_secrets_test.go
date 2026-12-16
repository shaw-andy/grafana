package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	preferences "github.com/grafana/grafana/apps/preferences/pkg/apis/preferences/v1"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	accesscontrolmock "github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/hooks"
	"github.com/grafana/grafana/pkg/services/licensing"
	"github.com/grafana/grafana/pkg/services/navtree"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	pluginconfig "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	pref "github.com/grafana/grafana/pkg/services/preference"
	"github.com/grafana/grafana/pkg/services/preference/prefapi"
	"github.com/grafana/grafana/pkg/services/publicdashboards"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	secretsfakes "github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// TestIntegrationPublicDashboardHidesBrowserDatasourceCredentials checks that an
// anonymous visitor who only has a public dashboard link cannot read datasource
// credentials from the public page or its boot data.
//
// The credentials are created through the datasource service, which encrypts them
// the same way a saved browser-access datasource does. The requests below are
// unauthenticated and carry only the public access token.
func TestIntegrationPublicDashboardHidesBrowserDatasourceCredentials(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const orgID int64 = 1

	graphiteBasicAuth := newPlaceholderSecret(t)
	influxPassword := newPlaceholderSecret(t)
	influx08Password := newPlaceholderSecret(t)
	proxyBasicAuth := newPlaceholderSecret(t)
	proxyPassword := newPlaceholderSecret(t)
	unusedBasicAuth := newPlaceholderSecret(t)

	graphiteUID := util.GenerateShortUID()
	influxUID := util.GenerateShortUID()
	influx08UID := util.GenerateShortUID()
	proxyUID := util.GenerateShortUID()
	unusedUID := util.GenerateShortUID()

	cfg := setting.NewCfg()
	cfg.StaticRootPath = "webassets/testdata"
	cfg.DefaultTheme = "dark"
	features := featuremgmt.WithFeatures()
	pluginStore := pluginstore.NewFakePluginStore(
		datasourcePlugin("graphite"),
		datasourcePlugin("influxdb"),
		datasourcePlugin("influxdb_08"),
		datasourcePlugin("prometheus"),
	)

	m, hs := setupTestEnvironment(t, cfg, features, pluginStore, nil, nil)
	viewsPath, err := filepath.Abs("../../public/views")
	require.NoError(t, err)
	m.UseMiddleware(web.Renderer(viewsPath, "[[", "]]"))

	secretsService := secretsmng.SetupTestService(t, secretsfakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(hs.SQLStore, secretsService, log.New("test.secrets"))
	dsService, err := datasourceservice.ProvideService(
		hs.SQLStore,
		secretsService,
		secretsStore,
		cfg,
		features,
		accesscontrolmock.ProvideAccessControl(features),
		&actest.FakePermissionsService{},
		quotatest.New(false, nil),
		pluginStore,
		&pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()),
		datasourceservice.ProvideDataSourceRetriever(hs.SQLStore, features),
	)
	require.NoError(t, err)
	hs.DataSourcesService = dsService

	ctx := context.Background()
	addBrowserDatasource(t, dsService, &datasources.AddDataSourceCommand{
		OrgID:         orgID,
		UID:           graphiteUID,
		Name:          "browser-graphite",
		Type:          datasources.DS_GRAPHITE,
		Access:        datasources.DS_ACCESS_DIRECT,
		URL:           "http://graphite.example.test",
		BasicAuth:     true,
		BasicAuthUser: "browser-user",
		JsonData:      simplejson.New(),
		SecureJsonData: map[string]string{
			"basicAuthPassword": graphiteBasicAuth,
		},
	})
	addBrowserDatasource(t, dsService, &datasources.AddDataSourceCommand{
		OrgID:    orgID,
		UID:      influxUID,
		Name:     "browser-influxdb",
		Type:     datasources.DS_INFLUXDB,
		Access:   datasources.DS_ACCESS_DIRECT,
		URL:      "http://influx.example.test",
		User:     "influx-user",
		Database: "metrics",
		JsonData: simplejson.New(),
		SecureJsonData: map[string]string{
			"password": influxPassword,
		},
	})
	addBrowserDatasource(t, dsService, &datasources.AddDataSourceCommand{
		OrgID:    orgID,
		UID:      influx08UID,
		Name:     "browser-influxdb-08",
		Type:     datasources.DS_INFLUXDB_08,
		Access:   datasources.DS_ACCESS_DIRECT,
		URL:      "http://influx08.example.test",
		User:     "influx08-user",
		Database: "metrics",
		JsonData: simplejson.New(),
		SecureJsonData: map[string]string{
			"password": influx08Password,
		},
	})
	addBrowserDatasource(t, dsService, &datasources.AddDataSourceCommand{
		OrgID:         orgID,
		UID:           proxyUID,
		Name:          "server-prometheus",
		Type:          datasources.DS_PROMETHEUS,
		Access:        datasources.DS_ACCESS_PROXY,
		URL:           "http://prometheus.example.test",
		BasicAuth:     true,
		BasicAuthUser: "proxy-user",
		User:          "proxy-db-user",
		JsonData:      simplejson.New(),
		SecureJsonData: map[string]string{
			"basicAuthPassword": proxyBasicAuth,
			"password":          proxyPassword,
		},
	})
	addBrowserDatasource(t, dsService, &datasources.AddDataSourceCommand{
		OrgID:         orgID,
		UID:           unusedUID,
		Name:          "unused-browser-graphite",
		Type:          datasources.DS_GRAPHITE,
		Access:        datasources.DS_ACCESS_DIRECT,
		URL:           "http://unused-graphite.example.test",
		BasicAuth:     true,
		BasicAuthUser: "unused-user",
		JsonData:      simplejson.New(),
		SecureJsonData: map[string]string{
			"basicAuthPassword": unusedBasicAuth,
		},
	})

	stored, err := dsService.GetDataSources(ctx, &datasources.GetDataSourcesQuery{OrgID: orgID})
	require.NoError(t, err)
	byUID := map[string]*datasources.DataSource{}
	for _, ds := range stored {
		byUID[ds.UID] = ds
	}
	requireStoredSecret(t, dsService, byUID[graphiteUID], "basicAuthPassword", graphiteBasicAuth)
	requireStoredSecret(t, dsService, byUID[influxUID], "password", influxPassword)
	requireStoredSecret(t, dsService, byUID[influx08UID], "password", influx08Password)
	requireStoredSecret(t, dsService, byUID[proxyUID], "basicAuthPassword", proxyBasicAuth)
	requireStoredSecret(t, dsService, byUID[unusedUID], "basicAuthPassword", unusedBasicAuth)

	sharedDash := dashboardUsingDatasources("shared", []string{graphiteUID, influxUID, influx08UID, proxyUID})
	otherDash := dashboardUsingDatasources("other", []string{proxyUID})
	dashByUID := map[string]*dashboards.Dashboard{
		sharedDash.UID: sharedDash,
		otherDash.UID:  otherDash,
	}
	dashSvc := dashboards.NewFakeDashboardService(t)
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(
		func(_ context.Context, query *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
			dash, ok := dashByUID[query.UID]
			if !ok || dash.OrgID != query.OrgID {
				return nil, dashboards.ErrDashboardNotFound
			}
			return dash, nil
		},
	)

	pdStore := publicdashboards.ProvideStore(hs.SQLStore, cfg, features)
	pdService := publicdashboards.ProvideService(
		cfg,
		features,
		pdStore,
		nil,
		nil,
		accesscontrolmock.ProvideAccessControl(features),
		publicdashboards.ProvideServiceWrapper(pdStore),
		dashSvc,
		&licensing.OSSLicensingService{Cfg: cfg},
	)
	hs.publicDashboardsService = pdService
	hs.navTreeService = publicDashNavTree{}
	prefClient := prefapi.NewMockK8sClient(t)
	prefClient.EXPECT().GetMerged(mock.Anything).Return(&preferences.PreferencesSpec{}, nil)
	hs.preferenceK8sHandler = prefapi.NewK8sHandler(prefClient, dashSvc, preferences.PreferencesSpec{})
	hs.HooksService = hooks.ProvideService()
	hs.orgService = &orgtest.FakeOrgService{}
	hs.accesscontrolService = acmock.New()
	_, hs.htmlHandlerRequestsDuration = setupHTMLHandlerMetrics()

	sharedToken := insertPublicDashboard(t, pdStore, sharedDash.UID, orgID, true)
	otherToken := insertPublicDashboard(t, pdStore, otherDash.UID, orgID, true)

	view := publicdashboards.ProvideMiddleware()
	m.Get("/bootdata/:accessToken",
		middleware.NoAuth(),
		view.HandleView,
		publicdashboards.SetPublicDashboardAccessToken,
		publicdashboards.SetPublicDashboardOrgIdOnContext(pdService),
		publicdashboards.CountPublicDashboardRequest(),
		hs.GetBootdata,
	)
	m.Get("/public-dashboards/:accessToken",
		view.HandleView,
		publicdashboards.SetPublicDashboardAccessToken,
		publicdashboards.SetPublicDashboardOrgIdOnContext(pdService),
		publicdashboards.CountPublicDashboardRequest(),
		hs.Index,
	)

	secrets := []struct {
		name   string
		secret string
	}{
		{name: "graphite basic auth", secret: graphiteBasicAuth},
		{name: "influxdb password", secret: influxPassword},
		{name: "influxdb 0.8 password", secret: influx08Password},
		{name: "server-access basic auth", secret: proxyBasicAuth},
		{name: "server-access password", secret: proxyPassword},
		{name: "unused browser basic auth", secret: unusedBasicAuth},
	}

	assertNoCredentials := func(t *testing.T, body string) {
		t.Helper()
		for _, secret := range secrets {
			requireNoCredential(t, body, secret.name, secret.secret)
		}
	}

	t.Run("bootdata for a public dashboard that uses browser access", func(t *testing.T) {
		body := getPublic(t, m, "/bootdata/"+sharedToken)
		require.Contains(t, body, "browser-graphite")
		require.Contains(t, body, "browser-influxdb")
		require.Contains(t, body, "browser-influxdb-08")
		require.Contains(t, body, "server-prometheus")
		require.NotContains(t, body, "unused-browser-graphite")
		assertNoCredentials(t, body)
	})

	t.Run("public dashboard page", func(t *testing.T) {
		body := getPublic(t, m, "/public-dashboards/"+sharedToken)
		require.Contains(t, body, "browser-graphite")
		require.Contains(t, body, "browser-influxdb")
		assertNoCredentials(t, body)
	})

	t.Run("public dashboard that does not use the browser datasources", func(t *testing.T) {
		body := getPublic(t, m, "/bootdata/"+otherToken)
		require.Contains(t, body, "server-prometheus")
		require.NotContains(t, body, "browser-graphite")
		assertNoCredentials(t, body)
	})
}

func addBrowserDatasource(t *testing.T, svc *datasourceservice.Service, cmd *datasources.AddDataSourceCommand) {
	t.Helper()
	_, err := svc.AddDataSource(context.Background(), cmd)
	require.NoError(t, err)
}

func requireStoredSecret(t *testing.T, svc *datasourceservice.Service, ds *datasources.DataSource, key, secret string) {
	t.Helper()
	require.NotNil(t, ds)
	got, ok, err := svc.DecryptedValue(context.Background(), ds, key)
	require.NoError(t, err)
	require.True(t, ok, "stored datasource is missing %s", key)
	require.Equal(t, secret, got)
}

func dashboardUsingDatasources(title string, uids []string) *dashboards.Dashboard {
	panels := make([]any, 0, len(uids))
	for i, uid := range uids {
		panels = append(panels, map[string]any{
			"id":   i + 1,
			"type": "timeseries",
			"datasource": map[string]any{
				"type": "datasource",
				"uid":  uid,
			},
			"targets": []any{
				map[string]any{
					"refId": "A",
					"datasource": map[string]any{
						"type": "datasource",
						"uid":  uid,
					},
				},
			},
		})
	}
	return &dashboards.Dashboard{
		UID:   util.GenerateShortUID(),
		OrgID: 1,
		Title: title,
		Data: simplejson.NewFromAny(map[string]any{
			"title":  title,
			"panels": panels,
		}),
	}
}

func insertPublicDashboard(t *testing.T, store publicdashboards.Store, dashboardUID string, orgID int64, enabled bool) string {
	t.Helper()
	token, err := publicdashboards.GenerateAccessToken()
	require.NoError(t, err)
	_, err = store.Create(context.Background(), publicdashboards.SavePublicDashboardCommand{
		PublicDashboard: publicdashboards.PublicDashboard{
			Uid:          util.GenerateShortUID(),
			DashboardUid: dashboardUID,
			OrgId:        orgID,
			IsEnabled:    enabled,
			TimeSettings: &publicdashboards.TimeSettings{},
			CreatedBy:    1,
			CreatedAt:    time.Now(),
			AccessToken:  token,
			Share:        publicdashboards.PublicShareType,
		},
	})
	require.NoError(t, err)
	return token
}

func getPublic(t *testing.T, m *web.Mux, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	return rec.Body.String()
}

func newPlaceholderSecret(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 16)
	_, err := rand.Read(buf)
	require.NoError(t, err)
	return "placeholder-" + hex.EncodeToString(buf)
}

// requireNoCredential fails when the public response contains the credential,
// including when it is only recoverable by decoding a basic-auth header.
func requireNoCredential(t *testing.T, body, name, secret string) {
	t.Helper()
	if secret == "" {
		t.Fatal("credential placeholder was empty")
	}
	if strings.Contains(body, secret) {
		t.Errorf("public dashboard response contained a decrypted datasource credential (%s)", name)
		return
	}
	scanBase64ForSecret(t, body, name, secret)
}

func scanBase64ForSecret(t *testing.T, body, name, secret string) {
	t.Helper()
	secretBytes := []byte(secret)
	for i := 0; i < len(body); i++ {
		if !isBase64Char(body[i]) {
			continue
		}
		j := i
		for j < len(body) && isBase64Char(body[j]) {
			j++
		}
		token := body[i:j]
		i = j
		if len(token) < 16 || len(token)%4 != 0 {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			continue
		}
		if bytesContains(decoded, secretBytes) {
			t.Errorf("public dashboard response contained a decrypted datasource credential (%s)", name)
		}
	}
}

func isBase64Char(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '='
}

func bytesContains(haystack, needle []byte) bool {
	return len(needle) > 0 && len(haystack) >= len(needle) && strings.Contains(string(haystack), string(needle))
}

func datasourcePlugin(id string) pluginstore.Plugin {
	return pluginstore.Plugin{
		JSONData: plugins.JSONData{
			ID:   id,
			Type: plugins.TypeDataSource,
			Name: id,
			Info: plugins.Info{Version: "1.0.0"},
		},
	}
}

type publicDashNavTree struct{}

func (publicDashNavTree) GetNavTree(_ *contextmodel.ReqContext, _ *pref.Preference) (*navtree.NavTreeRoot, error) {
	return &navtree.NavTreeRoot{Children: []*navtree.NavLink{}}, nil
}
