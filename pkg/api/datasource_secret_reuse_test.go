package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasourceproxy"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/datasources/guardian"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/adapters"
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
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// Placeholders stand in for stored datasource secrets. They are not real credentials.
const (
	reusePlaceholderPassword  = "placeholder-password"
	reusePlaceholderBasicAuth = "placeholder-basic-auth"
	reusePlaceholderHeader    = "placeholder-header"
	reuseHeaderName           = "X-Datasource-Token"
	reuseBasicUser            = "upstream-basic-user"
	reuseDBUser               = "upstream-db-user"
)

func TestIntegrationUpdateDataSourceByUID_URLChangeMustNotSendStoredSecrets(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	assertURLChangeDropsSecrets(t, true)
}

func TestIntegrationUpdateDataSourceByID_URLChangeMustNotSendStoredSecrets(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	assertURLChangeDropsSecrets(t, false)
}

func assertURLChangeDropsSecrets(t *testing.T, byUID bool) {
	t.Helper()
	dsService, sqlStore := newReuseDatasourceService(t)
	created := addReuseDatasource(t, dsService, "http://metrics.internal")

	upstream := newReuseUpstream(t)
	body := `{
		"name": "` + created.Name + `",
		"type": "` + created.Type + `",
		"access": "proxy",
		"url": "` + upstream.URL + `",
		"user": "` + created.User + `",
		"basicAuth": true,
		"basicAuthUser": "` + created.BasicAuthUser + `",
		"jsonData": {"httpHeaderName1": "` + reuseHeaderName + `"}
	}`

	hs := &HTTPServer{
		DataSourcesService: dsService,
		Cfg:                reuseProxyCfg(),
		pluginStore:        dsServicePluginStore(),
		Live:               &live.GrafanaLive{},
	}
	hs.promRegister, hs.dsConfigHandlerRequestsDuration, hs.dsEndpointRedirects = setupDsConfigHandlerMetrics()

	requester := &user.SignedInUser{UserID: 1, OrgID: created.OrgID, Login: "writer", OrgRole: identity.RoleAdmin}
	var req *http.Request
	if byUID {
		req = httptest.NewRequest(http.MethodPut, "/api/datasources/uid/"+created.UID, strings.NewReader(body))
		req = web.SetURLParams(req, map[string]string{":uid": created.UID})
	} else {
		id := strconv.FormatInt(created.ID, 10)
		req = httptest.NewRequest(http.MethodPut, "/api/datasources/"+id, strings.NewReader(body))
		req = web.SetURLParams(req, map[string]string{":id": id})
	}
	req.Header.Set("Content-Type", "application/json")
	reqCtx := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: requester,
		Logger:       log.New("test"),
	}

	var resp interface {
		Status() int
		Body() []byte
	}
	if byUID {
		resp = hs.UpdateDataSourceByUID(reqCtx)
	} else {
		resp = hs.UpdateDataSourceByID(reqCtx)
	}
	require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))
	for _, placeholder := range []string{reusePlaceholderPassword, reusePlaceholderBasicAuth, reusePlaceholderHeader} {
		if bytes.Contains(resp.Body(), []byte(placeholder)) {
			t.Fatal("update response included a stored secret value")
		}
	}

	reloaded, err := dsService.GetDataSource(context.Background(), &datasources.GetDataSourceQuery{
		UID:   created.UID,
		OrgID: created.OrgID,
	})
	require.NoError(t, err)
	require.Equal(t, upstream.URL, reloaded.URL)

	proxyReuseDatasource(t, dsService, sqlStore, reloaded)
	queryReuseDatasource(t, dsService, reloaded)
	require.NotEmpty(t, upstream.seen, "updated datasource was not called")
	seen := upstream.all()
	require.False(t, seen.carries(reusePlaceholderBasicAuth), "stored basic-auth secret was sent to the updated URL")
	require.False(t, seen.carries(reusePlaceholderHeader), "stored header secret was sent to the updated URL")
	require.False(t, seen.carries(reusePlaceholderPassword), "stored database password was sent to the updated URL")

	values, err := dsService.DecryptedValues(context.Background(), reloaded)
	require.NoError(t, err)
	require.NotEqual(t, reusePlaceholderPassword, values["password"])
	require.NotEqual(t, reusePlaceholderBasicAuth, values["basicAuthPassword"])
	require.NotEqual(t, reusePlaceholderHeader, values["httpHeaderValue1"])
}

type reuseCapture struct {
	basicPass string
	headers   http.Header
	query     url.Values
}

func (c reuseCapture) carries(placeholder string) bool {
	if c.basicPass == placeholder {
		return true
	}
	for _, values := range c.headers {
		for _, value := range values {
			if strings.Contains(value, placeholder) {
				return true
			}
		}
	}
	for _, values := range [][]string{c.query["p"], c.query["password"]} {
		for _, value := range values {
			if value == placeholder {
				return true
			}
		}
	}
	return false
}

type reuseUpstream struct {
	URL  string
	seen []reuseCapture
}

func newReuseUpstream(t *testing.T) *reuseUpstream {
	t.Helper()
	up := &reuseUpstream{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, _ := r.BasicAuth()
		up.seen = append(up.seen, reuseCapture{basicPass: pass, headers: r.Header.Clone(), query: r.URL.Query()})
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	up.URL = server.URL
	return up
}

func (u *reuseUpstream) all() reuseCapture {
	merged := reuseCapture{headers: http.Header{}, query: url.Values{}}
	for _, seen := range u.seen {
		if seen.basicPass != "" {
			merged.basicPass = seen.basicPass
		}
		for key, values := range seen.headers {
			for _, value := range values {
				merged.headers.Add(key, value)
			}
		}
		for key, values := range seen.query {
			for _, value := range values {
				merged.query.Add(key, value)
			}
		}
	}
	return merged
}

func addReuseDatasource(t *testing.T, dsService datasources.DataSourceService, rawURL string) *datasources.DataSource {
	t.Helper()
	jsonData := simplejson.New()
	jsonData.Set("httpHeaderName1", reuseHeaderName)
	created, err := dsService.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
		OrgID:         1,
		Name:          "prometheus-stored-secret",
		Type:          datasources.DS_PROMETHEUS,
		Access:        datasources.DsAccess("proxy"),
		URL:           rawURL,
		User:          reuseDBUser,
		BasicAuth:     true,
		BasicAuthUser: reuseBasicUser,
		JsonData:      jsonData,
		SecureJsonData: map[string]string{
			"password":          reusePlaceholderPassword,
			"basicAuthPassword": reusePlaceholderBasicAuth,
			"httpHeaderValue1":  reusePlaceholderHeader,
		},
	})
	require.NoError(t, err)
	values, err := dsService.DecryptedValues(context.Background(), created)
	require.NoError(t, err)
	require.Equal(t, reusePlaceholderBasicAuth, values["basicAuthPassword"])
	require.Equal(t, reusePlaceholderHeader, values["httpHeaderValue1"])
	require.Equal(t, reusePlaceholderPassword, values["password"])
	return created
}

func newReuseDatasourceService(t *testing.T) (datasources.DataSourceService, db.DB) {
	t.Helper()
	cfg := reuseProxyCfg()
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.New("test"))
	features := featuremgmt.WithFeatures()
	retriever := datasourceservice.ProvideDataSourceRetriever(sqlStore, features)
	dsService, err := datasourceservice.ProvideService(
		sqlStore,
		secretsService,
		secretsStore,
		cfg,
		features,
		acimpl.ProvideAccessControl(features),
		&actest.FakePermissionsService{},
		quotatest.New(false, nil),
		dsServicePluginStore(),
		&pluginfakes.FakePluginClient{
			ValidateAdmissionFunc: func(context.Context, *backend.AdmissionRequest) (*backend.ValidationResponse, error) {
				return &backend.ValidationResponse{Allowed: true}, nil
			},
			MutateAdmissionFunc: func(_ context.Context, req *backend.AdmissionRequest) (*backend.MutationResponse, error) {
				return &backend.MutationResponse{Allowed: true, ObjectBytes: req.ObjectBytes}, nil
			},
		},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()),
		retriever,
	)
	require.NoError(t, err)
	return dsService, sqlStore
}

func dsServicePluginStore() *pluginstore.FakePluginStore {
	return &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{
		{JSONData: plugins.JSONData{ID: datasources.DS_PROMETHEUS, Type: plugins.TypeDataSource}},
	}}
}

func reuseProxyCfg() *setting.Cfg {
	cfg := setting.NewCfg()
	cfg.DataProxyTimeout = 30
	cfg.DataProxyDialTimeout = 10
	cfg.DataProxyKeepAlive = 30
	cfg.DataProxyTLSHandshakeTimeout = 10
	cfg.DataProxyExpectContinueTimeout = 1
	cfg.DataProxyIdleConnTimeout = 90
	cfg.DataProxyMaxIdleConns = 100
	return cfg
}

func proxyReuseDatasource(t *testing.T, dsService datasources.DataSourceService, sqlStore db.DB, ds *datasources.DataSource) {
	t.Helper()
	cfg := reuseProxyCfg()
	cache := datasourceservice.ProvideCacheService(localcache.New(5*time.Minute, 10*time.Minute), sqlStore, guardian.ProvideGuardian())
	proxySvc := datasourceproxy.ProvideService(
		cache,
		&validations.OSSDataSourceRequestValidator{},
		dsServicePluginStore(),
		cfg,
		httpclientprovider.New(cfg, &validations.OSSDataSourceRequestURLValidator{}, tracing.InitializeTracerForTest()),
		&oauthtoken.Service{},
		dsService,
		tracing.InitializeTracerForTest(),
		nil,
		featuremgmt.WithFeatures(),
	)
	requester := &user.SignedInUser{UserID: 1, OrgID: ds.OrgID, Login: "writer", OrgRole: identity.RoleAdmin}
	req := httptest.NewRequest(http.MethodGet, "/api/datasources/proxy/uid/"+ds.UID+"/api/v1/query", nil)
	req = web.SetURLParams(req, map[string]string{":uid": ds.UID})
	req = req.WithContext(identity.WithRequester(req.Context(), requester))
	recorder := httptest.NewRecorder()
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodGet, recorder),
		},
		SignedInUser: requester,
		Logger:       log.New("test"),
	}
	proxySvc.ProxyDatasourceRequestWithUID(reqCtx, ds.UID)
	require.Equalf(t, http.StatusNoContent, recorder.Code, "proxy body: %s", recorder.Body.String())
}

func queryReuseDatasource(t *testing.T, dsService datasources.DataSourceService, ds *datasources.DataSource) {
	t.Helper()
	settings, err := adapters.ModelToInstanceSettings(ds, func(ds *datasources.DataSource) (map[string]string, error) {
		return dsService.DecryptedValues(context.Background(), ds)
	})
	require.NoError(t, err)
	opts, err := settings.HTTPClientOptions(context.Background())
	require.NoError(t, err)
	cfg := reuseProxyCfg()
	transport, err := httpclientprovider.New(cfg, &validations.OSSDataSourceRequestURLValidator{}, tracing.InitializeTracerForTest()).GetTransport(opts)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, ds.URL+"/api/v1/query", nil)
	require.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
}
