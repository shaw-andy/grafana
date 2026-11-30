package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/authlib/types"
	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana/pkg/api/datasource/validation"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	datasourceapi "github.com/grafana/grafana/pkg/registry/apis/datasource"
	"github.com/grafana/grafana/pkg/registry/apis/datasource/converter"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasourceproxy"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/datasources/guardian"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/adapters"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// Placeholders stand in for stored datasource secrets. They are not real credentials.
const (
	placeholderPassword    = "placeholder-password"
	placeholderBasicAuth   = "placeholder-basic-auth"
	placeholderHeader      = "placeholder-header"
	placeholderReplacement = "placeholder-replacement"

	storedHeaderName = "X-Datasource-Token"
	renamedHeader    = "X-Renamed-Token"
	basicUser        = "upstream-basic-user"
	dbUser           = "upstream-db-user"
)

func TestIntegrationEmptySecureJSONOnURLChangeMustNotSendStoredSecrets(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	created := addSecretDatasource(t, dsService, datasources.DS_PROMETHEUS, "http://metrics.internal")

	upstream := newCapturingUpstream(t)
	body := updateBody(created, upstream.URL, map[string]any{
		"httpHeaderName1": storedHeaderName,
	}, map[string]string{})
	applyBoundUpdate(t, dsService, created, body)

	reloaded := reloadDatasource(t, dsService, created)
	require.Equal(t, upstream.URL, reloaded.URL)
	seen := proxyAndQuery(t, dsService, reloaded, upstream)
	requireNoStoredSecrets(t, seen)
	requireStoredSecretsDropped(t, dsService, reloaded)
}

func TestIntegrationBasicAuthUserChangeMustNotSendStoredBasicAuthPassword(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	upstream := newCapturingUpstream(t)
	created := addSecretDatasource(t, dsService, datasources.DS_PROMETHEUS, upstream.URL)

	body := updateBody(created, upstream.URL, map[string]any{
		"httpHeaderName1": storedHeaderName,
	}, nil)
	cmd := bindUpdate(t, body)
	cmd.BasicAuthUser = "replacement-basic-user"
	applyCommand(t, dsService, created, cmd)

	reloaded := reloadDatasource(t, dsService, created)
	require.Equal(t, "replacement-basic-user", reloaded.BasicAuthUser)
	seen := proxyAndQuery(t, dsService, reloaded, upstream)
	require.False(t, seen.carries(placeholderBasicAuth), "stored basic-auth secret was sent after the basic-auth user changed")
	require.NotEqual(t, placeholderBasicAuth, decrypted(t, dsService, reloaded)["basicAuthPassword"])
}

func TestIntegrationHeaderNameChangeMustNotSendStoredHeaderValue(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	upstream := newCapturingUpstream(t)
	created := addSecretDatasource(t, dsService, datasources.DS_PROMETHEUS, upstream.URL)

	body := updateBody(created, upstream.URL, map[string]any{
		"httpHeaderName1": renamedHeader,
	}, nil)
	applyBoundUpdate(t, dsService, created, body)

	reloaded := reloadDatasource(t, dsService, created)
	require.Equal(t, renamedHeader, reloaded.JsonData.Get("httpHeaderName1").MustString())
	seen := proxyAndQuery(t, dsService, reloaded, upstream)
	require.False(t, seen.carries(placeholderHeader), "stored header secret was sent under the renamed header")
	require.NotEqual(t, placeholderHeader, decrypted(t, dsService, reloaded)["httpHeaderValue1"])
}

func TestIntegrationUnchangedURLKeepsOmittedSecrets(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	upstream := newCapturingUpstream(t)
	created := addSecretDatasource(t, dsService, datasources.DS_PROMETHEUS, upstream.URL)

	body := updateBody(created, upstream.URL, map[string]any{
		"httpHeaderName1": storedHeaderName,
	}, nil)
	applyBoundUpdate(t, dsService, created, body)

	reloaded := reloadDatasource(t, dsService, created)
	require.Equal(t, upstream.URL, reloaded.URL)
	seen := proxyAndQuery(t, dsService, reloaded, upstream)
	require.True(t, seen.carries(placeholderBasicAuth), "omitted basic-auth secret should stay when the URL is unchanged")
	require.True(t, seen.carries(placeholderHeader), "omitted header secret should stay when the URL and header name are unchanged")
	values := decrypted(t, dsService, reloaded)
	require.Equal(t, placeholderPassword, values["password"])
	require.Equal(t, placeholderBasicAuth, values["basicAuthPassword"])
	require.Equal(t, placeholderHeader, values["httpHeaderValue1"])
}

func TestIntegrationURLChangeKeepsOnlyResubmittedSecrets(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	created := addSecretDatasource(t, dsService, datasources.DS_PROMETHEUS, "http://metrics.internal")

	upstream := newCapturingUpstream(t)
	body := updateBody(created, upstream.URL, map[string]any{
		"httpHeaderName1": storedHeaderName,
	}, map[string]string{
		"basicAuthPassword": placeholderReplacement,
	})
	applyBoundUpdate(t, dsService, created, body)

	reloaded := reloadDatasource(t, dsService, created)
	seen := proxyAndQuery(t, dsService, reloaded, upstream)
	require.True(t, seen.carries(placeholderReplacement), "a secret submitted with the URL change should be stored")
	require.False(t, seen.carries(placeholderPassword), "omitted password was copied onto the new URL")
	require.False(t, seen.carries(placeholderHeader), "omitted header secret was copied onto the new URL")
	values := decrypted(t, dsService, reloaded)
	require.Equal(t, placeholderReplacement, values["basicAuthPassword"])
	require.NotEqual(t, placeholderPassword, values["password"])
	require.NotEqual(t, placeholderHeader, values["httpHeaderValue1"])
}

func TestIntegrationInfluxURLChangeMustNotSendStoredPassword(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	created := addSecretDatasource(t, dsService, datasources.DS_INFLUXDB, "http://influx.internal")
	// Influx sends the database password only when basic auth is off. Turn it off in the
	// same update that moves the URL, and omit the stored password.
	upstream := newCapturingUpstream(t)
	body := updateBody(created, upstream.URL, map[string]any{
		"httpHeaderName1": storedHeaderName,
	}, nil)
	cmd := bindUpdate(t, body)
	cmd.BasicAuth = false
	cmd.BasicAuthUser = ""
	applyCommand(t, dsService, created, cmd)

	reloaded := reloadDatasource(t, dsService, created)
	require.False(t, reloaded.BasicAuth)
	proxyDatasource(t, dsService, reloaded)
	require.NotEmpty(t, upstream.seen, "influx proxy did not reach the updated URL")
	require.False(t, upstream.all().carries(placeholderPassword), "stored database password was sent to the new influx URL")
	require.NotEqual(t, placeholderPassword, decrypted(t, dsService, reloaded)["password"])
}

func TestIntegrationK8sDatasourceUpdateURLChangeMustNotSendStoredSecrets(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	dsService := initDSService(t)
	registerProxyPlugins(dsService)
	created := addSecretDatasource(t, dsService, datasources.DS_PROMETHEUS, "http://metrics.internal")

	cfg := proxyCfg()
	cache := ProvideCacheService(localcache.New(5*time.Minute, 10*time.Minute), dsService.db, guardian.ProvideGuardian())
	provider := datasourceapi.ProvideDefaultPluginConfigs(dsService, cache, nil, cfg).GetDatasourceProvider(plugins.JSONData{
		ID: datasources.DS_PROMETHEUS,
	})
	conv := converter.NewConverter(types.OrgNamespaceFormatter, datasources.DS_PROMETHEUS, datasources.DS_PROMETHEUS, nil)
	obj, err := conv.AsDataSource(created)
	require.NoError(t, err)

	upstream := newCapturingUpstream(t)
	obj.Spec.SetURL(upstream.URL)
	_, err = provider.UpdateDataSource(context.Background(), obj)
	require.NoError(t, err)

	reloaded := reloadDatasource(t, dsService, created)
	require.Equal(t, upstream.URL, reloaded.URL)
	seen := proxyAndQuery(t, dsService, reloaded, upstream)
	requireNoStoredSecrets(t, seen)
	requireStoredSecretsDropped(t, dsService, reloaded)
}

type capturedRequest struct {
	basicPass string
	headers   http.Header
	query     url.Values
}

func (c capturedRequest) carries(placeholder string) bool {
	if placeholder == "" {
		return false
	}
	if c.basicPass == placeholder {
		return true
	}
	for _, values := range [][]string{c.query["p"], c.query["password"]} {
		for _, value := range values {
			if value == placeholder {
				return true
			}
		}
	}
	for _, values := range c.headers {
		for _, value := range values {
			if strings.Contains(value, placeholder) {
				return true
			}
		}
	}
	return false
}

type capturingUpstream struct {
	URL  string
	seen []capturedRequest
}

func newCapturingUpstream(t *testing.T) *capturingUpstream {
	t.Helper()
	up := &capturingUpstream{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, _ := r.BasicAuth()
		up.seen = append(up.seen, capturedRequest{
			basicPass: pass,
			headers:   r.Header.Clone(),
			query:     r.URL.Query(),
		})
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	up.URL = server.URL
	return up
}

func (u *capturingUpstream) all() capturedRequest {
	merged := capturedRequest{headers: http.Header{}, query: url.Values{}}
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

func addSecretDatasource(t *testing.T, dsService *Service, dsType string, rawURL string) *datasources.DataSource {
	t.Helper()
	jsonData := simplejson.New()
	jsonData.Set("httpHeaderName1", storedHeaderName)
	created, err := dsService.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
		OrgID:         1,
		Name:          dsType + "-stored-secret",
		Type:          dsType,
		Access:        datasources.DsAccess("proxy"),
		URL:           rawURL,
		User:          dbUser,
		BasicAuth:     true,
		BasicAuthUser: basicUser,
		JsonData:      jsonData,
		SecureJsonData: map[string]string{
			"password":          placeholderPassword,
			"basicAuthPassword": placeholderBasicAuth,
			"httpHeaderValue1":  placeholderHeader,
		},
	})
	require.NoError(t, err)
	values := decrypted(t, dsService, created)
	require.Equal(t, placeholderPassword, values["password"])
	require.Equal(t, placeholderBasicAuth, values["basicAuthPassword"])
	require.Equal(t, placeholderHeader, values["httpHeaderValue1"])
	return created
}

func updateBody(ds *datasources.DataSource, rawURL string, jsonData map[string]any, secure map[string]string) string {
	payload := map[string]any{
		"name":          ds.Name,
		"type":          ds.Type,
		"access":        "proxy",
		"url":           rawURL,
		"user":          ds.User,
		"basicAuth":     true,
		"basicAuthUser": ds.BasicAuthUser,
		"jsonData":      jsonData,
	}
	if secure != nil {
		payload["secureJsonData"] = secure
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func bindUpdate(t *testing.T, body string) *datasources.UpdateDataSourceCommand {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/datasources/uid/ignored", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	cmd := datasources.UpdateDataSourceCommand{}
	require.NoError(t, web.Bind(req, &cmd))
	_, err := validation.ValidateURL(cmd.Type, cmd.URL)
	require.NoError(t, err)
	return &cmd
}

func applyBoundUpdate(t *testing.T, dsService *Service, existing *datasources.DataSource, body string) {
	t.Helper()
	applyCommand(t, dsService, existing, bindUpdate(t, body))
}

func applyCommand(t *testing.T, dsService *Service, existing *datasources.DataSource, cmd *datasources.UpdateDataSourceCommand) {
	t.Helper()
	cmd.OrgID = existing.OrgID
	cmd.ID = existing.ID
	cmd.UID = existing.UID
	_, err := dsService.UpdateDataSource(context.Background(), cmd)
	require.NoError(t, err)
}

func reloadDatasource(t *testing.T, dsService *Service, existing *datasources.DataSource) *datasources.DataSource {
	t.Helper()
	reloaded, err := dsService.GetDataSource(context.Background(), &datasources.GetDataSourceQuery{
		UID:   existing.UID,
		OrgID: existing.OrgID,
	})
	require.NoError(t, err)
	return reloaded
}

func decrypted(t *testing.T, dsService *Service, ds *datasources.DataSource) map[string]string {
	t.Helper()
	values, err := dsService.DecryptedValues(context.Background(), ds)
	require.NoError(t, err)
	return values
}

func requireStoredSecretsDropped(t *testing.T, dsService *Service, ds *datasources.DataSource) {
	t.Helper()
	values := decrypted(t, dsService, ds)
	require.NotEqual(t, placeholderPassword, values["password"])
	require.NotEqual(t, placeholderBasicAuth, values["basicAuthPassword"])
	require.NotEqual(t, placeholderHeader, values["httpHeaderValue1"])
}

func requireNoStoredSecrets(t *testing.T, seen capturedRequest) {
	t.Helper()
	require.False(t, seen.carries(placeholderPassword), "stored database password was sent to the updated URL")
	require.False(t, seen.carries(placeholderBasicAuth), "stored basic-auth secret was sent to the updated URL")
	require.False(t, seen.carries(placeholderHeader), "stored header secret was sent to the updated URL")
}

func proxyAndQuery(t *testing.T, dsService *Service, ds *datasources.DataSource, upstream *capturingUpstream) capturedRequest {
	t.Helper()
	proxyDatasource(t, dsService, ds)
	sendWithPluginClient(t, dsService, ds)
	require.NotEmpty(t, upstream.seen, "neither the proxy nor the plugin client reached the updated URL")
	return upstream.all()
}

func proxyDatasource(t *testing.T, dsService *Service, ds *datasources.DataSource) {
	t.Helper()
	cfg := proxyCfg()
	cache := ProvideCacheService(localcache.New(5*time.Minute, 10*time.Minute), dsService.db, guardian.ProvideGuardian())
	proxySvc := datasourceproxy.ProvideService(
		cache,
		&validations.OSSDataSourceRequestValidator{},
		dsService.pluginStore,
		cfg,
		httpProvider(t, cfg),
		&oauthtoken.Service{},
		dsService,
		tracing.InitializeTracerForTest(),
		dsService.SecretsService,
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

func sendWithPluginClient(t *testing.T, dsService *Service, ds *datasources.DataSource) {
	t.Helper()
	settings, err := adapters.ModelToInstanceSettings(ds, dsService.decryptSecureJsonDataFn(context.Background()))
	require.NoError(t, err)
	require.Equal(t, ds.URL, settings.URL)
	opts, err := settings.HTTPClientOptions(context.Background())
	require.NoError(t, err)
	transport, err := httpProvider(t, proxyCfg()).GetTransport(opts)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, ds.URL+"/api/v1/query", nil)
	require.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
}

func registerProxyPlugins(dsService *Service) {
	dsService.pluginStore = &pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{
		{JSONData: plugins.JSONData{ID: datasources.DS_PROMETHEUS, Type: plugins.TypeDataSource}},
		{JSONData: plugins.JSONData{ID: datasources.DS_INFLUXDB, Type: plugins.TypeDataSource}},
		{JSONData: plugins.JSONData{ID: "test", Type: plugins.TypeDataSource, Name: "test"}},
	}}
}

func proxyCfg() *setting.Cfg {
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

func httpProvider(t *testing.T, cfg *setting.Cfg) *sdkhttpclient.Provider {
	t.Helper()
	return httpclientprovider.New(cfg, &validations.OSSDataSourceRequestURLValidator{}, tracing.InitializeTracerForTest())
}
