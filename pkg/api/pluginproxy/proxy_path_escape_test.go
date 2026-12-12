package pluginproxy

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

// placeholderBasicUser and placeholderBasicSecret stand in for a datasource's
// stored basic-auth identity. They are not real credentials.
const (
	placeholderBasicUser   = "proxy-user"
	placeholderBasicSecret = "placeholder-secret"
	outsideMarker          = "outside-marker"
	insideMarker           = "inside-marker"
)

// hop is one request the proxy actually sent. resolved is the path after the
// same lexical dot-segment removal net/http uses for URL paths.
type hop struct {
	resolved      string
	credentialFor bool
}

// isolatingUpstream records the path the Go HTTP server parsed, applies
// path.Clean (the same lexical "." and ".." removal as net/http cleanPath),
// and serves that resource in this response. Paths under an inside prefix are
// ordinary datasource data. Every other path is data the prefix was meant to
// keep unreachable.
func isolatingUpstream(t *testing.T, insidePrefixes []string, credentialFor func(*http.Request) bool) (*httptest.Server, *[]hop) {
	t.Helper()

	within := func(resolved string) bool {
		for _, prefix := range insidePrefixes {
			if resolved == prefix || strings.HasPrefix(resolved, prefix+"/") {
				return true
			}
		}
		return false
	}

	var seen []hop
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolved := path.Clean(r.URL.Path)
		seen = append(seen, hop{
			resolved:      resolved,
			credentialFor: credentialFor(r),
		})
		if within(resolved) {
			_, _ = io.WriteString(w, insideMarker)
			return
		}
		_, _ = io.WriteString(w, outsideMarker)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func headerMatches(got, want string) bool {
	if len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func basicCredential(r *http.Request) bool {
	return headerMatches(r.Header.Get("Authorization"), util.GetBasicAuthHeader(placeholderBasicUser, placeholderBasicSecret))
}

func queryCredential(r *http.Request) bool {
	return headerMatches(r.URL.Query().Get("p"), placeholderBasicSecret)
}

func assertProxiedPathStaysAuthorized(t *testing.T, body string, seen []hop, allowedPrefixes ...string) {
	t.Helper()
	for _, req := range seen {
		allowed := false
		for _, prefix := range allowedPrefixes {
			if req.resolved == prefix || strings.HasPrefix(req.resolved, prefix+"/") {
				allowed = true
				break
			}
		}
		if allowed {
			continue
		}
		require.Truef(t, req.credentialFor, "proxied request resolved to %s, outside the authorized prefix, without the datasource credential", req.resolved)
		t.Fatalf("proxied request resolved to %s, outside the authorized prefix, with the datasource credential", req.resolved)
	}
	require.NotContains(t, body, outsideMarker)
}

type proxyFixture struct {
	t         *testing.T
	srv       *httptest.Server
	seen      *[]hop
	ds        *datasources.DataSource
	routes    []*plugins.Route
	dsService datasources.DataSourceService
}

func newProxyFixture(t *testing.T, dsType string, urlPath string, insidePrefixes []string, routes []*plugins.Route, secure map[string]string, mutate func(*datasources.DataSource)) *proxyFixture {
	t.Helper()

	cred := basicCredential
	if _, ok := secure["password"]; ok && dsType == datasources.DS_INFLUXDB_08 {
		cred = queryCredential
	}
	srv, seen := isolatingUpstream(t, insidePrefixes, cred)

	ds := &datasources.DataSource{
		ID:       1,
		OrgID:    1,
		Name:     "prefix-bound-" + dsType,
		Type:     dsType,
		URL:      srv.URL + urlPath,
		JsonData: simplejson.New(),
	}
	if mutate != nil {
		mutate(ds)
	}

	cfg := setting.NewCfg()
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	sqlStore := db.InitTestDB(t)
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.NewNopLogger())
	if len(secure) > 0 {
		encoded, err := json.Marshal(secure)
		require.NoError(t, err)
		require.NoError(t, secretsStore.Set(context.Background(), ds.OrgID, ds.Name, secretskvs.DataSourceSecretType, string(encoded)))
	}

	features := featuremgmt.WithFeatures()
	dsRetriever := datasourceservice.ProvideDataSourceRetriever(sqlStore, features)
	dsService, err := datasourceservice.ProvideService(sqlStore, secretsService, secretsStore, cfg, features, acimpl.ProvideAccessControl(features),
		&actest.FakePermissionsService{}, quotatest.New(false, nil), &pluginstore.FakePluginStore{}, &pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()), dsRetriever)
	require.NoError(t, err)

	return &proxyFixture{t: t, srv: srv, seen: seen, ds: ds, routes: routes, dsService: dsService}
}

func (f *proxyFixture) do(proxyPath string) (int, string) {
	f.t.Helper()
	*f.seen = nil

	loader, err := NewDataSourceLoader(f.ds, f.dsService)
	require.NoError(f.t, err)

	req := httptest.NewRequest(http.MethodGet, "http://grafana.local/api/datasources/proxy/uid/abcdefgh/"+proxyPath, nil)
	req = req.WithContext(identity.WithRequester(req.Context(), &user.SignedInUser{
		UserID:  2,
		OrgID:   1,
		Login:   "viewer",
		OrgRole: org.RoleViewer,
	}))
	rec := httptest.NewRecorder()
	ctx := &contextmodel.ReqContext{
		Context: &web.Context{Req: req, Resp: web.NewResponseWriter(http.MethodGet, rec)},
		SignedInUser: &user.SignedInUser{
			UserID:  2,
			OrgID:   1,
			Login:   "viewer",
			OrgRole: org.RoleViewer,
		},
	}

	proxy, err := NewDataSourceProxy(loader, f.routes, toHTTPContext(f.t, ctx), proxyPath, &DataSourceProxySettings{}, httpclient.NewProvider(), &oauthtoken.Service{}, tracing.InitializeTracerForTest(), featuremgmt.WithFeatures())
	require.NoError(f.t, err)
	proxy.HandleRequest()

	return rec.Code, rec.Body.String()
}

func TestDataSourceProxy_parentSegmentsStayInAuthorizedPrefix(t *testing.T) {
	t.Run("prometheus GET with a non-matching route still forwards parent segments and basic auth", func(t *testing.T) {
		f := newProxyFixture(t, datasources.DS_PROMETHEUS, "/tenant", []string{"/tenant"}, []*plugins.Route{{
			Path:   "api/v1",
			Method: http.MethodGet,
			URL:    "http://example.invalid/unused",
		}}, map[string]string{"basicAuthPassword": placeholderBasicSecret}, func(ds *datasources.DataSource) {
			ds.BasicAuth = true
			ds.BasicAuthUser = placeholderBasicUser
		})

		status, body := f.do("health")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, insideMarker)
		require.NotEmpty(t, *f.seen)
		require.True(t, (*f.seen)[0].credentialFor)

		_, body = f.do("../../outside")
		assertProxiedPathStaysAuthorized(t, body, *f.seen, "/tenant")
	})

	t.Run("encoded parent segments are decoded into the outbound path", func(t *testing.T) {
		f := newProxyFixture(t, datasources.DS_PROMETHEUS, "/tenant", []string{"/tenant"}, nil, map[string]string{
			"basicAuthPassword": placeholderBasicSecret,
		}, func(ds *datasources.DataSource) {
			ds.BasicAuth = true
			ds.BasicAuthUser = placeholderBasicUser
		})

		_, body := f.do("%2e%2e/%2e%2e/outside")
		assertProxiedPathStaysAuthorized(t, body, *f.seen, "/tenant")
	})

	t.Run("influx joins the raw proxy path and sends the stored password", func(t *testing.T) {
		f := newProxyFixture(t, datasources.DS_INFLUXDB, "/tenant", []string{"/tenant"}, nil, map[string]string{
			"password": placeholderBasicSecret,
		}, func(ds *datasources.DataSource) {
			ds.User = placeholderBasicUser
		})

		status, body := f.do("health")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, insideMarker)

		_, body = f.do("../../outside")
		assertProxiedPathStaysAuthorized(t, body, *f.seen, "/tenant")
	})

	t.Run("influx 0.8 joins parent segments after the database path", func(t *testing.T) {
		f := newProxyFixture(t, datasources.DS_INFLUXDB_08, "/tenant", []string{"/tenant"}, nil, map[string]string{
			"password": placeholderBasicSecret,
		}, func(ds *datasources.DataSource) {
			ds.User = placeholderBasicUser
			ds.Database = "sampledb"
		})

		status, body := f.do("health")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, insideMarker)
		require.True(t, strings.HasPrefix((*f.seen)[len(*f.seen)-1].resolved, "/tenant/db/sampledb/"))

		_, body = f.do("../../../outside")
		assertProxiedPathStaysAuthorized(t, body, *f.seen, "/tenant")
	})

	t.Run("route authorization uses the cleaned path and ApplyRoute forwards the raw path", func(t *testing.T) {
		// One encoded ".." still matches route prefix "api/v1" after CleanRelativePath,
		// which does not decode percent-encoding. ApplyRoute then decodes it and joins
		// onto a shallower route URL. The same raw path joined onto /tenant stays inside
		// /tenant, so a failure here is the route URL that was escaped.
		f := newProxyFixture(t, datasources.DS_PROMETHEUS, "/tenant", []string{"/tenant", "/shallow"}, nil, map[string]string{
			"basicAuthPassword": placeholderBasicSecret,
		}, func(ds *datasources.DataSource) {
			ds.BasicAuth = true
			ds.BasicAuthUser = placeholderBasicUser
		})
		f.routes = []*plugins.Route{{
			Path:   "api/v1",
			Method: http.MethodGet,
			URL:    f.srv.URL + "/shallow",
		}}

		status, body := f.do("api/v1/labels")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, insideMarker)
		require.True(t, strings.HasPrefix((*f.seen)[len(*f.seen)-1].resolved, "/shallow/"))

		_, body = f.do("api/v1/%2e%2e/outside")
		assertProxiedPathStaysAuthorized(t, body, *f.seen, "/tenant", "/shallow")
	})
}

func TestPluginProxy_parentSegmentsStayInRoutePrefix(t *testing.T) {
	srv, seen := isolatingUpstream(t, []string{"/tenant/resources"}, func(r *http.Request) bool {
		return headerMatches(r.Header.Get("X-Plugin-Credential"), placeholderBasicSecret)
	})

	routes := []*plugins.Route{{
		Path:   "resources/*",
		Method: http.MethodGet,
		URL:    srv.URL + "/tenant/resources",
		Headers: []plugins.Header{{
			Name:    "X-Plugin-Credential",
			Content: "{{.SecureJsonData.token}}",
		}},
	}}
	ps := &pluginsettings.DTO{PluginID: "test-app", JSONData: map[string]any{}}
	secure := func(context.Context) (map[string]string, error) {
		return map[string]string{"token": placeholderBasicSecret}, nil
	}
	viewer := &user.SignedInUser{UserID: 2, OrgID: 1, Login: "viewer", OrgRole: org.RoleViewer}

	do := func(proxyPath string) string {
		*seen = nil
		req := httptest.NewRequest(http.MethodGet, "http://grafana.local/api/plugin-proxy/test-app/"+proxyPath, nil)
		rec := httptest.NewRecorder()
		proxy, err := NewPluginProxy(ps, routes, req, web.NewResponseWriter(http.MethodGet, rec), viewer, proxyPath, false, false, secure, tracing.InitializeTracerForTest(), &http.Transport{}, acimpl.ProvideAccessControl(featuremgmt.WithFeatures()), featuremgmt.WithFeatures())
		require.NoError(t, err)
		proxy.HandleRequest()
		return rec.Body.String()
	}

	body := do("resources/health")
	require.Contains(t, body, insideMarker)
	require.NotEmpty(t, *seen)
	require.True(t, (*seen)[0].credentialFor)

	body = do("resources/../../outside")
	assertProxiedPathStaysAuthorized(t, body, *seen, "/tenant/resources")
}
