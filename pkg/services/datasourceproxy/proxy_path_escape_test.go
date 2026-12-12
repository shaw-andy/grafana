package datasourceproxy

import (
	"bufio"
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

	"github.com/grafana/grafana/pkg/api/pluginproxy"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const (
	placeholderBasicUser   = "proxy-user"
	placeholderBasicSecret = "placeholder-secret"
	outsideMarker          = "outside-marker"
	insideMarker           = "inside-marker"
)

// TestDatasourceProxyRoute_parentSegmentsStayInPrefix sends the proxy request
// through the same router and path extraction the HTTP API uses, then through
// DataSourceProxy. The upstream applies path.Clean, matching net/http cleanPath,
// and serves the resolved resource in the same response.
func TestDatasourceProxyRoute_parentSegmentsStayInPrefix(t *testing.T) {
	var seen []string
	var credentialOnEscape bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolved := path.Clean(r.URL.Path)
		seen = append(seen, resolved)
		if resolved == "/tenant" || strings.HasPrefix(resolved, "/tenant/") {
			_, _ = io.WriteString(w, insideMarker)
			return
		}
		want := util.GetBasicAuthHeader(placeholderBasicUser, placeholderBasicSecret)
		got := r.Header.Get("Authorization")
		if len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			credentialOnEscape = true
		}
		_, _ = io.WriteString(w, outsideMarker)
	}))
	t.Cleanup(upstream.Close)

	ds := &datasources.DataSource{
		ID:            1,
		OrgID:         1,
		Name:          "prefix-bound-prometheus",
		Type:          datasources.DS_PROMETHEUS,
		URL:           upstream.URL + "/tenant",
		BasicAuth:     true,
		BasicAuthUser: placeholderBasicUser,
		JsonData:      simplejson.New(),
	}
	cfg := setting.NewCfg()
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	sqlStore := db.InitTestDB(t)
	secretsStore := secretskvs.NewSQLSecretsKVStore(sqlStore, secretsService, log.NewNopLogger())
	encoded, err := json.Marshal(map[string]string{"basicAuthPassword": placeholderBasicSecret})
	require.NoError(t, err)
	require.NoError(t, secretsStore.Set(context.Background(), ds.OrgID, ds.Name, secretskvs.DataSourceSecretType, string(encoded)))

	features := featuremgmt.WithFeatures()
	dsRetriever := datasourceservice.ProvideDataSourceRetriever(sqlStore, features)
	dsService, err := datasourceservice.ProvideService(sqlStore, secretsService, secretsStore, cfg, features, acimpl.ProvideAccessControl(features),
		&actest.FakePermissionsService{}, quotatest.New(false, nil), &pluginstore.FakePluginStore{}, &pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()), dsRetriever)
	require.NoError(t, err)
	loader, err := pluginproxy.NewDataSourceLoader(ds, dsService)
	require.NoError(t, err)

	viewer := &user.SignedInUser{UserID: 2, OrgID: 1, Login: "viewer", OrgRole: org.RoleViewer}
	m := web.New()
	m.Get("/api/datasources/proxy/uid/:uid/*", func(c *web.Context) {
		proxyPath := extractProxyPath(c.Req.URL.EscapedPath())
		req := c.Req.WithContext(identity.WithRequester(c.Req.Context(), viewer))
		proxy, err := pluginproxy.NewDataSourceProxy(
			loader,
			nil,
			pluginproxy.HTTPContext{Req: req, Resp: c.Resp},
			proxyPath,
			pluginproxy.NewDataSourceProxySettings(cfg),
			httpclient.NewProvider(),
			&oauthtoken.Service{},
			tracing.InitializeTracerForTest(),
			features,
		)
		if err != nil {
			http.Error(c.Resp, err.Error(), http.StatusInternalServerError)
			return
		}
		proxy.HandleRequest()
	})

	send := func(t *testing.T, target string) (int, string) {
		t.Helper()
		seen = nil
		credentialOnEscape = false
		raw := "GET " + target + " HTTP/1.1\r\nHost: grafana.local\r\n\r\n"
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	t.Run("in-prefix remainder is proxied for a viewer", func(t *testing.T) {
		status, body := send(t, "/api/datasources/proxy/uid/abcdefgh/health")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, insideMarker)
		require.NotEmpty(t, seen)
		for _, resolved := range seen {
			require.Truef(t, resolved == "/tenant" || strings.HasPrefix(resolved, "/tenant/"), "in-prefix request resolved to %s", resolved)
		}
	})

	t.Run("literal parent segments", func(t *testing.T) {
		_, body := send(t, "/api/datasources/proxy/uid/abcdefgh/../../outside")
		assertRouteStaysInTenant(t, body, seen, credentialOnEscape)
	})

	t.Run("encoded parent segments", func(t *testing.T) {
		_, body := send(t, "/api/datasources/proxy/uid/abcdefgh/%2e%2e/%2e%2e/outside")
		assertRouteStaysInTenant(t, body, seen, credentialOnEscape)
	})
}

func assertRouteStaysInTenant(t *testing.T, body string, seen []string, credentialOnEscape bool) {
	t.Helper()
	for _, resolved := range seen {
		if resolved == "/tenant" || strings.HasPrefix(resolved, "/tenant/") {
			continue
		}
		require.Truef(t, credentialOnEscape, "proxied request resolved to %s without the datasource credential", resolved)
		t.Fatalf("proxied request resolved to %s with the datasource credential", resolved)
	}
	require.NotContains(t, body, outsideMarker)
}
