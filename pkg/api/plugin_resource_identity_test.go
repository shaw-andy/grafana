package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/auth/idimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/caching"
	datasources "github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken/oauthtokentest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/coreplugin"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	pluginSettings "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings/service"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	fakeSecrets "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/signingkeys/signingkeystest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tsdb/cloudwatch"
	testdatasource "github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	testDataPluginID       = "grafana-testdata-datasource"
	testDataSourceUID      = "testdata"
	oauthAccessPlaceholder = "placeholder-oauth-access-token"
	oauthIDPlaceholder     = "placeholder-oauth-id-token"
)

// TestIntegrationTestDataResourceDoesNotDiscloseIdentityToken checks that a
// signed-in Viewer cannot read the identity token Grafana attaches to plugin
// requests, or OAuth tokens forwarded for a TestData data source, from the
// built-in TestData resource responses.
func TestIntegrationTestDataResourceDoesNotDiscloseIdentityToken(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	staticRootPath, err := filepath.Abs("../../public/")
	require.NoError(t, err)

	cfg := setting.NewCfg()
	cfg.StaticRootPath = staticRootPath

	identityToken, signedIn := signedViewerWithIDToken(t, cfg)
	signedIn.Permissions = defaultViewerPermissions(t)

	oauthSvc := &oauthtokentest.Service{
		Token: (&oauth2.Token{TokenType: "Bearer", AccessToken: oauthAccessPlaceholder}).
			WithExtra(map[string]any{"id_token": oauthIDPlaceholder}),
	}

	coreRegistry := coreplugin.ProvideCoreRegistry(tracing.InitializeTracerForTest(), nil, &cloudwatch.Service{}, nil,
		testdatasource.ProvideService(), nil)
	testCtx := pluginsintegration.CreateIntegrationTestCtx(t, cfg, coreRegistry)

	middlewares := pluginsintegration.CreateMiddlewares(
		cfg,
		oauthSvc,
		tracing.InitializeTracerForTest(),
		caching.ProvideCachingServiceClient(caching.ProvideCachingService(), featuremgmt.WithFeatures()),
		featuremgmt.WithFeatures(),
		prometheus.NewRegistry(),
		testCtx.PluginRegistry,
	)
	pluginClient, err := backend.HandlerFromMiddlewares(testCtx.PluginClient, middlewares...)
	require.NoError(t, err)

	pluginSettingsSvc := pluginSettings.ProvideService(db.InitTestDB(t), fakeSecrets.NewFakeSecretsService())
	pcp := plugincontext.ProvideService(
		cfg,
		localcache.ProvideService(),
		testCtx.PluginStore,
		&dsfakes.FakeCacheService{},
		&dsfakes.FakeDataSourceService{},
		pluginSettingsSvc,
		pluginconfig.NewFakePluginRequestConfigProvider(),
	)

	ds := &datasources.DataSource{
		ID:       1,
		UID:      testDataSourceUID,
		OrgID:    1,
		Name:     "TestData",
		Type:     testDataPluginID,
		Access:   datasources.DS_ACCESS_PROXY,
		JsonData: simplejson.NewFromAny(map[string]any{"oauthPassThru": true}),
	}

	srv := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.pluginContextProvider = pcp
		hs.QuotaService = quotatest.New(false, nil)
		hs.pluginStore = testCtx.PluginStore
		hs.PluginSettings = pluginSettingsSvc
		hs.pluginClient = pluginClient
		hs.DataSourceCache = &dsfakes.FakeCacheService{DataSources: []*datasources.DataSource{ds}}
		hs.DataSourceRequestValidator = allowDataSourceRequestValidator{}
		hs.promRegister, hs.dsConfigHandlerRequestsDuration, hs.dsEndpointRedirects = setupDsConfigHandlerMetrics()
		hs.log = log.New("test")
	})

	paths := []string{
		"/api/plugins/" + testDataPluginID + "/resources/test",
		"/api/plugins/" + testDataPluginID + "/resources/test/json",
		"/api/datasources/uid/" + testDataSourceUID + "/resources/test",
		"/api/datasources/uid/" + testDataSourceUID + "/resources/test/json",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			req := srv.NewGetRequest(path)
			webtest.RequestWithSignedInUser(req, signedIn)
			resp, err := srv.Send(req)
			require.NoError(t, err)
			t.Cleanup(func() { _ = resp.Body.Close() })

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			disclosed := disclosedCredentials(resp, body, map[string]string{
				"identity token":       identityToken,
				"OAuth access token":   oauthAccessPlaceholder,
				"OAuth identity token": oauthIDPlaceholder,
			})
			require.Emptyf(t, disclosed,
				"TestData resource response disclosed %s, status %d", disclosed, resp.StatusCode)
		})
	}
}

func signedViewerWithIDToken(t *testing.T, cfg *setting.Cfg) (string, *user.SignedInUser) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signer, err := idimpl.ProvideLocalSigner(&signingkeystest.FakeSigningKeysService{
		ExpectedKeyID:  "test-signing-key",
		ExpectedSigner: key,
	})
	require.NoError(t, err)

	idService := idimpl.ProvideService(
		cfg,
		signer,
		remotecache.NewFakeCacheStorage(),
		&authntest.FakeService{},
		nil,
		tracing.InitializeTracerForTest(),
	)

	ident := &authn.Identity{
		ID:       "1",
		UID:      "vieweruid",
		Type:     claims.TypeUser,
		OrgID:    1,
		OrgRoles: map[int64]org.RoleType{1: org.RoleViewer},
		Login:    "viewer.example",
		Email:    "viewer@example.com",
		Name:     "Viewer Example",
		Groups:   []string{"team-example"},
	}
	require.NoError(t, idService.SyncIDToken(context.Background(), ident, nil))
	require.NotEmpty(t, ident.IDToken)
	require.Equal(t, ident.Email, ident.IDTokenClaims.Rest.Email)
	require.Equal(t, ident.Login, ident.IDTokenClaims.Rest.Username)
	require.Equal(t, string(org.RoleViewer), ident.IDTokenClaims.Rest.Role)
	require.Equal(t, ident.Groups, ident.IDTokenClaims.Rest.Groups)
	require.True(t, ident.IDTokenClaims.Expiry.Time().After(ident.IDTokenClaims.IssuedAt.Time()))

	signedIn := ident.SignedInUser()
	require.Equal(t, ident.IDToken, signedIn.GetIDToken())
	require.Equal(t, org.RoleViewer, signedIn.GetOrgRole())
	return ident.IDToken, signedIn
}

func defaultViewerPermissions(t *testing.T) map[int64]map[string][]string {
	t.Helper()

	var perms []accesscontrol.Permission
	for _, reg := range pluginaccesscontrol.FixedRoleRegistrations(false) {
		if grantsRole(reg.Grants, org.RoleViewer) {
			perms = append(perms, reg.Role.Permissions...)
		}
	}
	for _, reg := range FixedRoleRegistrations(false, false) {
		if grantsRole(reg.Grants, org.RoleViewer) {
			perms = append(perms, reg.Role.Permissions...)
		}
	}

	grouped := accesscontrol.GroupScopesByActionContext(context.Background(), perms)
	_, hasPluginAccess := grouped[pluginaccesscontrol.ActionAppAccess]
	require.True(t, hasPluginAccess, "Viewer is granted application plugin access")
	_, hasQuery := grouped[datasources.ActionQuery]
	require.True(t, hasQuery, "Viewer is granted data source query access when data source permissions are not enforced")

	return map[int64]map[string][]string{1: grouped}
}

func grantsRole(grants []string, role org.RoleType) bool {
	for _, grant := range grants {
		if grant == string(role) {
			return true
		}
	}
	return false
}

func disclosedCredentials(resp *http.Response, body []byte, secrets map[string]string) []string {
	var disclosed []string
	for name, secret := range secrets {
		if secret == "" || !responseContains(resp, body, secret) {
			continue
		}
		disclosed = append(disclosed, name)
	}
	sort.Strings(disclosed)
	return disclosed
}

func responseContains(resp *http.Response, body []byte, secret string) bool {
	if bytes.Contains(body, []byte(secret)) {
		return true
	}
	for name, values := range resp.Header {
		if bytes.Contains([]byte(name), []byte(secret)) {
			return true
		}
		for _, value := range values {
			if bytes.Contains([]byte(value), []byte(secret)) {
				return true
			}
		}
	}
	return false
}

type allowDataSourceRequestValidator struct{}

func (allowDataSourceRequestValidator) Validate(string, map[string]any, *http.Request) error {
	return nil
}
