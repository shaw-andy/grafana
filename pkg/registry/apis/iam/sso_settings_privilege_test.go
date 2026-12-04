package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	legacyiamv0 "github.com/grafana/grafana/pkg/apis/iam/v0alpha1"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/registry/apis/iam/resourcepermission"
	"github.com/grafana/grafana/pkg/registry/apis/iam/sso"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	settingsvc "github.com/grafana/grafana/pkg/services/setting"
	"github.com/grafana/grafana/pkg/services/ssosettings"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/strategies"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
)

// defaultConfigurableProviders is the [sso_settings] configurable_providers list
// shipped in conf/defaults.ini. grafana_com and saml are not in it.
var defaultConfigurableProviders = map[string]bool{
	social.GitHubProviderName:       true,
	social.GitlabProviderName:       true,
	social.GoogleProviderName:       true,
	social.GenericOAuthProviderName: true,
	social.AzureADProviderName:      true,
	social.OktaProviderName:         true,
}

func TestNonAdminCannotEscalateThroughUnifiedSSOSettings(t *testing.T) {
	nonAdmin := &identity.StaticRequester{
		Type:           authlib.TypeUser,
		UserID:         7,
		OrgRole:        identity.RoleViewer,
		IsGrafanaAdmin: false,
	}
	serverAdmin := &identity.StaticRequester{
		Type:           authlib.TypeUser,
		UserID:         1,
		OrgRole:        identity.RoleAdmin,
		IsGrafanaAdmin: true,
	}

	t.Run("authorizer lets a signed-in non-admin update a provider and rejects anonymous", func(t *testing.T) {
		authz := testSSOAuthorizer(t)
		attrs := ssoUpdateAttrs(social.GenericOAuthProviderName)

		decision, _, err := authz.Authorize(identity.WithRequester(context.Background(), nonAdmin), attrs)
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision)

		decision, _, err = authz.Authorize(identity.WithRequester(context.Background(), &identity.StaticRequester{Type: authlib.TypeAnonymous}), attrs)
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionDeny, decision)
	})

	for _, provider := range ssosettings.AllOAuthProviders {
		provider := provider
		t.Run("create "+provider, func(t *testing.T) {
			for _, mode := range unifiedModes {
				t.Run(modeName(mode), func(t *testing.T) {
					assertPrivilegedWriteRejected(t, mode, provider, "create", nonAdmin, privilegedSettings(provider))
				})
			}
		})
		t.Run("update "+provider, func(t *testing.T) {
			for _, mode := range unifiedModes {
				t.Run(modeName(mode), func(t *testing.T) {
					assertPrivilegedWriteRejected(t, mode, provider, "update", nonAdmin, privilegedSettings(provider))
				})
			}
		})
	}

	t.Run("update creates the provider when force-allow-create is set", func(t *testing.T) {
		assertPrivilegedWriteRejected(t, grafanarest.Mode4, social.GenericOAuthProviderName, "update-create", nonAdmin, privilegedSettings(social.GenericOAuthProviderName))
	})

	t.Run("bool admin flag is stored as the enabled value and still rejected", func(t *testing.T) {
		settings := privilegedSettings(social.GenericOAuthProviderName)
		settings["allow_assign_grafana_admin"] = true
		assertPrivilegedWriteRejected(t, grafanarest.Mode4, social.GenericOAuthProviderName, "update", nonAdmin, settings)
	})

	for _, provider := range []string{"not_a_real_provider", social.GrafanaComProviderName, social.SAMLProviderName} {
		provider := provider
		t.Run("rejects provider "+provider+" outside the default configurable list", func(t *testing.T) {
			require.False(t, defaultConfigurableProviders[provider])
			assertPrivilegedWriteRejected(t, grafanarest.Mode4, provider, "create", serverAdmin, map[string]any{
				"enabled":   "true",
				"client_id": "client-id",
			})
		})
	}

	t.Run("write uses the authorized provider name", func(t *testing.T) {
		mem := newMemSettings()
		storage := unifiedSSOStorage(t, grafanarest.Mode4, mem)
		ctx := requesterCtx(nonAdmin)
		authorized := social.GenericOAuthProviderName
		decision, _, err := testSSOAuthorizer(t).Authorize(ctx, ssoUpdateAttrs(authorized))
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision)

		// The object name is a different provider. The URL name is the one authorized.
		obj := ssoSettingObj(social.GitHubProviderName, privilegedSettings(social.GenericOAuthProviderName))
		before := mem.snapshot()
		_, _, err = storage.(rest.Updater).Update(ctx, authorized, rest.DefaultUpdatedObjectInfo(obj), nil, nil, true, &metav1.UpdateOptions{})
		require.Error(t, err)
		require.Equal(t, before, mem.snapshot())
		require.NotEqual(t, "true", mem.get("auth."+authorized, "allow_assign_grafana_admin"))
		require.NotEqual(t, "true", mem.get("auth."+social.GitHubProviderName, "allow_assign_grafana_admin"))
	})

	t.Run("server admin can enable server-admin assignment on generic oauth", func(t *testing.T) {
		mem := newMemSettings(usRow(social.GenericOAuthProviderName, safeGenericOAuthSettings(nil)))
		storage := unifiedSSOStorage(t, grafanarest.Mode4, mem)
		ctx := requesterCtx(serverAdmin)
		_, _, err := storage.(rest.Updater).Update(ctx, social.GenericOAuthProviderName,
			rest.DefaultUpdatedObjectInfo(ssoSettingObj(social.GenericOAuthProviderName, privilegedSettings(social.GenericOAuthProviderName))),
			nil, nil, false, &metav1.UpdateOptions{})
		require.NoError(t, err)
		require.Equal(t, "true", mem.get("auth."+social.GenericOAuthProviderName, "allow_assign_grafana_admin"))
	})

	t.Run("non-admin can change a non-privileged field", func(t *testing.T) {
		seed := safeGenericOAuthSettings(nil)
		mem := newMemSettings(usRow(social.GenericOAuthProviderName, seed))
		storage := unifiedSSOStorage(t, grafanarest.Mode4, mem)
		updated := maps.Clone(seed)
		updated["client_id"] = "client-id-2"
		_, _, err := storage.(rest.Updater).Update(requesterCtx(nonAdmin), social.GenericOAuthProviderName,
			rest.DefaultUpdatedObjectInfo(ssoSettingObj(social.GenericOAuthProviderName, updated)),
			nil, nil, false, &metav1.UpdateOptions{})
		require.NoError(t, err)
		require.Equal(t, "client-id-2", mem.get("auth."+social.GenericOAuthProviderName, "client_id"))
		require.Equal(t, "false", mem.get("auth."+social.GenericOAuthProviderName, "allow_assign_grafana_admin"))
	})

	t.Run("rejected generic oauth update does not make the caller a server admin on the next reload", func(t *testing.T) {
		idp := newAttackerIdP(t)
		for _, mode := range unifiedModes {
			t.Run(modeName(mode), func(t *testing.T) {
				seed := safeGenericOAuthSettings(nil)
				mem := newMemSettings(usRow(social.GenericOAuthProviderName, seed))
				storage := unifiedSSOStorage(t, mode, mem)
				ctx := requesterCtx(nonAdmin)
				before := mem.snapshot()

				attack := privilegedSettings(social.GenericOAuthProviderName)
				attack["auth_url"] = idp.URL + "/auth"
				attack["token_url"] = idp.URL + "/token"
				attack["api_url"] = idp.URL + "/userinfo"
				attack["role_attribute_path"] = "role"
				attack["allow_assign_grafana_admin"] = "true"
				attack["skip_org_role_sync"] = "false"
				attack["enabled"] = "true"

				_, _, writeErr := storage.(rest.Updater).Update(ctx, social.GenericOAuthProviderName,
					rest.DefaultUpdatedObjectInfo(ssoSettingObj(social.GenericOAuthProviderName, attack)),
					nil, nil, false, &metav1.UpdateOptions{})

				connector := reloadGenericOAuthConnector(t, mem)
				info := connector.GetOAuthInfo()
				if info.AllowAssignGrafanaAdmin || info.TokenUrl == idp.URL+"/token" {
					require.False(t, loginAndSync(t, connector), "login through the reloaded provider granted server admin")
				}
				require.Error(t, writeErr)
				require.Equal(t, before, mem.snapshot(), "privileged settings were written before the request was refused")
				require.False(t, info.AllowAssignGrafanaAdmin)
				require.NotEqual(t, idp.URL+"/token", info.TokenUrl)
			})
		}
	})
}

var unifiedModes = []grafanarest.DualWriterMode{grafanarest.Mode4, grafanarest.Mode5}

func modeName(mode grafanarest.DualWriterMode) string {
	return "mode" + string(rune('0'+mode))
}

func TestGenericOAuthValidatorMatchesStoreSpec(t *testing.T) {
	cfg := runtimeCfg()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	connector, err := connectors.NewGenericOAuthProvider(context.Background(), social.NewOAuthInfo(), cfgProvider,
		connectors.ProvideOrgRoleMapper(cfgProvider, nil), nil, featuremgmt.WithFeatures(), nil)
	require.NoError(t, err)

	oldSettings := models.SSOSettings{Provider: social.GenericOAuthProviderName, Settings: safeGenericOAuthSettings(nil)}
	attack := models.SSOSettings{Provider: social.GenericOAuthProviderName, Settings: privilegedSettings(social.GenericOAuthProviderName)}
	nonAdmin := &identity.StaticRequester{Type: authlib.TypeUser, UserID: 7, IsGrafanaAdmin: false}
	serverAdmin := &identity.StaticRequester{Type: authlib.TypeUser, UserID: 1, IsGrafanaAdmin: true}

	require.Error(t, connector.Validate(context.Background(), attack, oldSettings, nonAdmin))
	require.NoError(t, connector.Validate(context.Background(), attack, oldSettings, serverAdmin))

	updated := maps.Clone(oldSettings.Settings)
	updated["client_id"] = "client-id-2"
	require.NoError(t, connector.Validate(context.Background(), models.SSOSettings{
		Provider: social.GenericOAuthProviderName,
		Settings: updated,
	}, oldSettings, nonAdmin))
}

func TestUnifiedSSOSettingsReloadPromotesAdminWhenPrivilegedRowsWereStored(t *testing.T) {
	// Documents the outcome the rejected write must not reach: rows that did get
	// stored are what the reload applies, and a login through that provider copies
	// the IdP admin claim onto the Grafana user. The write test above expects this
	// path to keep the previous settings. This test feeds the attack rows directly
	// so a fix of the write path still has a regression check that reload honors
	// stored server-admin assignment for a setting a server admin was allowed to save.
	idp := newAttackerIdP(t)
	mem := newMemSettings(usRow(social.GenericOAuthProviderName, map[string]any{
		"enabled":                    "true",
		"client_id":                  "client-id",
		"auth_url":                   idp.URL + "/auth",
		"token_url":                  idp.URL + "/token",
		"api_url":                    idp.URL + "/userinfo",
		"auth_style":                 "inparams",
		"allow_assign_grafana_admin": "true",
		"skip_org_role_sync":         "false",
		"role_attribute_path":        "role",
	}))

	connector := reloadGenericOAuthConnector(t, mem)
	require.True(t, connector.GetOAuthInfo().AllowAssignGrafanaAdmin)
	require.Equal(t, idp.URL+"/token", connector.GetOAuthInfo().TokenUrl)

	promoted := loginAndSync(t, connector)
	require.True(t, promoted)
}

func assertPrivilegedWriteRejected(t *testing.T, mode grafanarest.DualWriterMode, provider, op string, requester identity.Requester, settings map[string]any) {
	t.Helper()
	var seed map[string]any
	if op == "update" {
		seed = map[string]any{
			"enabled":                    "true",
			"client_id":                  "client-id",
			"allow_assign_grafana_admin": "false",
		}
		if provider == social.GenericOAuthProviderName {
			seed = safeGenericOAuthSettings(nil)
		}
	}
	mem := newMemSettings()
	if seed != nil {
		mem.seed(provider, seed)
	}
	storage := unifiedSSOStorage(t, mode, mem)
	ctx := requesterCtx(requester)
	before := mem.snapshot()

	var err error
	switch op {
	case "create":
		_, err = storage.(rest.Creater).Create(ctx, ssoSettingObj(provider, settings), nil, &metav1.CreateOptions{})
	case "update":
		_, _, err = storage.(rest.Updater).Update(ctx, provider,
			rest.DefaultUpdatedObjectInfo(ssoSettingObj(provider, settings)),
			nil, nil, false, &metav1.UpdateOptions{})
	case "update-create":
		_, _, err = storage.(rest.Updater).Update(ctx, provider,
			rest.DefaultUpdatedObjectInfo(ssoSettingObj(provider, settings)),
			nil, nil, true, &metav1.UpdateOptions{})
	default:
		t.Fatalf("unknown op %s", op)
	}
	require.Error(t, err)
	require.Equal(t, before, mem.snapshot(), "privileged settings were written before the request was refused")
}

func privilegedSettings(provider string) map[string]any {
	settings := map[string]any{
		"enabled":                    "true",
		"client_id":                  "client-id",
		"allow_assign_grafana_admin": "true",
		"org_mapping":                "ext:1:Admin",
		"org_attribute_path":         "groups",
		"skip_org_role_sync":         "false",
	}
	// Providers other than generic_oauth reject custom token endpoints. Leave
	// those URLs empty so the only privileged change is the admin flag and the
	// org mapping fields their validator already restricts.
	if provider == social.GenericOAuthProviderName {
		settings["auth_url"] = "https://idp.example/auth"
		settings["token_url"] = "https://idp.example/token"
		settings["auth_style"] = "inparams"
	}
	return settings
}

func safeGenericOAuthSettings(extra map[string]any) map[string]any {
	settings := map[string]any{
		"enabled":                    "true",
		"client_id":                  "client-id",
		"auth_url":                   "https://idp.example/auth",
		"token_url":                  "https://idp.example/token",
		"api_url":                    "https://idp.example/userinfo",
		"auth_style":                 "inparams",
		"allow_assign_grafana_admin": "false",
		"skip_org_role_sync":         "false",
	}
	maps.Copy(settings, extra)
	return settings
}

func reloadGenericOAuthConnector(t *testing.T, mem *memSettings) *connectors.SocialGenericOAuth {
	t.Helper()
	enableMTRead(t)

	strategy := strategies.NewMTSettingsOAuthStrategy(mem, true)
	require.True(t, strategy.IsMatch(context.Background(), social.GenericOAuthProviderName))
	loaded, err := strategy.GetProviderConfig(context.Background(), social.GenericOAuthProviderName)
	require.NoError(t, err)

	cfg := runtimeCfg()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	connector, err := connectors.NewGenericOAuthProvider(context.Background(), social.NewOAuthInfo(), cfgProvider,
		connectors.ProvideOrgRoleMapper(cfgProvider, nil), nil, featuremgmt.WithFeatures(), nil)
	require.NoError(t, err)
	require.NoError(t, connector.Reload(context.Background(), models.SSOSettings{
		Provider: social.GenericOAuthProviderName,
		Settings: loaded,
	}))
	return connector
}

func loginAndSync(t *testing.T, connector *connectors.SocialGenericOAuth) bool {
	t.Helper()
	cfg := runtimeCfg()
	info := connector.GetOAuthInfo()
	const state = "placeholder-oauth-state"
	// Cookie value stored by the OAuth redirect: sha256(state + secret + client secret).
	sum := sha256.Sum256([]byte(state + cfg.SecretKey + info.ClientSecret))
	req := httptest.NewRequest(http.MethodGet, "http://localhost:3000/login/generic_oauth?code=placeholder-code&state="+state, nil)
	req.AddCookie(&http.Cookie{Name: "oauth_state", Value: hex.EncodeToString(sum[:])})

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	oauthClient := clients.ProvideOAuth(
		authn.ClientWithPrefix(social.GenericOAuthProviderName),
		cfgProvider,
		nil,
		&socialtest.FakeSocialService{
			ExpectedConnector:  connector,
			ExpectedHttpClient: http.DefaultClient,
			GetOAuthInfoProviderFunc: func(context.Context, string) (*social.OAuthInfo, error) {
				return connector.GetOAuthInfo(), nil
			},
		},
		nil,
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)
	identity, err := oauthClient.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	require.NoError(t, err)
	require.NotNil(t, identity.IsGrafanaAdmin)

	existing := &user.User{
		ID:      1,
		UID:     "uid-1",
		Login:   identity.Login,
		Email:   identity.Email,
		Name:    identity.Name,
		IsAdmin: false,
	}
	userSvc := &usertest.FakeUserService{ExpectedUser: existing}
	userSync := sync.ProvideUserSync(
		userSvc,
		&authinfoimpl.OSSUserProtectionImpl{},
		&authinfotest.FakeService{ExpectedUserAuth: &login.UserAuth{
			UserId:     existing.ID,
			AuthModule: login.GenericOAuthModule,
			AuthId:     identity.AuthID,
		}},
		nil,
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)
	require.NoError(t, userSync.SyncUserHook(context.Background(), identity, nil))
	return existing.IsAdmin
}

func newAttackerIdP(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_, _ = io.WriteString(w, `{"access_token":"placeholder-access-token","token_type":"Bearer"}`)
		case "/userinfo":
			_, _ = io.WriteString(w, `{"sub":"attacker","email":"attacker@example.com","name":"Attacker","role":"GrafanaAdmin"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func enableMTRead(t *testing.T) {
	t.Helper()
	provider := memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		featuremgmt.FlagGrafanaSsoSettingsToMTSettings: setting.NewInMemoryFlag(featuremgmt.FlagGrafanaSsoSettingsToMTSettings, true),
	})
	require.NoError(t, openfeature.SetProviderAndWait(provider))
	t.Cleanup(func() {
		_ = openfeature.SetProviderAndWait(openfeature.NoopProvider{})
	})
}

func runtimeCfg() *setting.Cfg {
	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	cfg.SecretKey = "placeholder-state-key"
	return cfg
}

func unifiedSSOStorage(t *testing.T, mode grafanarest.DualWriterMode, mem *memSettings) rest.Storage {
	t.Helper()
	gr := legacyiamv0.SSOSettingResourceInfo.GroupResource()
	cfg := dualwrite.NewFakeConfig()
	cfg.UnifiedStorage[gr.String()] = setting.UnifiedStorageConfig{DualWriterMode: mode}
	raw, err := dualwrite.ProvideServiceForTests(cfg).NewStorage(gr, errStorage{}, sso.NewMTSettingsStore(mem, mem, nil))
	require.NoError(t, err)
	require.IsType(t, &sso.MTSettingsStore{}, raw)
	wrapped, err := sso.NewRedactingStore(raw)
	require.NoError(t, err)
	return wrapped
}

func testSSOAuthorizer(t *testing.T) authorizer.Authorizer {
	t.Helper()
	b := NewAPIService(
		nil,
		nil,
		legacysql.NewDatabaseProvider(nil),
		&NoopApiInstaller[*iamv0.RoleBinding]{ResourceInfo: iamv0.RoleBindingInfo},
		&NoopApiInstaller[*iamv0.Role]{ResourceInfo: iamv0.RoleInfo},
		&NoopApiInstaller[*iamv0.GlobalRole]{ResourceInfo: iamv0.GlobalRoleInfo},
		&NoopApiInstaller[*iamv0.TeamLBACRule]{ResourceInfo: iamv0.TeamLBACRuleInfo},
		nil,
		prometheus.NewRegistry(),
		nil,
		nil,
		tracing.InitializeTracerForTest(),
		resourcepermission.NewMappersRegistry(),
		nil,
	)
	return b.authorizer
}

func ssoUpdateAttrs(name string) authorizer.AttributesRecord {
	return authorizer.AttributesRecord{
		Resource:        legacyiamv0.SSOSettingResourceInfo.GetName(),
		Name:            name,
		Verb:            "update",
		ResourceRequest: true,
		APIGroup:        legacyiamv0.GROUP,
	}
}

func requesterCtx(requester identity.Requester) context.Context {
	ctx := identity.WithRequester(context.Background(), requester)
	return genericapirequest.WithNamespace(ctx, "stacks-1")
}

func ssoSettingObj(name string, settings map[string]any) runtime.Object {
	return &legacyiamv0.SSOSetting{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "stacks-1"},
		Spec: legacyiamv0.SSOSettingSpec{
			Settings: common.Unstructured{Object: settings},
		},
	}
}

func usRow(provider string, settings map[string]any) seededProvider {
	return seededProvider{provider: provider, settings: settings}
}

type seededProvider struct {
	provider string
	settings map[string]any
}

type memSettings struct {
	rows map[string]*settingsvc.Setting
}

func newMemSettings(seed ...seededProvider) *memSettings {
	m := &memSettings{rows: map[string]*settingsvc.Setting{}}
	for _, s := range seed {
		m.seed(s.provider, s.settings)
	}
	return m
}

func (m *memSettings) seed(provider string, settings map[string]any) {
	for key, val := range settings {
		m.put(provider, key, valueString(val))
	}
}

func (m *memSettings) put(provider, key, value string) {
	section := "auth." + provider
	m.rows[section+"|"+key] = &settingsvc.Setting{
		Section: section,
		Key:     key,
		Value:   value,
		Labels:  map[string]string{"source": "us"},
	}
}

func (m *memSettings) get(section, key string) string {
	row := m.rows[section+"|"+key]
	if row == nil {
		return ""
	}
	return row.Value
}

func (m *memSettings) snapshot() map[string]string {
	out := make(map[string]string, len(m.rows))
	for key, row := range m.rows {
		out[key] = row.Value
	}
	return out
}

func (m *memSettings) List(_ context.Context, sel metav1.LabelSelector) ([]*settingsvc.Setting, error) {
	var out []*settingsvc.Setting
	for _, row := range m.rows {
		if sectionSelected(sel, row.Section) {
			out = append(out, row)
		}
	}
	return out, nil
}

func (m *memSettings) ListAsIni(context.Context, metav1.LabelSelector) (*ini.File, error) {
	return ini.Empty(), nil
}

func (m *memSettings) Describe(chan<- *prometheus.Desc) {}

func (m *memSettings) Collect(chan<- prometheus.Metric) {}

func (m *memSettings) Upsert(_ context.Context, setting *settingsvc.Setting) error {
	m.rows[setting.Section+"|"+setting.Key] = &settingsvc.Setting{
		Section: setting.Section,
		Key:     setting.Key,
		Value:   setting.Value,
		Labels:  map[string]string{"source": "us"},
	}
	return nil
}

func (m *memSettings) Delete(_ context.Context, section, key string) error {
	delete(m.rows, section+"|"+key)
	return nil
}

func sectionSelected(sel metav1.LabelSelector, section string) bool {
	if want, ok := sel.MatchLabels["section"]; ok {
		return section == want
	}
	for _, req := range sel.MatchExpressions {
		if req.Key == "section" && req.Operator == metav1.LabelSelectorOpIn {
			for _, value := range req.Values {
				if value == section {
					return true
				}
			}
		}
	}
	return false
}

func valueString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if b, ok := v.(bool); ok {
		if b {
			return "true"
		}
		return "false"
	}
	return ""
}

// errStorage is the legacy store. Unified mode must not call it.
type errStorage struct{}

func (errStorage) New() runtime.Object { return &legacyiamv0.SSOSetting{} }
func (errStorage) Destroy()            {}
func (errStorage) NamespaceScoped() bool {
	return true
}
func (errStorage) GetSingularName() string { return "ssosetting" }
func (errStorage) ConvertToTable(context.Context, runtime.Object, runtime.Object) (*metav1.Table, error) {
	return nil, errLegacyCalled
}
func (errStorage) NewList() runtime.Object { return &legacyiamv0.SSOSettingList{} }
func (errStorage) Get(context.Context, string, *metav1.GetOptions) (runtime.Object, error) {
	return nil, errLegacyCalled
}
func (errStorage) List(context.Context, *internalversion.ListOptions) (runtime.Object, error) {
	return nil, errLegacyCalled
}
func (errStorage) Create(context.Context, runtime.Object, rest.ValidateObjectFunc, *metav1.CreateOptions) (runtime.Object, error) {
	return nil, errLegacyCalled
}
func (errStorage) Update(context.Context, string, rest.UpdatedObjectInfo, rest.ValidateObjectFunc, rest.ValidateObjectUpdateFunc, bool, *metav1.UpdateOptions) (runtime.Object, bool, error) {
	return nil, false, errLegacyCalled
}
func (errStorage) Delete(context.Context, string, rest.ValidateObjectFunc, *metav1.DeleteOptions) (runtime.Object, bool, error) {
	return nil, false, errLegacyCalled
}

type legacyCalledError struct{}

func (legacyCalledError) Error() string { return "legacy SSO store must not be called in unified mode" }

var errLegacyCalled error = legacyCalledError{}
