package userimpl_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	ssoModels "github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/strategies"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

const googleLegacyUserInfoURL = "https://www.googleapis.com/oauth2/v1/userinfo"

type googleIdentitySource int

const (
	googleIdentityFromIDToken googleIdentitySource = iota
	googleIdentityFromUserInfo
	googleIdentityFromLegacyUserInfo
)

type googleLoginCase struct {
	name string
	// nil leaves the shipped validate_hd value in place.
	validateHD *bool
	// nil leaves the case's allowedDomains value. Pointer distinguishes "unset" from empty.
	allowedDomains *string
	email          string
	emailVerified  bool
	// nil omits the hd claim. A pointer to "" sends an empty claim.
	hd     *string
	source googleIdentitySource
	// When set, the connector is reloaded with this validate_hd value after it is built from ini.
	reloadValidateHD *bool
	wantOrgMember    bool
}

func TestGoogleLoginHostedDomainRestriction(t *testing.T) {
	allowed := "mycompany.com"
	otherHD := "gmail.com"
	matchingHD := "mycompany.com"
	matchingHDDifferentCase := "MyCompany.com"
	validateHDOff := false
	validateHDOn := true
	noDomains := ""

	cases := []googleLoginCase{
		{
			name:          "default validate_hd rejects a verified allowed-domain email with no hosted-domain claim",
			email:         "outsider@mycompany.com",
			emailVerified: true,
			source:        googleIdentityFromIDToken,
		},
		{
			name:          "default validate_hd rejects a verified allowed-domain email whose hosted-domain claim is a different domain",
			email:         "outsider@mycompany.com",
			emailVerified: true,
			hd:            &otherHD,
			source:        googleIdentityFromIDToken,
		},
		{
			name:          "explicit validate_hd true rejects a missing hosted-domain claim",
			validateHD:    &validateHDOn,
			email:         "outsider@mycompany.com",
			emailVerified: true,
			source:        googleIdentityFromIDToken,
		},
		{
			name:          "userinfo fallback rejects a missing hosted-domain claim when validate_hd is left at the default",
			email:         "outsider@mycompany.com",
			emailVerified: true,
			source:        googleIdentityFromUserInfo,
		},
		{
			name:          "legacy userinfo rejects a missing hosted-domain claim when validate_hd is left at the default",
			email:         "outsider@mycompany.com",
			emailVerified: true,
			source:        googleIdentityFromLegacyUserInfo,
		},
		{
			name:             "reloading validate_hd to true rejects a missing hosted-domain claim",
			validateHD:       &validateHDOff,
			reloadValidateHD: &validateHDOn,
			email:            "outsider@mycompany.com",
			emailVerified:    true,
			source:           googleIdentityFromIDToken,
		},
		{
			name:          "matching hosted-domain claim signs the user up as the default organization viewer",
			email:         "member@mycompany.com",
			emailVerified: true,
			hd:            &matchingHD,
			source:        googleIdentityFromIDToken,
			wantOrgMember: true,
		},
		{
			name:          "hosted-domain comparison accepts a different case of the allowed domain",
			email:         "member@mycompany.com",
			emailVerified: true,
			hd:            &matchingHDDifferentCase,
			source:        googleIdentityFromIDToken,
			wantOrgMember: true,
		},
		{
			name:          "allowed-domain email comparison is case insensitive when the hosted-domain claim matches",
			email:         "member@MYCOMPANY.COM",
			emailVerified: true,
			hd:            &matchingHD,
			source:        googleIdentityFromIDToken,
			wantOrgMember: true,
		},
		{
			name:          "validate_hd false admits an allowed-domain email that has no hosted-domain claim",
			validateHD:    &validateHDOff,
			email:         "outsider@mycompany.com",
			emailVerified: true,
			source:        googleIdentityFromIDToken,
			wantOrgMember: true,
		},
		{
			name:          "validate_hd false still rejects an email outside allowed domains",
			validateHD:    &validateHDOff,
			email:         "outsider@gmail.com",
			emailVerified: true,
			hd:            &otherHD,
			source:        googleIdentityFromIDToken,
		},
		{
			name:           "empty allowed domains does not require a hosted-domain claim",
			allowedDomains: &noDomains,
			email:          "anyone@gmail.com",
			emailVerified:  true,
			source:         googleIdentityFromIDToken,
			wantOrgMember:  true,
		},
		{
			name:          "email outside allowed domains is not signed up even when the hosted-domain claim matches the list",
			email:         "outsider@gmail.com",
			emailVerified: true,
			hd:            &matchingHD,
			source:        googleIdentityFromIDToken,
		},
		{
			name:          "unverified email is not signed up",
			email:         "outsider@mycompany.com",
			emailVerified: false,
			hd:            &matchingHD,
			source:        googleIdentityFromIDToken,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allowedDomains := allowed
			if tc.allowedDomains != nil {
				allowedDomains = *tc.allowedDomains
			}
			inserted := completeGoogleLogin(t, tc, allowedDomains)
			if tc.wantOrgMember {
				require.NotNil(t, inserted, "login must create an organization membership")
				require.Equal(t, org.RoleViewer, inserted.Role)
				require.Equal(t, int64(1), inserted.OrgID)
				return
			}
			require.Nil(t, inserted, "login must not create an organization membership")
		})
	}
}

func completeGoogleLogin(t *testing.T, tc googleLoginCase, allowedDomains string) *org.OrgUser {
	t.Helper()

	sub := "google-subject"
	stub := newGoogleIdentityStub(t, tc, sub)
	t.Cleanup(stub.server.Close)

	cfg := loadShippedGrafanaConfig(t)
	cfg.SecretKey = "placeholder-secret-key"
	require.True(t, cfg.AutoAssignOrg)
	require.Equal(t, string(org.RoleViewer), cfg.AutoAssignOrgRole)
	require.Equal(t, 1, cfg.AutoAssignOrgId)
	require.False(t, cfg.OAuthAllowInsecureEmailLookup)

	section := cfg.Raw.Section("auth.google")
	section.Key("enabled").SetValue("true")
	section.Key("allowed_domains").SetValue(allowedDomains)
	section.Key("hosted_domain").SetValue("mycompany.com")
	section.Key("client_id").SetValue("placeholder-client-id")
	section.Key("client_secret").SetValue("placeholder-client-secret")
	section.Key("token_url").SetValue(stub.server.URL + "/token")
	section.Key("auth_url").SetValue(stub.server.URL + "/auth")
	switch tc.source {
	case googleIdentityFromLegacyUserInfo:
		section.Key("api_url").SetValue(googleLegacyUserInfoURL)
	default:
		section.Key("api_url").SetValue(stub.server.URL + "/userinfo")
	}
	if tc.validateHD != nil {
		section.Key("validate_hd").SetValue(strconv.FormatBool(*tc.validateHD))
	}

	providerCfg := configProvider(t, cfg)
	strategy := strategies.NewOAuthStrategy(providerCfg)
	settings, err := strategy.GetProviderConfig(context.Background(), social.GoogleProviderName)
	require.NoError(t, err)
	info, err := connectors.CreateOAuthInfoFromKeyValues(settings)
	require.NoError(t, err)
	require.True(t, info.Enabled)
	require.True(t, info.AllowSignup)
	require.True(t, info.SkipOrgRoleSync)
	require.False(t, info.ValidateIDToken)

	connector := mustNewGoogleConnector(t, info, cfg)
	if tc.reloadValidateHD != nil {
		reloaded := copySettings(settings)
		reloaded["validate_hd"] = *tc.reloadValidateHD
		require.NoError(t, connector.Reload(context.Background(), ssoModels.SSOSettings{Settings: reloaded}))
	}

	const state = "test-state"
	req := httptest.NewRequest(http.MethodGet, "https://grafana.example/login/google?code=placeholder-auth-code&state="+state, nil)
	req.AddCookie(&http.Cookie{
		Name:  "oauth_state",
		Value: hashOAuthState(state, cfg.SecretKey, info.ClientSecret),
	})
	if info.UsePKCE {
		req.AddCookie(&http.Cookie{Name: "oauth_code_verifier", Value: "placeholder-pkce-verifier"})
	}

	socialSvc := &socialtest.FakeSocialService{
		ExpectedAuthInfoProvider: info,
		ExpectedConnector:        connector,
		ExpectedHttpClient: &http.Client{
			Transport: stub.transport,
		},
	}
	oauthClient := clients.ProvideOAuth(
		authn.ClientWithPrefix(social.GoogleProviderName),
		providerCfg,
		nil,
		socialSvc,
		nil,
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)

	identity, authErr := oauthClient.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	if authErr != nil || identity == nil {
		return nil
	}
	require.Equal(t, login.GoogleAuthModule, identity.AuthenticatedBy)
	require.True(t, identity.ClientParams.AllowSignUp)
	require.True(t, identity.ClientParams.SyncUser)
	require.Nil(t, identity.ClientParams.LookUpParams.Email)
	require.Empty(t, identity.OrgRoles)

	return signUpGoogleIdentity(t, cfg, identity)
}

func signUpGoogleIdentity(t *testing.T, cfg *setting.Cfg, identity *authn.Identity) *org.OrgUser {
	t.Helper()

	var inserted *org.OrgUser
	orgService := &orgtest.FakeOrgService{
		ExpectedOrgUserID: int64(cfg.AutoAssignOrgId),
		InsertOrgUserFn: func(_ context.Context, orgUser *org.OrgUser) (int64, error) {
			copied := *orgUser
			inserted = &copied
			return 1, nil
		},
	}
	sqlStore := db.InitTestDB(t)
	userService, err := userimpl.NewLegacyService(
		legacysql.NewDatabaseProvider(sqlStore),
		orgService,
		cfg,
		teamtest.NewFakeService(),
		localcache.ProvideService(),
		tracing.InitializeTracerForTest(),
		quotatest.New(false, nil),
		supportbundlestest.NewFakeBundleService(),
	)
	require.NoError(t, err)

	userSync := sync.ProvideUserSync(
		userService,
		&authinfoimpl.OSSUserProtectionImpl{},
		&authinfotest.FakeService{
			ExpectedError: user.ErrUserNotFound,
			SetAuthInfoFn: func(context.Context, *login.SetAuthInfoCommand) error { return nil },
		},
		quotatest.New(false, nil),
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)
	require.NoError(t, userSync.SyncUserHook(context.Background(), identity, nil))
	return inserted
}

type googleIdentityStub struct {
	server    *httptest.Server
	transport http.RoundTripper
}

func newGoogleIdentityStub(t *testing.T, tc googleLoginCase, sub string) googleIdentityStub {
	t.Helper()

	claims := map[string]any{
		"sub":            sub,
		"email":          tc.email,
		"email_verified": tc.emailVerified,
		"name":           "Outsider",
	}
	if tc.hd != nil {
		claims["hd"] = *tc.hd
	}

	var idToken string
	if tc.source == googleIdentityFromIDToken {
		idToken = unsignedJWT(t, claims)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			body := map[string]any{
				"access_token":  "placeholder-access-token",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "placeholder-refresh-token",
			}
			if idToken != "" {
				body["id_token"] = idToken
			}
			require.NoError(t, json.NewEncoder(w).Encode(body))
		case "/userinfo":
			require.NoError(t, json.NewEncoder(w).Encode(claims))
		default:
			http.NotFound(w, r)
		}
	}))

	legacyBody := map[string]any{
		"id":             sub,
		"email":          tc.email,
		"verified_email": tc.emailVerified,
		"name":           "Outsider",
	}
	if tc.hd != nil {
		legacyBody["hd"] = *tc.hd
	}
	legacyRaw, err := json.Marshal(legacyBody)
	require.NoError(t, err)

	transport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.String(), googleLegacyUserInfoURL) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.Write(legacyRaw)
			return rec.Result(), nil
		}
		return http.DefaultTransport.RoundTrip(req)
	})

	return googleIdentityStub{server: server, transport: transport}
}

func unsignedJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := base64.RawURLEncoding.EncodeToString([]byte("x"))
	return header + "." + body + "." + sig
}

func configProvider(t *testing.T, cfg *setting.Cfg) configprovider.ConfigProvider {
	t.Helper()
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	return provider
}

func hashOAuthState(state, secret, seed string) string {
	sum := sha256.Sum256([]byte(state + secret + seed))
	return hex.EncodeToString(sum[:])
}

func mustNewGoogleConnector(t *testing.T, info *social.OAuthInfo, cfg *setting.Cfg) *connectors.SocialGoogle {
	t.Helper()
	providerCfg := configProvider(t, cfg)
	connector, err := connectors.NewGoogleProvider(
		context.Background(),
		info,
		providerCfg,
		connectors.ProvideOrgRoleMapper(providerCfg, orgtest.NewOrgServiceFake()),
		nil,
		featuremgmt.WithFeatures(),
		nil,
	)
	require.NoError(t, err)
	return connector
}

func loadShippedGrafanaConfig(t *testing.T) *setting.Cfg {
	t.Helper()
	path := filepath.Join(grafanaRoot(t), "conf", "defaults.ini")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	cfg, err := setting.NewCfgFromBytes(raw)
	require.NoError(t, err)
	return cfg
}

func grafanaRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "conf", "defaults.ini")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("conf/defaults.ini not found")
		}
		dir = parent
	}
}

func copySettings(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
