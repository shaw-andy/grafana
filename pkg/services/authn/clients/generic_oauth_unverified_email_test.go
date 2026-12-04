package clients_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	unverifiedCompanyEmail = "attacker@company.example"
	verifiedCompanyEmail   = "employee@company.example"
	outsideDomainEmail     = "attacker@outside.example"
)

// genericOAuthPayload is what the configured provider returns at the end of
// the authorization-code callback. Signature validation is off unless an
// administrator sets validate_id_token, so these payloads are the raw JSON
// the connector decodes.
type genericOAuthPayload struct {
	// IDToken is placed on the token response. Nil omits the ID token.
	IDToken map[string]any
	// IDTokenField overrides the token-response key. Empty uses "id_token".
	IDTokenField string
	// UserInfo is the body of api_url. Nil serves an empty object when api_url is set.
	UserInfo any
	// SkipUserInfo leaves api_url empty so only the tokens are consulted.
	SkipUserInfo bool
	// EmailsBody is served at api_url + "/emails" for the private-email fetch.
	EmailsBody any
	// AccessToken is a JWT payload. Nil uses an opaque access token.
	AccessToken map[string]any

	EmailAttributePath string
	EmailAttributeName string
	AllowedDomains     []string
}

func TestGenericOAuthUnverifiedEmailDoesNotSignUp(t *testing.T) {
	// Shipped generic OAuth has sign-up enabled and the provider disabled.
	// These cases are the callback after an administrator enables the provider.
	tests := []struct {
		name string
		// payload is the provider response for one callback.
		payload genericOAuthPayload
		// wantEmail is the address that must be stored on the new account.
		wantEmail string
		// alternateOK is a verified address that may be stored instead of
		// failing the callback, when another address in the same response is unverified.
		alternateOK string
		// forbidden is an unverified address that must not become the account.
		forbidden string
	}{
		{
			name: "id token email_verified false is not signed up on an allowed domain",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"email_verified": false,
					"name":           "Attacker",
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "userinfo email_verified false is not signed up on an allowed domain",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"email_verified": false,
					"name":           "Attacker",
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "access token email_verified false is not signed up on an allowed domain",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				AccessToken: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"email_verified": false,
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "userinfo verified_email false is not signed up on an allowed domain",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"verified_email": false,
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "email_attribute_path address with email_verified false is not signed up",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub": "attacker-sub",
					"contact": map[string]any{
						"email": unverifiedCompanyEmail,
					},
					"email_verified": false,
				},
				EmailAttributePath: "contact.email",
				AllowedDomains:     []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "attributes email with email_verified false is not signed up",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub": "attacker-sub",
					"attributes": map[string]any{
						"email:primary": []string{unverifiedCompanyEmail},
					},
					"email_verified": false,
				},
				EmailAttributeName: "email:primary",
				AllowedDomains:     []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "upn address with email_verified false is not signed up",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":            "attacker-sub",
					"upn":            unverifiedCompanyEmail,
					"email_verified": false,
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "custom id token attribute with email_verified false is not signed up",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"email_verified": false,
				},
				IDTokenField:   "oidc_id_token",
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "allowed domains require a verified address when email_verified is absent",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":   "attacker-sub",
					"email": unverifiedCompanyEmail,
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "email_verified false is not stored when allowed domains are empty",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"email_verified": false,
				},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "unverified id token email is not used when userinfo has a different verified address",
			payload: genericOAuthPayload{
				IDToken: map[string]any{
					"sub":            "attacker-sub",
					"email":          unverifiedCompanyEmail,
					"email_verified": false,
				},
				UserInfo: map[string]any{
					"sub":            "employee-sub",
					"email":          verifiedCompanyEmail,
					"email_verified": true,
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden:   unverifiedCompanyEmail,
			alternateOK: verifiedCompanyEmail,
		},
		{
			name: "private email with verified and is_confirmed false is not signed up",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub":  "attacker-sub",
					"name": "Attacker",
				},
				EmailsBody: map[string]any{
					"values": []any{
						map[string]any{
							"email":        unverifiedCompanyEmail,
							"primary":      true,
							"verified":     false,
							"is_confirmed": false,
						},
					},
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: unverifiedCompanyEmail,
		},
		{
			name: "unverified primary private email is not used when another address is verified",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub": "attacker-sub",
				},
				EmailsBody: []any{
					map[string]any{
						"email":    unverifiedCompanyEmail,
						"primary":  true,
						"verified": false,
					},
					map[string]any{
						"email":    verifiedCompanyEmail,
						"primary":  false,
						"verified": true,
					},
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden:   unverifiedCompanyEmail,
			alternateOK: verifiedCompanyEmail,
		},
		{
			name: "verified email on an allowed domain signs up in the default org as Viewer",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":            "employee-sub",
					"email":          verifiedCompanyEmail,
					"email_verified": true,
					"name":           "Employee",
				},
				AllowedDomains: []string{"company.example"},
			},
			wantEmail: verifiedCompanyEmail,
		},
		{
			name: "verified private email on an allowed domain signs up",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub": "employee-sub",
				},
				EmailsBody: []any{
					map[string]any{
						"email":        verifiedCompanyEmail,
						"primary":      true,
						"verified":     true,
						"is_confirmed": false,
					},
				},
				AllowedDomains: []string{"company.example"},
			},
			wantEmail: verifiedCompanyEmail,
		},
		{
			name: "private email confirmed without the verified field signs up",
			payload: genericOAuthPayload{
				UserInfo: map[string]any{
					"sub": "employee-sub",
				},
				EmailsBody: []any{
					map[string]any{
						"email":        verifiedCompanyEmail,
						"is_primary":   true,
						"is_confirmed": true,
					},
				},
				AllowedDomains: []string{"company.example"},
			},
			wantEmail: verifiedCompanyEmail,
		},
		{
			name: "verified email outside the allowed domain is still rejected",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":            "attacker-sub",
					"email":          outsideDomainEmail,
					"email_verified": true,
				},
				AllowedDomains: []string{"company.example"},
			},
			forbidden: outsideDomainEmail,
		},
		{
			name: "email without a verification flag signs up when allowed domains are empty",
			payload: genericOAuthPayload{
				SkipUserInfo: true,
				IDToken: map[string]any{
					"sub":   "employee-sub",
					"email": verifiedCompanyEmail,
				},
			},
			wantEmail: verifiedCompanyEmail,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity, created, err := callbackSignsUp(t, tt.payload)
			if tt.wantEmail != "" {
				require.NoError(t, err)
				requireSignedUpAs(t, identity, created, tt.wantEmail)
				return
			}

			if created != nil {
				require.NotEqual(t, tt.forbidden, created.Email)
				require.NotEqual(t, tt.forbidden, created.Login)
			}
			if err == nil {
				require.NotNil(t, identity)
				require.NotEqual(t, tt.forbidden, identity.Email)
				require.NotEqual(t, tt.forbidden, identity.Login)
				if tt.alternateOK != "" {
					requireSignedUpAs(t, identity, created, tt.alternateOK)
					return
				}
			}
			if tt.alternateOK == "" {
				require.Error(t, err)
				require.Nil(t, created)
			}
		})
	}
}

func requireSignedUpAs(t *testing.T, identity *authn.Identity, created *user.CreateUserCommand, email string) {
	t.Helper()
	require.NotNil(t, identity)
	require.Equal(t, email, identity.Email)
	require.Equal(t, email, identity.Login)
	require.True(t, identity.ClientParams.SyncUser)
	require.True(t, identity.ClientParams.AllowSignUp)
	require.Nil(t, identity.ClientParams.LookUpParams.Email)
	require.Nil(t, identity.ClientParams.LookUpParams.Login)
	require.Equal(t, org.RoleViewer, identity.OrgRoles[1])
	require.NotNil(t, created)
	require.Equal(t, email, created.Email)
	require.Equal(t, email, created.Login)
}

// callbackSignsUp runs the generic OAuth authorization-code callback and, when
// the client accepts the provider payload, the sign-up hook that creates the
// Grafana user. oauth_allow_insecure_email_lookup stays at its default, so an
// existing account is not attached by email.
func callbackSignsUp(t *testing.T, payload genericOAuthPayload) (*authn.Identity, *user.CreateUserCommand, error) {
	t.Helper()

	var userInfoBody = []byte(`{}`)
	if payload.UserInfo != nil {
		var err error
		userInfoBody, err = json.Marshal(payload.UserInfo)
		require.NoError(t, err)
	}
	var emailsBody []byte
	if payload.EmailsBody != nil {
		var err error
		emailsBody, err = json.Marshal(payload.EmailsBody)
		require.NoError(t, err)
	}

	accessToken := "opaque-access-token"
	if payload.AccessToken != nil {
		accessToken = unsignedJWT(t, payload.AccessToken)
	}
	idTokenField := payload.IDTokenField
	if idTokenField == "" {
		idTokenField = "id_token"
	}
	tokenResponse := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
	}
	if payload.IDToken != nil {
		tokenResponse[idTokenField] = unsignedJWT(t, payload.IDToken)
	}
	tokenBody, err := json.Marshal(tokenResponse)
	require.NoError(t, err)

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_, _ = w.Write(tokenBody)
		case "/userinfo/emails":
			if emailsBody == nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(emailsBody)
		case "/userinfo":
			_, _ = w.Write(userInfoBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)

	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)

	extra := map[string]string{}
	if payload.IDTokenField != "" {
		extra["id_token_attribute_name"] = payload.IDTokenField
	}
	info := &social.OAuthInfo{
		Enabled:            true,
		AllowSignup:        true,
		ClientId:           "generic-oauth-test",
		AuthUrl:            idp.URL + "/authorize",
		TokenUrl:           idp.URL + "/token",
		AllowedDomains:     payload.AllowedDomains,
		EmailAttributeName: payload.EmailAttributeName,
		EmailAttributePath: payload.EmailAttributePath,
		Extra:              extra,
		Scopes:             []string{"openid", "email", "profile"},
	}
	if !payload.SkipUserInfo {
		info.ApiUrl = idp.URL + "/userinfo"
	}

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	connector, err := connectors.NewGenericOAuthProvider(
		context.Background(),
		info,
		cfgProvider,
		connectors.ProvideOrgRoleMapper(cfgProvider, orgtest.NewOrgServiceFake()),
		nil,
		featuremgmt.WithFeatures(),
		nil,
	)
	require.NoError(t, err)

	socialSvc := &socialtest.FakeSocialService{
		ExpectedAuthInfoProvider: info,
		ExpectedConnector:        connector,
		ExpectedHttpClient:       idp.Client(),
	}
	client := clients.ProvideOAuth(
		authn.ClientWithPrefix(social.GenericOAuthProviderName),
		cfgProvider,
		nil,
		socialSvc,
		nil,
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)

	const state = "callback-state"
	req := &authn.Request{
		HTTPRequest: &http.Request{
			Header: http.Header{},
			URL:    mustParseURL(t, "http://localhost:3000/login/generic_oauth?state="+state+"&code=auth-code"),
		},
	}
	req.HTTPRequest.AddCookie(&http.Cookie{
		Name:  "oauth_state",
		Value: hashOAuthState(state, cfg.SecretKey, info.ClientSecret),
	})

	identity, err := client.Authenticate(context.Background(), req)
	if err != nil || identity == nil {
		return identity, nil, err
	}

	var created *user.CreateUserCommand
	userSvc := &usertest.FakeUserService{
		CreateFn: func(_ context.Context, cmd *user.CreateUserCommand) (*user.User, error) {
			copied := *cmd
			created = &copied
			return &user.User{ID: 42, UID: "new-user", Email: cmd.Email, Login: cmd.Login, OrgID: 1}, nil
		},
	}
	authInfo := &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound}
	// GetAuthInfo reports that this external identity is new. Persisting the
	// connection afterwards is a separate call and must succeed.
	authInfo.SetAuthInfoFn = func(context.Context, *login.SetAuthInfoCommand) error {
		return nil
	}
	userSync := sync.ProvideUserSync(
		userSvc,
		nil,
		authInfo,
		quotatest.New(false, nil),
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)
	require.NoError(t, userSync.SyncUserHook(context.Background(), identity, req))
	return identity, created, nil
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}

// hashOAuthState matches the callback state check: sha256(state + secret + client secret).
func hashOAuthState(state, secret, seed string) string {
	sum := sha256.Sum256([]byte(state + secret + seed))
	return hex.EncodeToString(sum[:])
}

func unsignedJWT(t *testing.T, payload any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	return header + "." + base64.RawURLEncoding.EncodeToString(body) + ".x"
}
