package sync

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	oktaUnverifiedEmail = "victim@example.com"
	oktaAttackerSubject = "okta-user-unverified"
)

// oktaLoginResult is the session produced by the Okta authorization-code
// callback followed by the same user and org sync hooks the server registers.
type oktaLoginResult struct {
	identity    *authn.Identity
	authErr     error
	created     []*user.CreateUserCommand
	updated     []*user.UpdateUserCommand
	linkedUsers []int64
}

func TestOktaUnverifiedEmailDoesNotAuthenticateAsExistingUser(t *testing.T) {
	victim := oktaVictimUser()

	tests := []struct {
		name            string
		validateIDToken bool
		claims          map[string]any
		insecureLookup  bool
		existingUser    bool
		skipOrgRoleSync bool
	}{
		{
			name:            "signed token with email_verified false",
			validateIDToken: true,
			insecureLookup:  true,
			existingUser:    true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"sub":            oktaAttackerSubject,
				"email":          oktaUnverifiedEmail,
				"email_verified": false,
				"name":           "Unverified User",
			},
		},
		{
			name:            "unvalidated token with email_verified false",
			validateIDToken: false,
			insecureLookup:  true,
			existingUser:    true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"sub":            oktaAttackerSubject,
				"email":          oktaUnverifiedEmail,
				"email_verified": false,
				"name":           "Unverified User",
			},
		},
		{
			name:            "email_verified claim absent",
			validateIDToken: false,
			insecureLookup:  true,
			existingUser:    true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"sub":   oktaAttackerSubject,
				"email": oktaUnverifiedEmail,
				"name":  "Unverified User",
			},
		},
		{
			name:            "preferred_username used when email is empty and unverified",
			validateIDToken: true,
			insecureLookup:  true,
			existingUser:    true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"sub":                oktaAttackerSubject,
				"email":              "",
				"preferred_username": oktaUnverifiedEmail,
				"email_verified":     false,
				"name":               "Unverified User",
			},
		},
		{
			name:            "preferred_username used when verification claim is absent",
			validateIDToken: false,
			insecureLookup:  true,
			existingUser:    true,
			skipOrgRoleSync: false,
			claims: map[string]any{
				"sub":                oktaAttackerSubject,
				"preferred_username": oktaUnverifiedEmail,
				"name":               "Unverified User",
			},
		},
		{
			name:            "default org role sync still must not adopt the existing account",
			validateIDToken: false,
			insecureLookup:  true,
			existingUser:    true,
			skipOrgRoleSync: false,
			claims: map[string]any{
				"sub":            oktaAttackerSubject,
				"email":          oktaUnverifiedEmail,
				"email_verified": false,
				"name":           "Unverified User",
			},
		},
		{
			name:            "unverified email is not stored when lookup is disabled",
			validateIDToken: false,
			insecureLookup:  false,
			existingUser:    false,
			skipOrgRoleSync: false,
			claims: map[string]any{
				"sub":            oktaAttackerSubject,
				"email":          oktaUnverifiedEmail,
				"email_verified": false,
				"name":           "Unverified User",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := completeOktaLogin(t, tt.claims, oktaLoginOptions{
				validateIDToken: tt.validateIDToken,
				insecureLookup:  tt.insecureLookup,
				skipOrgRoleSync: tt.skipOrgRoleSync,
				existing:        existingOrNil(tt.existingUser, victim),
			})

			require.NotContains(t, emailsCreated(result.created), oktaUnverifiedEmail)
			require.NotContains(t, result.linkedUsers, victim.ID)
			for _, cmd := range result.updated {
				require.NotEqual(t, victim.ID, cmd.UserID)
			}
			if result.identity != nil {
				require.NotEqual(t, oktaUnverifiedEmail, result.identity.Email)
				require.NotEqual(t, oktaUnverifiedEmail, result.identity.Login)
				gotID, err := result.identity.GetInternalID()
				require.NoError(t, err)
				require.NotEqual(t, victim.ID, gotID)
				require.False(t, result.identity.GetIsGrafanaAdmin())
				require.NotEqual(t, org.RoleAdmin, result.identity.GetOrgRole())
			}
		})
	}
}

func TestOktaVerifiedEmailCanMatchExistingUser(t *testing.T) {
	victim := oktaVictimUser()
	result := completeOktaLogin(t, map[string]any{
		"sub":            oktaAttackerSubject,
		"email":          oktaUnverifiedEmail,
		"email_verified": true,
		"name":           "Verified User",
	}, oktaLoginOptions{
		validateIDToken: true,
		insecureLookup:  true,
		skipOrgRoleSync: true,
		existing:        victim,
	})

	require.NoError(t, result.authErr)
	require.NotNil(t, result.identity)
	gotID, err := result.identity.GetInternalID()
	require.NoError(t, err)
	require.Equal(t, victim.ID, gotID)
	require.True(t, result.identity.GetIsGrafanaAdmin())
	require.Equal(t, org.RoleAdmin, result.identity.GetOrgRole())
	require.Contains(t, result.linkedUsers, victim.ID)
}

type oktaLoginOptions struct {
	validateIDToken bool
	insecureLookup  bool
	skipOrgRoleSync bool
	existing        *user.User
}

func completeOktaLogin(t *testing.T, claims map[string]any, opts oktaLoginOptions) oktaLoginResult {
	t.Helper()
	provider.UsingFlags(t, defaultFeatureFlags)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	const keyID = "okta-test-key"
	signed := signOktaIDToken(t, key, keyID, withOktaTokenTimes(claims))

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v1/token":
			w.Header().Set("Content-Type", "application/json")
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"access_token": "test-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
				"id_token":     signed,
			}))
		case "/oauth2/v1/keys":
			w.Header().Set("Content-Type", "application/json")
			_, err := w.Write(oktaJWKS(t, key, keyID))
			require.NoError(t, err)
		case "/oauth2/v1/userinfo":
			w.Header().Set("Content-Type", "application/json")
			email, _ := claims["email"].(string)
			verified, _ := claims["email_verified"].(bool)
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"sub":            claims["sub"],
				"email":          email,
				"email_verified": verified,
				"name":           claims["name"],
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)

	cfg := setting.NewCfg()
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	cfg.OAuthAllowInsecureEmailLookup = opts.insecureLookup
	authSection, err := cfg.Raw.NewSection("auth")
	require.NoError(t, err)
	_, err = authSection.NewKey("oauth_allow_insecure_email_lookup", boolString(opts.insecureLookup))
	require.NoError(t, err)

	info := &social.OAuthInfo{
		Enabled:         true,
		AllowSignup:     true,
		ClientId:        "test-client-id",
		ClientSecret:    "test-client-secret",
		AuthUrl:         idp.URL + "/oauth2/v1/authorize",
		TokenUrl:        idp.URL + "/oauth2/v1/token",
		ApiUrl:          idp.URL + "/oauth2/v1/userinfo",
		Scopes:          []string{"openid", "profile", "email", "groups"},
		UsePKCE:         true,
		SkipOrgRoleSync: opts.skipOrgRoleSync,
	}
	if opts.validateIDToken {
		info.ValidateIDToken = true
		info.JwkSetURL = idp.URL + "/oauth2/v1/keys"
	}

	provider := mustNewOktaForLogin(t, info, cfg)
	state := "okta-login-state"
	req := &authn.Request{
		HTTPRequest: &http.Request{
			Header: http.Header{},
			URL:    mustParseOktaURL(t, idp.URL+"/login/okta?state="+state+"&code=test-auth-code"),
		},
	}
	req.HTTPRequest.AddCookie(&http.Cookie{
		Name:  "oauth_state",
		Value: hashOktaOAuthState(state, cfg.SecretKey, info.ClientSecret),
	})
	req.HTTPRequest.AddCookie(&http.Cookie{Name: "oauth_code_verifier", Value: "test-pkce-verifier"})

	oauthClient := clients.ProvideOAuth(
		authn.ClientWithPrefix("okta"),
		mustConfigProvider(t, cfg),
		nil,
		&socialtest.FakeSocialService{
			ExpectedAuthInfoProvider: info,
			ExpectedConnector:        provider,
			ExpectedHttpClient:       idp.Client(),
		},
		setting.ProvideProvider(cfg),
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)

	identity, authErr := oauthClient.Authenticate(context.Background(), req)
	result := oktaLoginResult{identity: identity, authErr: authErr}
	if authErr != nil || identity == nil {
		return result
	}

	users := &usertest.FakeUserService{
		ExpectedError: user.ErrUserNotFound,
		GetByEmailFn: func(_ context.Context, query *user.GetUserByEmailQuery) (*user.User, error) {
			if opts.existing != nil && query.Email == opts.existing.Email {
				return opts.existing, nil
			}
			return nil, user.ErrUserNotFound
		},
		GetByLoginFn: func(_ context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
			if opts.existing != nil && (query.LoginOrEmail == opts.existing.Login || query.LoginOrEmail == opts.existing.Email) {
				return opts.existing, nil
			}
			return nil, user.ErrUserNotFound
		},
		CreateFn: func(_ context.Context, cmd *user.CreateUserCommand) (*user.User, error) {
			result.created = append(result.created, cmd)
			return &user.User{
				ID:      99,
				UID:     "created-user",
				Login:   cmd.Login,
				Email:   cmd.Email,
				Name:    cmd.Name,
				IsAdmin: cmd.IsAdmin,
			}, nil
		},
		UpdateFn: func(_ context.Context, cmd *user.UpdateUserCommand) error {
			result.updated = append(result.updated, cmd)
			return nil
		},
		GetSignedInUserFn: func(_ context.Context, query *user.GetSignedInUserQuery) (*user.SignedInUser, error) {
			if opts.existing != nil && query.UserID == opts.existing.ID {
				return &user.SignedInUser{
					UserID:         opts.existing.ID,
					UserUID:        opts.existing.UID,
					OrgID:          opts.existing.OrgID,
					OrgRole:        org.RoleAdmin,
					Login:          opts.existing.Login,
					Email:          opts.existing.Email,
					Name:           opts.existing.Name,
					IsGrafanaAdmin: opts.existing.IsAdmin,
				}, nil
			}
			return &user.SignedInUser{UserID: query.UserID, OrgID: 1, OrgRole: org.RoleViewer}, nil
		},
	}
	authInfo := &authinfotest.FakeService{
		ExpectedError: user.ErrUserNotFound,
		SetAuthInfoFn: func(_ context.Context, cmd *login.SetAuthInfoCommand) error {
			result.linkedUsers = append(result.linkedUsers, cmd.UserId)
			return nil
		},
		UpdateAuthInfoFn: func(_ context.Context, cmd *login.UpdateAuthInfoCommand) error {
			result.linkedUsers = append(result.linkedUsers, cmd.UserId)
			return nil
		},
	}
	userSync := ProvideUserSync(
		users,
		&authinfoimpl.OSSUserProtectionImpl{},
		authInfo,
		quotatest.New(false, nil),
		tracing.InitializeTracerForTest(),
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)
	orgSync := ProvideOrgSync(users, &orgtest.FakeOrgService{
		ExpectedUserOrgDTO: []*org.UserOrgDTO{{OrgID: 1, Role: org.RoleAdmin}},
	}, actest.FakeService{}, cfg, tracing.InitializeTracerForTest())

	ctx := context.Background()
	if err := userSync.SyncUserHook(ctx, identity, req); err != nil {
		result.authErr = err
		return result
	}
	if err := orgSync.SyncOrgRolesHook(ctx, identity, req); err != nil {
		result.authErr = err
		return result
	}
	if err := userSync.FetchSyncedUserHook(ctx, identity, req); err != nil {
		result.authErr = err
	}
	return result
}

func oktaVictimUser() *user.User {
	return &user.User{
		ID:      42,
		UID:     "victim-uid",
		Login:   "victim",
		Email:   oktaUnverifiedEmail,
		Name:    "Victim",
		IsAdmin: true,
		OrgID:   1,
	}
}

func existingOrNil(exists bool, victim *user.User) *user.User {
	if !exists {
		return nil
	}
	return victim
}

func emailsCreated(cmds []*user.CreateUserCommand) []string {
	out := make([]string, 0, len(cmds))
	for _, cmd := range cmds {
		out = append(out, cmd.Email)
	}
	return out
}

func mustConfigProvider(t *testing.T, cfg *setting.Cfg) configprovider.ConfigProvider {
	t.Helper()
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	return provider
}

func mustParseOktaURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}

// hashOktaOAuthState matches the state cookie hash the OAuth client compares
// on the authorization-code callback.
func hashOktaOAuthState(state, secret, seed string) string {
	sum := sha256.Sum256([]byte(state + secret + seed))
	return hex.EncodeToString(sum[:])
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func withOktaTokenTimes(claims map[string]any) map[string]any {
	out := make(map[string]any, len(claims)+2)
	for k, v := range claims {
		out[k] = v
	}
	now := time.Now()
	out["iat"] = now.Unix()
	out["exp"] = now.Add(time.Hour).Unix()
	return out
}

func signOktaIDToken(t *testing.T, key *rsa.PrivateKey, keyID string, claims map[string]any) string {
	t.Helper()
	sig, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", keyID).WithType("JWT"),
	)
	require.NoError(t, err)
	token, err := jwt.Signed(sig).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

func oktaJWKS(t *testing.T, key *rsa.PrivateKey, keyID string) []byte {
	t.Helper()
	payload, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		KeyID:     keyID,
		Key:       key.Public(),
		Use:       "sig",
		Algorithm: string(jose.RS256),
	}}})
	require.NoError(t, err)
	return payload
}

func mustNewOktaForLogin(t *testing.T, info *social.OAuthInfo, cfg *setting.Cfg) *connectors.SocialOkta {
	t.Helper()
	provider, err := connectors.NewOktaProvider(
		context.Background(),
		info,
		mustConfigProvider(t, cfg),
		connectors.ProvideOrgRoleMapper(mustConfigProvider(t, cfg), &orgtest.FakeOrgService{}),
		nil,
		featuremgmt.WithFeatures(),
		nil,
	)
	require.NoError(t, err)
	return provider
}
