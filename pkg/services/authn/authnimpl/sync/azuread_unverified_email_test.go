package sync

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	gflogin "github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/ssosettings/ssosettingstests"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	azureClientID            = "grafana-azure-client"
	azurePlaceholderSecret   = "placeholder-client-secret"
	azurePlaceholderStateKey = "placeholder-state-key"
	companyDomain            = "company.example"
	companyEmail             = "insider@company.example"
	companyUPN               = "real.user@company.example"
	attackerEmail            = "attacker@attacker.example"
	attackerTenant           = "11111111-1111-1111-1111-111111111111"
	companyTenant            = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	azureSubject             = "22222222-2222-2222-2222-222222222222"
)

// azureIDTokenClaims is the signed ID token payload a Microsoft login can carry.
// email_verified and xms_edov are omitted unless the test sets them, which is
// how an unverified mail attribute shows up: the email claim is present and
// neither verification flag is true.
type azureIDTokenClaims struct {
	Audience          string `json:"aud"`
	Email             string `json:"email,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Name              string `json:"name,omitempty"`
	ID                string `json:"oid,omitempty"`
	TenantID          string `json:"tid,omitempty"`
	OAuthVersion      string `json:"ver,omitempty"`
	EmailVerified     *bool  `json:"email_verified,omitempty"`
	XmsEdov           *bool  `json:"xms_edov,omitempty"`
}

func TestAzureAD_UnverifiedEmailDoesNotSatisfyAllowedDomain(t *testing.T) {
	// Shipped Microsoft provider settings that this attack depends on:
	// enabled is off until an administrator turns it on, allow_sign_up is on,
	// and allowed_organizations is empty so every tenant is accepted.
	verified := true
	unverified := false

	tests := []struct {
		name                 string
		allowedDomains       []string
		allowedOrganizations string
		claims               azureIDTokenClaims
		// wantEmail is the only address that may be stored. It must be the
		// address the allowed-domain check accepted.
		wantEmail  string
		wantReject bool
	}{
		{
			name:           "unverified email on the allowed domain with an outside UPN is rejected",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
			},
			wantReject: true,
		},
		{
			name:           "unverified email is not stored when the UPN is on the allowed domain",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: companyUPN,
				TenantID:          attackerTenant,
			},
			wantEmail: companyUPN,
		},
		{
			name:           "unverified email is not stored when allowed domains are empty",
			allowedDomains: nil,
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
			},
			wantEmail: attackerEmail,
		},
		{
			name:           "explicitly unverified email and UPN flags still fall back to the UPN",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: companyUPN,
				TenantID:          attackerTenant,
				EmailVerified:     &unverified,
				XmsEdov:           &unverified,
			},
			wantEmail: companyUPN,
		},
		{
			name:           "xms_edov lets the email claim satisfy the domain check and become the account",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
				XmsEdov:           &verified,
				EmailVerified:     &unverified,
			},
			wantEmail: companyEmail,
		},
		{
			name:           "email_verified lets the email claim satisfy the domain check and become the account",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
				EmailVerified:     &verified,
				XmsEdov:           &unverified,
			},
			wantEmail: companyEmail,
		},
		{
			name:           "verified email outside the allowed domain is rejected even when the UPN is inside it",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				Email:             attackerEmail,
				PreferredUsername: companyUPN,
				TenantID:          attackerTenant,
				EmailVerified:     &verified,
			},
			wantReject: true,
		},
		{
			name:           "missing email claim uses the UPN for the domain check and the account",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				PreferredUsername: companyUPN,
				TenantID:          attackerTenant,
			},
			wantEmail: companyUPN,
		},
		{
			name:           "missing email claim with an outside UPN is rejected",
			allowedDomains: []string{companyDomain},
			claims: azureIDTokenClaims{
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
			},
			wantReject: true,
		},
		{
			name:                 "foreign tenant is rejected when allowed organizations is set",
			allowedDomains:       []string{companyDomain},
			allowedOrganizations: companyTenant,
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
				XmsEdov:           &verified,
			},
			wantReject: true,
		},
		{
			name:                 "allowed tenant does not make an unverified email usable",
			allowedDomains:       []string{companyDomain},
			allowedOrganizations: attackerTenant,
			claims: azureIDTokenClaims{
				Email:             companyEmail,
				PreferredUsername: attackerEmail,
				TenantID:          attackerTenant,
			},
			wantReject: true,
		},
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: privateKey}, (&jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{"kid": "1"},
	}).WithType("JWT"))
	require.NoError(t, err)
	jwks, err := json.Marshal(&jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{
			Key:       privateKey.Public(),
			KeyID:     "1",
			Algorithm: string(jose.PS256),
			Use:       "sig",
		}},
	})
	require.NoError(t, err)

	var rawIDToken string
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/common/oauth2/v2.0/token" {
			_, _ = w.Write(jwks)
			return
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "placeholder-access-token",
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": "placeholder-refresh-token",
			"id_token":      rawIDToken,
		}))
	}))
	t.Cleanup(tokenServer.Close)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider.UsingFlags(t, defaultFeatureFlags)
			claims := tt.claims
			claims.Audience = azureClientID
			claims.Name = "External User"
			claims.ID = azureSubject
			claims.OAuthVersion = "2.0"
			rawIDToken = signAzureIDToken(t, signer, claims)

			login := newAzureLogin(t, tokenServer.URL, tt.allowedDomains, tt.allowedOrganizations)
			req := azureCallbackRequest(t)
			identity, err := login.client.Authenticate(context.Background(), req)

			if err == nil {
				require.NoError(t, login.sync(identity, req))
			}
			if tt.wantReject {
				require.Errorf(t, err, "login accepted as email=%q login=%q and user sync created %d account(s)", identityEmail(identity), identityLogin(identity), len(login.created))
				require.Empty(t, login.created, "user sync created an account before the login was refused")
				require.Empty(t, login.added, "org sync added a member before the login was refused")
				return
			}

			require.NoError(t, err)
			require.Equal(t, tt.wantEmail, identity.Email)
			require.Equal(t, tt.wantEmail, identity.Login)
			require.True(t, login.connector.IsEmailAllowed(identity.Email), "domain check must accept the address that is stored")
			require.True(t, login.connector.IsSignupAllowed())
			require.True(t, identity.ClientParams.AllowSignUp)
			require.True(t, identity.ClientParams.SyncUser)
			require.Nil(t, identity.ClientParams.LookUpParams.Email, "insecure email lookup is disabled, so this login must not attach to an existing account by email")
			require.Nil(t, identity.ClientParams.LookUpParams.Login)

			require.Len(t, login.created, 1)
			require.Equal(t, identity.Email, login.created[0].Email)
			require.Equal(t, identity.Login, login.created[0].Login)
			if tt.wantEmail != companyEmail {
				require.NotEqual(t, companyEmail, login.created[0].Email)
				require.NotEqual(t, companyEmail, identity.Email)
			}

			require.Len(t, login.added, 1)
			require.Equal(t, int64(1), login.added[0].OrgID)
			require.Equal(t, org.RoleViewer, login.added[0].Role)
			require.Equal(t, int64(77), login.added[0].UserID)
		})
	}
}

func signAzureIDToken(t *testing.T, signer jose.Signer, claims azureIDTokenClaims) string {
	t.Helper()
	registered := jwt.Claims{
		Subject:   azureSubject,
		Issuer:    "https://login.microsoftonline.com/" + claims.TenantID + "/v2.0",
		Audience:  jwt.Audience{azureClientID},
		Expiry:    jwt.NewNumericDate(time.Now().Add(time.Hour)),
		NotBefore: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}
	raw, err := jwt.Signed(signer).Claims(registered).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

type recordingOrgService struct {
	*orgtest.FakeOrgService
	added []*org.AddOrgUserCommand
}

func (r *recordingOrgService) AddOrgUser(_ context.Context, cmd *org.AddOrgUserCommand) error {
	copied := *cmd
	r.added = append(r.added, &copied)
	return nil
}

type azureLogin struct {
	connector *connectors.SocialAzureAD
	client    *clients.OAuth
	created   []*user.CreateUserCommand
	added     []*org.AddOrgUserCommand
	sync      func(*authn.Identity, *authn.Request) error
}

func newAzureLogin(t *testing.T, serverURL string, allowedDomains []string, allowedOrganizations string) *azureLogin {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	cfg.SecretKey = azurePlaceholderStateKey
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	cfg.OAuthAllowInsecureEmailLookup = false
	_, err := cfg.Raw.Section("auth").NewKey("oauth_allow_insecure_email_lookup", "false")
	require.NoError(t, err)

	info := &social.OAuthInfo{
		Enabled:         true,
		AllowSignup:     true,
		ClientId:        azureClientID,
		ClientSecret:    azurePlaceholderSecret,
		AuthUrl:         serverURL + "/common/oauth2/v2.0/authorize",
		TokenUrl:        serverURL + "/common/oauth2/v2.0/token",
		Scopes:          []string{"openid", "email", "profile"},
		AllowedDomains:  allowedDomains,
		UsePKCE:         true,
		UseRefreshToken: true,
		Extra: map[string]string{
			"allowed_organizations": allowedOrganizations,
			"force_use_graph_api":   "false",
		},
	}

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	orgService := &recordingOrgService{FakeOrgService: orgtest.NewOrgServiceFake()}
	connector, err := connectors.NewAzureADProvider(
		context.Background(),
		info,
		cfgProvider,
		connectors.ProvideOrgRoleMapper(cfgProvider, orgService),
		ssosettingstests.NewFakeService(),
		featuremgmt.WithFeatures(),
		remotecache.NewFakeCacheStorage(),
	)
	require.NoError(t, err)

	login := &azureLogin{connector: connector}
	userService := &usertest.FakeUserService{
		CreateFn: func(_ context.Context, cmd *user.CreateUserCommand) (*user.User, error) {
			copied := *cmd
			login.created = append(login.created, &copied)
			return &user.User{ID: 77, UID: "uid-77", Login: cmd.Login, Email: cmd.Email, OrgID: 1}, nil
		},
		GetByEmailFn: func(context.Context, *user.GetUserByEmailQuery) (*user.User, error) {
			return nil, user.ErrUserNotFound
		},
		GetByLoginFn: func(context.Context, *user.GetUserByLoginQuery) (*user.User, error) {
			return nil, user.ErrUserNotFound
		},
	}
	authInfo := &authinfotest.FakeService{
		ExpectedError: user.ErrUserNotFound,
		SetAuthInfoFn: func(context.Context, *gflogin.SetAuthInfoCommand) error { return nil },
	}
	tracer := tracing.InitializeTracerForTest()
	userSync := ProvideUserSync(userService, &authinfoimpl.OSSUserProtectionImpl{}, authInfo, quotatest.New(false, nil), tracer, featuremgmt.WithFeatures(), cfg, nil)
	orgSync := ProvideOrgSync(userService, orgService, nil, cfg, tracer)
	login.sync = func(identity *authn.Identity, req *authn.Request) error {
		if err := userSync.SyncUserHook(context.Background(), identity, req); err != nil {
			return err
		}
		if err := orgSync.SyncOrgRolesHook(context.Background(), identity, req); err != nil {
			return err
		}
		login.added = orgService.added
		return nil
	}

	login.client = clients.ProvideOAuth(
		"auth.client.azuread",
		cfgProvider,
		nil,
		&socialtest.FakeSocialService{
			ExpectedConnector:        connector,
			ExpectedAuthInfoProvider: info,
			ExpectedHttpClient:       &http.Client{},
		},
		setting.ProvideProvider(cfg),
		featuremgmt.WithFeatures(),
		tracer,
	)
	return login
}

func azureCallbackRequest(t *testing.T) *authn.Request {
	t.Helper()
	state, hashed, err := oauthState(azurePlaceholderStateKey, azurePlaceholderSecret)
	require.NoError(t, err)

	callback, err := url.Parse("http://localhost:3000/login/azuread?code=placeholder-auth-code&state=" + url.QueryEscape(state))
	require.NoError(t, err)
	httpReq := &http.Request{Header: make(http.Header), URL: callback}
	httpReq.AddCookie(&http.Cookie{Name: "oauth_state", Value: hashed})
	httpReq.AddCookie(&http.Cookie{Name: "oauth_code_verifier", Value: "placeholder-pkce-verifier-placeholder-pkce-verifier-placeholder"})
	return &authn.Request{HTTPRequest: httpReq}
}

// oauthState matches the state cookie the OAuth client stores. The callback
// compares this hash with the state query value before it reads the ID token.
func oauthState(secret, seed string) (string, string, error) {
	rnd := make([]byte, 32)
	if _, err := rand.Read(rnd); err != nil {
		return "", "", err
	}
	state := base64.URLEncoding.EncodeToString(rnd)
	sum := sha256.Sum256([]byte(state + secret + seed))
	return state, hex.EncodeToString(sum[:]), nil
}

func identityEmail(identity *authn.Identity) string {
	if identity == nil {
		return ""
	}
	return identity.Email
}

func identityLogin(identity *authn.Identity) string {
	if identity == nil {
		return ""
	}
	return identity.Login
}
