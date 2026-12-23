package authnimpl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	authjwt "github.com/grafana/grafana/pkg/services/auth/jwt"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	secretstest "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const (
	jwtHeaderName       = "X-JWT-Assertion"
	victimEmail         = "victim@example.com"
	victimLogin         = "victim-admin"
	attackerSubject     = "attacker-subject"
	attackerEmail       = "attacker@example.com"
	attackerLogin       = "attacker-login"
	decoyEmail          = "decoy@example.com"
	decoyLogin          = "decoy-user"
	placeholderSecret   = "placeholder-secret"
	placeholderClientID = "placeholder-client"
)

// jwtLookupCase is one way a signed token can name an existing Grafana user
// through the claims auth.jwt is documented to use for sign-in.
type jwtLookupCase struct {
	name             string
	emailClaim       string
	usernameClaim    string
	emailAttrPath    string
	usernameAttrPath string
	claims           map[string]any
	urlLogin         bool
	skipOrgRoleSync  bool
	secondOrgAdmin   bool
	autoSignUp       bool
	allowEmailLookup bool
}

func TestShippedDefaultsLeaveJWTEmailLookupDisabled(t *testing.T) {
	t.Parallel()

	file, err := ini.Load(filepath.Join(repoRoot(t), "conf", "defaults.ini"))
	require.NoError(t, err)

	jwtSection := file.Section("auth.jwt")
	require.False(t, jwtSection.Key("enabled").MustBool(true))
	require.False(t, jwtSection.Key("auto_sign_up").MustBool(true))
	require.False(t, jwtSection.Key("allow_insecure_email_lookup").MustBool(true))
	require.False(t, jwtSection.Key("url_login").MustBool(true))
	require.Empty(t, jwtSection.Key("email_claim").String())
	require.Empty(t, jwtSection.Key("username_claim").String())
	require.Empty(t, jwtSection.Key("email_attribute_path").String())
	require.Empty(t, jwtSection.Key("username_attribute_path").String())
	require.False(t, file.Section("auth").Key("oauth_allow_insecure_email_lookup").MustBool(true))
}

func TestIntegrationJWTClaimLookupDoesNotBindOrSignInAsExistingUser(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Parallel()

	cases := []jwtLookupCase{
		{
			name:            "email and username claims match the existing admin",
			emailClaim:      "email",
			usernameClaim:   "preferred_username",
			skipOrgRoleSync: true,
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": victimLogin,
			},
		},
		{
			name:            "email claim matches and username claim does not",
			emailClaim:      "email",
			usernameClaim:   "preferred_username",
			skipOrgRoleSync: true,
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": attackerLogin,
			},
		},
		{
			name:            "username claim matches and email claim does not",
			emailClaim:      "email",
			usernameClaim:   "preferred_username",
			skipOrgRoleSync: true,
			claims: map[string]any{
				"email":              attackerEmail,
				"preferred_username": victimLogin,
			},
		},
		{
			name:          "nested email attribute path matches the existing admin",
			emailAttrPath: "profile.email",
			claims: map[string]any{
				"profile": map[string]any{"email": victimEmail},
			},
		},
		{
			name:             "nested username attribute path matches the existing admin",
			usernameAttrPath: "profile.username",
			claims: map[string]any{
				"profile": map[string]any{"username": victimLogin},
			},
		},
		{
			name:            "url login token carries the victim email",
			emailClaim:      "email",
			usernameClaim:   "preferred_username",
			urlLogin:        true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": victimLogin,
			},
		},
		{
			name:          "default org role sync with the only org admin",
			emailClaim:    "email",
			usernameClaim: "preferred_username",
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": victimLogin,
			},
		},
		{
			name:            "auto sign-up with the victim email and username claims",
			emailClaim:      "email",
			usernameClaim:   "preferred_username",
			autoSignUp:      true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": victimLogin,
			},
		},
		{
			name:            "auto sign-up with only the victim email claim",
			emailClaim:      "email",
			usernameClaim:   "preferred_username",
			autoSignUp:      true,
			skipOrgRoleSync: true,
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": attackerLogin,
			},
		},
		{
			name:           "default org role sync when another org admin exists",
			emailClaim:     "email",
			usernameClaim:  "preferred_username",
			secondOrgAdmin: true,
			claims: map[string]any{
				"email":              victimEmail,
				"preferred_username": victimLogin,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newJWTHarness(t, tc)
			token := h.sign(t, tc.claims)
			req := jwtRequest(tc.urlLogin, token, h.victim.OrgID)

			id, err := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
			assertNoAccountTakeover(t, h, id, err)
		})
	}
}

func TestIntegrationJWTAlreadyMappedSubjectStaysOnThatUser(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Parallel()

	h := newJWTHarness(t, jwtLookupCase{
		emailClaim:      "email",
		usernameClaim:   "preferred_username",
		skipOrgRoleSync: true,
	})
	decoy := h.createUser(t, decoyLogin, decoyEmail, false)
	require.NoError(t, h.authInfo.SetAuthInfo(context.Background(), &login.SetAuthInfoCommand{
		UserId:     h.victim.ID,
		UserUID:    h.victim.UID,
		AuthModule: login.JWTModule,
		AuthId:     attackerSubject,
	}))

	token := h.sign(t, map[string]any{
		"email":              victimEmail,
		"preferred_username": victimLogin,
	})
	id, err := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: jwtRequest(false, token, h.victim.OrgID)})
	require.NoError(t, err)
	require.NotNil(t, id)

	signedInID, err := id.GetInternalID()
	require.NoError(t, err)
	require.Equal(t, h.victim.ID, signedInID)
	require.NotEqual(t, decoy.ID, signedInID)
	require.Equal(t, org.RoleAdmin, h.orgRole(t, h.victim.ID))

	// A colliding email on the same subject must not move the session onto the other account.
	collision := h.sign(t, map[string]any{
		"email":              decoy.Email,
		"preferred_username": decoy.Login,
	})
	collided, collideErr := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: jwtRequest(false, collision, h.victim.OrgID)})
	if collideErr == nil {
		collidedID, idErr := collided.GetInternalID()
		require.NoError(t, idErr)
		require.Equal(t, h.victim.ID, collidedID)
	}
	require.Equal(t, decoyEmail, h.reload(t, decoy.ID).Email)
	require.Equal(t, decoyLogin, h.reload(t, decoy.ID).Login)
}

func TestIntegrationJWTAutoSignUpCreatesSeparateUserForNewSubject(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Parallel()

	h := newJWTHarness(t, jwtLookupCase{
		emailClaim:      "email",
		usernameClaim:   "preferred_username",
		autoSignUp:      true,
		skipOrgRoleSync: true,
	})
	claims := map[string]any{
		"email":              "newcomer@example.com",
		"preferred_username": "newcomer",
	}

	first, err := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: jwtRequest(false, h.sign(t, claims), h.victim.OrgID)})
	require.NoError(t, err)
	firstID, err := first.GetInternalID()
	require.NoError(t, err)
	require.NotEqual(t, h.victim.ID, firstID)
	require.Equal(t, "newcomer", h.reload(t, firstID).Login)

	second, err := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: jwtRequest(false, h.sign(t, claims), h.victim.OrgID)})
	require.NoError(t, err)
	secondID, err := second.GetInternalID()
	require.NoError(t, err)
	require.Equal(t, firstID, secondID)
	assertVictimUnbound(t, h)
}

func TestIntegrationJWTEmailLookupOptInLinksExistingUser(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Parallel()

	h := newJWTHarness(t, jwtLookupCase{
		emailClaim:       "email",
		usernameClaim:    "preferred_username",
		skipOrgRoleSync:  true,
		allowEmailLookup: true,
	})
	token := h.sign(t, map[string]any{
		"email":              victimEmail,
		"preferred_username": victimLogin,
	})

	id, err := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: jwtRequest(false, token, h.victim.OrgID)})
	require.NoError(t, err)
	signedInID, err := id.GetInternalID()
	require.NoError(t, err)
	require.Equal(t, h.victim.ID, signedInID)

	authInfo, err := h.authInfo.GetAuthInfo(context.Background(), &login.GetAuthInfoQuery{AuthModule: login.JWTModule, AuthId: attackerSubject})
	require.NoError(t, err)
	require.Equal(t, h.victim.ID, authInfo.UserId)
}

func TestIntegrationJWTRejectsTokenFromAnUnconfiguredKey(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Parallel()

	h := newJWTHarness(t, jwtLookupCase{
		emailClaim:    "email",
		usernameClaim: "preferred_username",
	})
	other := newSigningKey(t)
	token := other.sign(t, map[string]any{
		"email":              victimEmail,
		"preferred_username": victimLogin,
	})

	id, err := h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: jwtRequest(false, token, h.victim.OrgID)})
	require.Error(t, err)
	require.Nil(t, id)
	assertVictimUnbound(t, h)
}

func TestIntegrationOAuthDefaultDoesNotBindExistingUserByEmail(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Parallel()

	h := newJWTHarness(t, jwtLookupCase{})
	cfg := h.cfg
	cfg.SecretKey = placeholderSecret

	state := "placeholder-state"
	sum := sha256.Sum256([]byte(state + cfg.SecretKey + placeholderSecret))
	req := httptest.NewRequest(http.MethodGet, "http://grafana.example/login/generic_oauth?state="+state+"&code=placeholder-code", nil)
	req.AddCookie(&http.Cookie{Name: "oauth_state", Value: hex.EncodeToString(sum[:])})

	oauthInfo := &social.OAuthInfo{Enabled: true, ClientSecret: placeholderSecret}
	connector := &staticOAuthConnector{
		info: &social.BasicUserInfo{
			Id:    attackerSubject,
			Email: victimEmail,
			Login: attackerLogin,
			Name:  "Attacker",
		},
		oauth: oauthInfo,
	}
	oauthClient := clients.ProvideOAuth(
		authn.ClientWithPrefix("generic_oauth"),
		h.cfgProvider,
		nil,
		&socialtest.FakeSocialService{
			ExpectedAuthInfoProvider: oauthInfo,
			ExpectedConnector:        connector,
			ExpectedHttpClient:       http.DefaultClient,
		},
		setting.ProvideProvider(cfg),
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)
	h.svc.RegisterClient(oauthClient)

	id, err := h.svc.Login(context.Background(), oauthClient.Name(), &authn.Request{HTTPRequest: req})
	require.Error(t, err)
	if id != nil {
		signedInID, idErr := id.GetInternalID()
		require.NoError(t, idErr)
		require.NotEqual(t, h.victim.ID, signedInID)
	}
	assertVictimUnbound(t, h)
}

type jwtHarness struct {
	cfg         *setting.Cfg
	cfgProvider configprovider.ConfigProvider
	sql         *sqlstore.SQLStore
	users       user.Service
	orgs        org.Service
	authInfo    login.AuthInfoService
	svc         *Service
	signer      *signingKey
	victim      *user.User
}

func newJWTHarness(t *testing.T, tc jwtLookupCase) *jwtHarness {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	signer := newSigningKey(t)
	cfg.JWTAuth.Enabled = true
	cfg.JWTAuth.HeaderName = jwtHeaderName
	cfg.JWTAuth.EmailClaim = tc.emailClaim
	cfg.JWTAuth.UsernameClaim = tc.usernameClaim
	cfg.JWTAuth.EmailAttributePath = tc.emailAttrPath
	cfg.JWTAuth.UsernameAttributePath = tc.usernameAttrPath
	cfg.JWTAuth.AutoSignUp = tc.autoSignUp
	cfg.JWTAuth.AllowInsecureEmailLookup = tc.allowEmailLookup
	cfg.JWTAuth.URLLogin = tc.urlLogin
	cfg.JWTAuth.SkipOrgRoleSync = tc.skipOrgRoleSync
	cfg.JWTAuth.ExpectClaims = "{}"
	cfg.JWTAuth.KeyValue = signer.publicKeyValue

	sqlStore := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))
	dbProvider := legacysql.NewDatabaseProvider(sqlStore)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), dbProvider, cfgProvider)
	orgService, err := orgimpl.ProvideService(dbProvider, cfg, quotaService)
	require.NoError(t, err)
	tracer := tracing.InitializeTracerForTest()
	teamService, err := teamimpl.ProvideService(dbProvider, cfg, tracer, nil)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		dbProvider, orgService, cfg, teamService, nil, tracer,
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	secrets := secretstest.NewFakeSecretsService()
	authStore, err := authinfoimpl.ProvideStore(context.Background(), dbProvider, secrets)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeStore(t), secrets)

	jwtService, err := authjwt.ProvideService(cfg, remotecache.NewFakeStore(t))
	require.NoError(t, err)
	features := featuremgmt.WithFeatures()

	svc := ProvideService(cfg, tracer, authtest.NewFakeUserAuthTokenService(), &usagestats.UsageStatsMock{T: t}, nil, authInfo)
	userSync := sync.ProvideUserSync(userService, authinfoimpl.ProvideOSSUserProtectionService(), authInfo, quotaService, tracer, features, cfg, nil)
	orgSync := sync.ProvideOrgSync(userService, orgService, actest.FakeService{}, cfg, tracer)
	svc.RegisterPostAuthHook(userSync.SyncUserHook, 10)
	svc.RegisterPostAuthHook(userSync.EnableUserHook, 20)
	svc.RegisterPostAuthHook(orgSync.SyncOrgRolesHook, 40)
	svc.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)
	svc.RegisterClient(clients.ProvideJWT(jwtService, connectors.ProvideOrgRoleMapper(cfgProvider, orgService), cfg, tracer))

	h := &jwtHarness{
		cfg:         cfg,
		cfgProvider: cfgProvider,
		sql:         sqlStore,
		users:       userService,
		orgs:        orgService,
		authInfo:    authInfo,
		svc:         svc,
		signer:      signer,
	}
	h.victim = h.createUser(t, victimLogin, victimEmail, true)
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = int(h.victim.OrgID)
	if tc.secondOrgAdmin {
		second := h.createUser(t, "other-admin", "other-admin@example.com", true)
		require.Equal(t, h.victim.OrgID, second.OrgID)
	}
	require.Equal(t, org.RoleAdmin, h.orgRole(t, h.victim.ID))
	require.True(t, h.reload(t, h.victim.ID).IsAdmin)
	return h
}

func (h *jwtHarness) createUser(t *testing.T, loginName, email string, grafanaAdmin bool) *user.User {
	t.Helper()
	created, err := h.users.Create(context.Background(), &user.CreateUserCommand{
		Login:   loginName,
		Email:   email,
		Name:    loginName,
		IsAdmin: grafanaAdmin,
	})
	require.NoError(t, err)
	return created
}

func (h *jwtHarness) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return h.signer.sign(t, claims)
}

func (h *jwtHarness) reload(t *testing.T, userID int64) *user.User {
	t.Helper()
	reloaded, err := h.users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: userID})
	require.NoError(t, err)
	return reloaded
}

func (h *jwtHarness) orgRole(t *testing.T, userID int64) org.RoleType {
	t.Helper()
	memberships, err := h.orgs.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: userID})
	require.NoError(t, err)
	for _, membership := range memberships {
		if membership.OrgID == h.victim.OrgID {
			return membership.Role
		}
	}
	return org.RoleNone
}

func assertNoAccountTakeover(t *testing.T, h *jwtHarness, id *authn.Identity, authErr error) {
	t.Helper()
	assertVictimUnbound(t, h)
	if id == nil {
		require.Error(t, authErr)
		return
	}
	signedInID, err := id.GetInternalID()
	require.NoError(t, err)
	require.NotEqual(t, h.victim.ID, signedInID)
	require.NotEqual(t, h.victim.Login, id.Login)
	require.NotEqual(t, h.victim.Email, id.Email)
}

func assertVictimUnbound(t *testing.T, h *jwtHarness) {
	t.Helper()
	reloaded := h.reload(t, h.victim.ID)
	require.Equal(t, victimLogin, reloaded.Login)
	require.Equal(t, victimEmail, reloaded.Email)
	require.True(t, reloaded.IsAdmin)
	require.Equal(t, org.RoleAdmin, h.orgRole(t, h.victim.ID))

	var rows []login.UserAuth
	require.NoError(t, h.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.Table("user_auth").Find(&rows)
	}))
	for _, row := range rows {
		require.NotEqual(t, h.victim.ID, row.UserId, "auth module %s auth id %s", row.AuthModule, row.AuthId)
	}

	_, err := h.users.GetByEmail(context.Background(), &user.GetUserByEmailQuery{Email: attackerEmail})
	require.ErrorIs(t, err, user.ErrUserNotFound)
	_, err = h.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: attackerLogin})
	require.ErrorIs(t, err, user.ErrUserNotFound)
}

func jwtRequest(urlLogin bool, token string, orgID int64) *http.Request {
	target := "http://grafana.example/api/user?orgId=" + strconv.FormatInt(orgID, 10)
	if urlLogin {
		target += "&auth_token=" + token
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if !urlLogin {
		req.Header.Set(jwtHeaderName, token)
	}
	return req
}

type signingKey struct {
	private        *ecdsa.PrivateKey
	publicKeyValue string
}

func newSigningKey(t *testing.T) *signingKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return &signingKey{
		private:        private,
		publicKeyValue: base64.StdEncoding.EncodeToString(encoded),
	}
}

func (k *signingKey) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.private}, (&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	if claims == nil {
		claims = map[string]any{}
	}
	claims["sub"] = attackerSubject
	token, err := josejwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

type staticOAuthConnector struct {
	info  *social.BasicUserInfo
	oauth *social.OAuthInfo
}

func (c *staticOAuthConnector) UserInfo(context.Context, *http.Client, *oauth2.Token) (*social.BasicUserInfo, error) {
	return c.info, nil
}

func (c *staticOAuthConnector) IsEmailAllowed(string) bool { return true }

func (c *staticOAuthConnector) IsSignupAllowed() bool { return false }

func (c *staticOAuthConnector) GetOAuthInfo() *social.OAuthInfo { return c.oauth }

func (c *staticOAuthConnector) AuthCodeURL(string, ...oauth2.AuthCodeOption) string { return "" }

func (c *staticOAuthConnector) Exchange(context.Context, string, ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: "placeholder-access", TokenType: "Bearer"}, nil
}

func (c *staticOAuthConnector) Client(context.Context, *oauth2.Token) *http.Client {
	return http.DefaultClient
}

func (c *staticOAuthConnector) TokenSource(context.Context, *oauth2.Token) oauth2.TokenSource {
	return nil
}

func (c *staticOAuthConnector) SupportBundleContent(*bytes.Buffer) error { return nil }

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "conf", "defaults.ini")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "conf/defaults.ini not found from %s", dir)
		dir = parent
	}
}
