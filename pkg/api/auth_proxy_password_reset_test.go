package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/notifications"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	secretstest "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// Obvious placeholders used only so the test can attempt a sign-in. They are not credentials.
const (
	resetPasswordPlaceholder   = "placeholder-reset"
	currentPasswordPlaceholder = "placeholder-current"
	secretKeyPlaceholder       = "placeholder-secret-key"
)

// outsideProxyAllowlist is an address that is not on the auth proxy allowlist.
const outsideProxyAllowlist = "192.0.2.10:4242"

const proxyAllowlist = "10.1.1.1"

var resetCodePattern = regexp.MustCompile(`code=(\w+)`)

// TestIntegrationAuthProxyPasswordDoesNotBypassAllowlist covers the public
// password-reset route, reset completion, profile update, the signed-in
// password change, and the admin password change. An account that signed in
// through the auth proxy must not gain a password the login form accepts from
// an address outside the proxy allowlist.
func TestIntegrationAuthProxyPasswordDoesNotBypassAllowlist(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newAuthProxyPasswordEnv(t)

	t.Run("local account can still complete a reset", func(t *testing.T) {
		const loginName = "local-user@example.com"
		usr := env.createLocalUser(t, loginName)
		env.requestResetEmail(t, loginName)
		codes := env.collectResetCodes(t, time.Second)
		require.NotEmpty(t, codes, "reset mail for a local account should carry a code")
		for _, code := range codes {
			env.submitReset(t, code, resetPasswordPlaceholder)
		}
		require.True(t, env.loginFormAccepts(t, usr.Login, resetPasswordPlaceholder),
			"login form should accept a reset password for an account with no external auth module")
	})

	t.Run("public reset does not give an auth proxy account a login-form password", func(t *testing.T) {
		const loginName = "proxy-user@example.com"
		usr := env.provisionAuthProxyUser(t, loginName)
		env.requireAuthProxyModule(t, usr.ID)
		env.requireProxyRejectsOutsideAllowlist(t, loginName)
		require.False(t, env.loginFormAccepts(t, usr.Login, resetPasswordPlaceholder))

		// Public route. No session and no proxy header.
		env.requestResetEmail(t, loginName)
		// Completion must reject a code the product mailer issues for this account,
		// whether or not the public route also delivered one.
		fresh := env.userByLogin(t, usr.Login)
		require.NoError(t, env.notifications.SendResetPasswordEmail(context.Background(), &notifications.SendResetPasswordEmailCommand{User: fresh}))
		codes := env.collectResetCodes(t, time.Second)
		require.NotEmpty(t, codes, "the product mailer should issue a reset code for this account")
		for _, code := range codes {
			env.submitReset(t, code, resetPasswordPlaceholder)
		}

		require.False(t, env.loginFormAccepts(t, usr.Login, resetPasswordPlaceholder),
			"login form accepted a password for an auth proxy account from an address outside the proxy allowlist")
		env.requireAuthProxyModule(t, usr.ID)
		env.requireProxyRejectsOutsideAllowlist(t, loginName)
	})

	t.Run("profile update does not change an auth proxy account", func(t *testing.T) {
		const loginName = "proxy-profile@example.com"
		usr := env.provisionAuthProxyUser(t, loginName)
		env.requireAuthProxyModule(t, usr.ID)

		_ = env.callAsUser(t, http.MethodPut, "/api/user", "/api/user", usr, user.UpdateUserCommand{
			Name:  "renamed-by-caller",
			Email: usr.Email,
			Login: usr.Login,
		}, env.hs.UpdateSignedInUser)

		updated := env.userByLogin(t, usr.Login)
		require.Equal(t, usr.Name, updated.Name)
		require.Equal(t, usr.Email, updated.Email)
		require.Equal(t, usr.Login, updated.Login)
	})

	t.Run("admin profile update does not change an auth proxy account", func(t *testing.T) {
		const loginName = "proxy-admin-profile@example.com"
		usr := env.provisionAuthProxyUser(t, loginName)
		env.requireAuthProxyModule(t, usr.ID)

		_ = env.callAsUser(t, http.MethodPut, "/api/users/"+fmt.Sprint(usr.ID), "/api/users/:id", usr, user.UpdateUserCommand{
			Name:  "renamed-by-admin",
			Email: usr.Email,
			Login: usr.Login,
		}, env.hs.UpdateUser)

		updated := env.userByLogin(t, usr.Login)
		require.Equal(t, usr.Name, updated.Name)
		require.Equal(t, usr.Email, updated.Email)
		require.Equal(t, usr.Login, updated.Login)
	})

	t.Run("signed-in password change does not replace an auth proxy password", func(t *testing.T) {
		const loginName = "proxy-self-password@example.com"
		usr := env.provisionAuthProxyUser(t, loginName)
		env.requireAuthProxyModule(t, usr.ID)
		env.setPassword(t, usr.ID, currentPasswordPlaceholder)
		require.True(t, env.loginFormAccepts(t, usr.Login, currentPasswordPlaceholder))

		_ = env.callAsUser(t, http.MethodPut, "/api/user/password", "/api/user/password", usr, user.ChangeUserPasswordCommand{
			OldPassword: currentPasswordPlaceholder,
			NewPassword: resetPasswordPlaceholder,
		}, env.hs.ChangeUserPassword)

		require.False(t, env.loginFormAccepts(t, usr.Login, resetPasswordPlaceholder),
			"signed-in password change installed a new password for an auth proxy account")
		require.True(t, env.loginFormAccepts(t, usr.Login, currentPasswordPlaceholder),
			"signed-in password change replaced the existing password for an auth proxy account")
	})

	t.Run("admin password update does not install a login-form password", func(t *testing.T) {
		const loginName = "proxy-admin-password@example.com"
		usr := env.provisionAuthProxyUser(t, loginName)
		env.requireAuthProxyModule(t, usr.ID)
		require.False(t, env.loginFormAccepts(t, usr.Login, resetPasswordPlaceholder))

		_ = env.callAsUser(t, http.MethodPut, "/api/admin/users/"+fmt.Sprint(usr.ID)+"/password", "/api/admin/users/:id/password", usr, dtos.AdminUpdateUserPasswordForm{
			Password: resetPasswordPlaceholder,
		}, env.hs.AdminUpdateUserPassword)

		require.False(t, env.loginFormAccepts(t, usr.Login, resetPasswordPlaceholder),
			"admin password update installed a password the login form accepts for an auth proxy account")
		env.requireProxyRejectsOutsideAllowlist(t, loginName)
	})
}

// TestAuthProxyDefaultsLeaveLoginFormEnabled records the shipped defaults the
// reset and login-form paths consult.
func TestAuthProxyDefaultsLeaveLoginFormEnabled(t *testing.T) {
	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: filepath.Join("..", ".."),
		Config:   filepath.Join("..", "..", "conf", "defaults.ini"),
	}))
	require.False(t, cfg.DisableLoginForm)
	require.False(t, cfg.DisableLogin)
	require.False(t, cfg.AuthProxy.Enabled)
}

type authProxyPasswordEnv struct {
	t             *testing.T
	cfg           *setting.Cfg
	hs            *HTTPServer
	server        *webtest.Server
	userSvc       user.Service
	authInfo      login.AuthInfoService
	notifications *notifications.NotificationService
	userSync      *sync.UserSync
	grafana       *clients.Grafana
	proxy         *clients.Proxy
	mail          *capturingMailer
	tracer        tracing.Tracer
}

func newAuthProxyPasswordEnv(t *testing.T) *authProxyPasswordEnv {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.DisableLogin = false
	cfg.DisableLoginForm = false
	cfg.AutoAssignOrg = false
	cfg.SecretKey = secretKeyPlaceholder
	cfg.EmailCodeValidMinutes = 60
	cfg.AuthProxy.Enabled = true
	cfg.AuthProxy.HeaderName = "X-WEBAUTH-USER"
	cfg.AuthProxy.HeaderProperty = "username"
	cfg.AuthProxy.AutoSignUp = true
	cfg.AuthProxy.Whitelist = proxyAllowlist
	cfg.AuthProxy.SyncTTL = 0

	staticRoot, err := filepath.Abs(filepath.Join("..", "..", "public"))
	require.NoError(t, err)
	cfg.StaticRootPath = staticRoot
	cfg.Smtp.Enabled = true
	cfg.Smtp.TemplatesPatterns = []string{"emails/*.html", "emails/*.txt"}
	cfg.Smtp.FromAddress = "from@example.com"
	cfg.Smtp.FromName = "Grafana"
	cfg.Smtp.ContentTypes = []string{"text/html", "text/plain"}

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	quotaSvc := quotatest.New(false, nil)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	tracer := tracing.InitializeTracerForTest()
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgSvc, cfg, nil, nil, tracer,
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	authStore, err := authinfoimpl.ProvideStore(context.Background(), legacysql.NewDatabaseProvider(sqlStore), secretstest.NewFakeSecretsService())
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secretstest.NewFakeSecretsService())

	mail := &capturingMailer{messages: make(chan *notifications.Message, 8)}
	ns, err := notifications.ProvideService(bus.ProvideBus(tracer), cfg, mail, nil)
	require.NoError(t, err)
	runCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = ns.Run(runCtx)
	}()

	userSync := sync.ProvideUserSync(
		userSvc,
		authinfoimpl.ProvideOSSUserProtectionService(),
		authInfo,
		quotaSvc,
		tracer,
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)
	grafanaClient := clients.ProvideGrafana(cfg, userSvc, tracer)
	proxyClient, err := clients.ProvideProxy(cfg, remotecache.NewFakeCacheStorage(), tracer, grafanaClient)
	require.NoError(t, err)

	hs := &HTTPServer{
		Cfg:                 cfg,
		SQLStore:            sqlStore,
		userService:         userSvc,
		authInfoService:     authInfo,
		NotificationService: ns,
		loginAttemptService: loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
		AuthTokenService:    authtest.NewFakeUserAuthTokenService(),
		authnService: &authntest.FakeService{
			EnabledClients: []string{authn.ClientProxy},
		},
		tracer: tracer,
	}

	server := SetupAPITestServer(t, func(serverHS *HTTPServer) {
		route := serverHS.RouteRegister
		quota := serverHS.QuotaService
		features := serverHS.Features
		license := serverHS.License
		accessControl := serverHS.AccessControl
		searchUsers := serverHS.searchUsersService
		*serverHS = *hs
		serverHS.RouteRegister = route
		serverHS.QuotaService = quota
		serverHS.Features = features
		serverHS.License = license
		serverHS.AccessControl = accessControl
		serverHS.searchUsersService = searchUsers
	})

	return &authProxyPasswordEnv{
		t:             t,
		cfg:           cfg,
		hs:            hs,
		server:        server,
		userSvc:       userSvc,
		authInfo:      authInfo,
		notifications: ns,
		userSync:      userSync,
		grafana:       grafanaClient,
		proxy:         proxyClient,
		mail:          mail,
		tracer:        tracer,
	}
}

type capturingMailer struct {
	messages chan *notifications.Message
}

func (m *capturingMailer) Send(_ context.Context, messages ...*notifications.Message) (int, error) {
	for _, msg := range messages {
		m.messages <- msg
	}
	return len(messages), nil
}

func (env *authProxyPasswordEnv) createLocalUser(t *testing.T, loginName string) *user.User {
	t.Helper()
	usr, err := env.userSvc.Create(context.Background(), &user.CreateUserCommand{
		Email: loginName,
		Login: loginName,
		Name:  "Local User",
	})
	require.NoError(t, err)
	return usr
}

func (env *authProxyPasswordEnv) provisionAuthProxyUser(t *testing.T, loginName string) *user.User {
	t.Helper()
	identity, err := env.grafana.AuthenticateProxy(context.Background(), &authn.Request{}, loginName, nil)
	require.NoError(t, err)
	require.Equal(t, login.AuthProxyAuthModule, identity.AuthenticatedBy)
	require.NoError(t, env.userSync.SyncUserHook(context.Background(), identity, &authn.Request{}))
	return env.userByLogin(t, loginName)
}

func (env *authProxyPasswordEnv) userByLogin(t *testing.T, loginName string) *user.User {
	t.Helper()
	usr, err := env.userSvc.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: loginName})
	require.NoError(t, err)
	// GetByLogin is enough for identity fields. Password reset codes also hash the
	// stored password and rands, which this read includes.
	return usr
}

func (env *authProxyPasswordEnv) requireAuthProxyModule(t *testing.T, userID int64) {
	t.Helper()
	info, err := env.authInfo.GetAuthInfo(context.Background(), &login.GetAuthInfoQuery{UserId: userID})
	require.NoError(t, err)
	require.Equal(t, login.AuthProxyAuthModule, info.AuthModule)
}

func (env *authProxyPasswordEnv) requireProxyRejectsOutsideAllowlist(t *testing.T, loginName string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = outsideProxyAllowlist
	req.Header.Set(env.cfg.AuthProxy.HeaderName, loginName)
	_, err := env.proxy.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	require.Error(t, err)
}

func (env *authProxyPasswordEnv) requestResetEmail(t *testing.T, loginName string) {
	t.Helper()
	body := strings.NewReader(fmt.Sprintf(`{"userOrEmail":%q}`, loginName))
	req := env.web().NewPostRequest("/api/user/password/send-reset-email", body)
	req.RemoteAddr = outsideProxyAllowlist
	resp, err := env.web().SendJSON(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
}

func (env *authProxyPasswordEnv) submitReset(t *testing.T, code, newPassword string) {
	t.Helper()
	body := strings.NewReader(fmt.Sprintf(`{"code":%q,"newPassword":%q,"confirmPassword":%q}`, code, newPassword, newPassword))
	req := env.web().NewPostRequest("/api/user/password/reset", body)
	req.RemoteAddr = outsideProxyAllowlist
	resp, err := env.web().SendJSON(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
}

func (env *authProxyPasswordEnv) collectResetCodes(t *testing.T, wait time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(wait)
	var codes []string
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return codes
		}
		select {
		case msg := <-env.mail.messages:
			for _, part := range msg.Body {
				if match := resetCodePattern.FindStringSubmatch(part); len(match) == 2 {
					codes = append(codes, match[1])
				}
			}
			// Keep collecting anything already queued, but do not wait out the
			// full deadline once a code has arrived and the channel is idle.
			deadline = time.Now().Add(50 * time.Millisecond)
		case <-time.After(remaining):
			return codes
		}
	}
}

func (env *authProxyPasswordEnv) loginFormAccepts(t *testing.T, loginName, password string) bool {
	t.Helper()
	if env.cfg.DisableLogin || env.cfg.DisableLoginForm {
		return false
	}
	// Same wiring as authnimpl.ProvideRegistration: the form client is registered
	// while the login form is enabled and delegates to the Grafana password client.
	form := clients.ProvideForm(clients.ProvidePassword(
		loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
		env.tracer,
		env.grafana,
	))
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(fmt.Sprintf(`{"user":%q,"password":%q}`, loginName, password)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = outsideProxyAllowlist
	_, err := form.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	return err == nil
}

func (env *authProxyPasswordEnv) setPassword(t *testing.T, userID int64, password string) {
	t.Helper()
	pw := user.Password(password)
	require.NoError(t, env.userSvc.Update(context.Background(), &user.UpdateUserCommand{
		UserID:   userID,
		Password: &pw,
	}))
}

func (env *authProxyPasswordEnv) callAsUser(t *testing.T, method, url, pattern string, usr *user.User, body any, handler func(*contextmodel.ReqContext) response.Response) int {
	t.Helper()
	sc := setupScenarioContext(t, url)
	sc.defaultHandler = routing.Wrap(func(c *contextmodel.ReqContext) response.Response {
		c.Req.Body = mockRequestBody(body)
		c.Req.Header.Set("Content-Type", "application/json")
		c.SignedInUser = &user.SignedInUser{
			UserID: usr.ID,
			Login:  usr.Login,
			Email:  usr.Email,
			Name:   usr.Name,
		}
		c.IsSignedIn = true
		return handler(c)
	})
	switch method {
	case http.MethodPut:
		sc.m.Put(pattern, sc.defaultHandler)
	default:
		t.Fatalf("unsupported method %s", method)
	}
	sc.fakeReq(method, url).exec()
	return sc.resp.Code
}

func (env *authProxyPasswordEnv) web() *webtest.Server {
	return env.server
}
