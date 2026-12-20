package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ldap/multildap"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/services/notifications"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	// Obvious placeholders. These are not real credentials.
	placeholderCurrentPassword  = "placeholder-current-password"
	placeholderAttackerPassword = "placeholder-attacker-password"
)

// TestIntegrationExternalUserPasswordResetIgnoresOlderEnabledProvider checks that an
// account with any still-enabled external provider cannot gain a local password or
// change its login identity, even when a newer login record belongs to a provider
// that has since been disabled.
func TestIntegrationExternalUserPasswordResetIgnoresOlderEnabledProvider(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	f := newExternalUserFixture(t)
	require.False(t, f.cfg.DisableLoginForm, "shipped default leaves the login form enabled")
	require.False(t, f.cfg.DisableLogin, "shipped default leaves Grafana login enabled")

	t.Run("public reset does not mail or install a password when an older provider is still enabled", func(t *testing.T) {
		for _, sc := range f.scenarios() {
			t.Run(sc.name, func(t *testing.T) {
				usr := f.account(t, sc.login("reset-mail"), sc.email("reset-mail"), sc.providers)
				before := f.reload(t, usr.Login)
				resetCount, emailCount := f.notifier.counts()

				res := f.postJSON(t, "/api/user/password/send-reset-email", dtos.SendResetPasswordEmailForm{UserOrEmail: usr.Login}, nil)
				require.Equal(t, http.StatusOK, res.StatusCode, bodyString(res))

				afterReset, afterEmail := f.notifier.counts()
				require.Equal(t, resetCount, afterReset, "reset mail was handed to the notification service")
				require.Equal(t, emailCount, afterEmail, "an email was handed to the notification service")
				require.True(t, samePassword(before, f.reload(t, usr.Login)), "public reset changed the stored password")
				f.assertFormLoginRejected(t, usr.Login, placeholderAttackerPassword)
			})
		}
	})

	t.Run("reset code does not install a password that the login form accepts", func(t *testing.T) {
		for _, sc := range f.scenarios() {
			t.Run(sc.name, func(t *testing.T) {
				usr := f.account(t, sc.login("reset-code"), sc.email("reset-code"), sc.providers)
				before := f.reload(t, usr.Login)
				code := f.mintResetCode(t, before)

				res := f.postJSON(t, "/api/user/password/reset", dtos.ResetUserPasswordForm{
					Code:            code,
					NewPassword:     placeholderAttackerPassword,
					ConfirmPassword: placeholderAttackerPassword,
				}, nil)
				f.assertPasswordUnchanged(t, before, usr.Login, placeholderAttackerPassword)
				require.NotEqual(t, http.StatusOK, res.StatusCode, bodyString(res))
			})
		}
	})

	t.Run("admin password update does not install a local password", func(t *testing.T) {
		for _, sc := range f.scenarios() {
			t.Run(sc.name, func(t *testing.T) {
				usr := f.account(t, sc.login("admin-pw"), sc.email("admin-pw"), sc.providers)
				before := f.reload(t, usr.Login)

				// Same handler the admin route calls after the password-update permission check.
				res := f.sendJSON(t, http.MethodPut, "/api/testing/admin/users/"+strconv.FormatInt(usr.ID, 10)+"/password", dtos.AdminUpdateUserPasswordForm{
					Password: placeholderAttackerPassword,
				}, nil)
				f.assertPasswordUnchanged(t, before, usr.Login, placeholderAttackerPassword)
				require.NotEqual(t, http.StatusOK, res.StatusCode, bodyString(res))
			})
		}
	})

	t.Run("signed-in password change does not replace the local password", func(t *testing.T) {
		for _, sc := range f.scenarios() {
			t.Run(sc.name, func(t *testing.T) {
				usr := f.account(t, sc.login("self-pw"), sc.email("self-pw"), sc.providers)
				f.setPassword(t, usr.ID, placeholderCurrentPassword)
				before := f.reload(t, usr.Login)

				res := f.sendJSON(t, http.MethodPut, "/api/user/password", user.ChangeUserPasswordCommand{
					OldPassword: placeholderCurrentPassword,
					NewPassword: placeholderAttackerPassword,
				}, signedIn(usr))
				f.assertPasswordUnchanged(t, before, usr.Login, placeholderAttackerPassword)
				f.assertFormLoginAccepted(t, usr.Login, placeholderCurrentPassword)
				require.NotEqual(t, http.StatusOK, res.StatusCode, bodyString(res))
			})
		}
	})

	t.Run("profile identity edit does not change login email or name", func(t *testing.T) {
		for _, sc := range f.scenarios() {
			t.Run(sc.name, func(t *testing.T) {
				usr := f.account(t, sc.login("profile"), sc.email("profile"), sc.providers)
				before := f.reload(t, usr.Login)

				res := f.sendJSON(t, http.MethodPut, "/api/user", user.UpdateUserCommand{
					Login: "taken-over-" + usr.Login,
					Email: "taken-over-" + usr.Email,
					Name:  "Taken Over",
				}, signedIn(usr))
				after, err := f.users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: usr.ID})
				require.NoError(t, err)
				require.Equal(t, before.Login, after.Login)
				require.Equal(t, before.Email, after.Email)
				require.Equal(t, before.Name, after.Name)
				require.NotEqual(t, http.StatusOK, res.StatusCode, bodyString(res))
			})
		}
	})

	t.Run("a disabled provider alone still allows a local password", func(t *testing.T) {
		usr := f.account(t, "disabled-only", "disabled-only@example.com", []authProvider{{
			module: login.GitLabAuthModule,
			authID: "gitlab-disabled-only",
		}})
		before := f.reload(t, usr.Login)
		resetCount, _ := f.notifier.counts()
		beforeMail := f.mailer.count()

		res := f.postJSON(t, "/api/user/password/send-reset-email", dtos.SendResetPasswordEmailForm{UserOrEmail: usr.Email}, nil)
		require.Equal(t, http.StatusOK, res.StatusCode, bodyString(res))
		afterReset, _ := f.notifier.counts()
		require.Greater(t, afterReset, resetCount, "reset mail was not sent for an account whose providers are all disabled")

		code := f.readResetCode(t, beforeMail)
		res = f.postJSON(t, "/api/user/password/reset", dtos.ResetUserPasswordForm{
			Code:            code,
			NewPassword:     placeholderAttackerPassword,
			ConfirmPassword: placeholderAttackerPassword,
		}, nil)
		require.Equal(t, http.StatusOK, res.StatusCode, bodyString(res))
		require.False(t, samePassword(before, f.reload(t, usr.Login)))
		f.assertFormLoginAccepted(t, usr.Login, placeholderAttackerPassword)
	})

	t.Run("an enabled provider alone still blocks password reset", func(t *testing.T) {
		usr := f.account(t, "enabled-only", "enabled-only@example.com", []authProvider{{
			module: login.LDAPAuthModule,
			authID: "ldap-enabled-only",
		}})
		before := f.reload(t, usr.Login)
		resetCount, emailCount := f.notifier.counts()

		res := f.postJSON(t, "/api/user/password/send-reset-email", dtos.SendResetPasswordEmailForm{UserOrEmail: usr.Login}, nil)
		require.Equal(t, http.StatusOK, res.StatusCode, bodyString(res))
		afterReset, afterEmail := f.notifier.counts()
		require.Equal(t, resetCount, afterReset)
		require.Equal(t, emailCount, afterEmail)
		require.True(t, samePassword(before, f.reload(t, usr.Login)))
		f.assertFormLoginRejected(t, usr.Login, placeholderAttackerPassword)
	})
}

type authProvider struct {
	module string
	authID string
}

type providerScenario struct {
	name      string
	providers []authProvider
}

func (s providerScenario) login(action string) string {
	return strings.ReplaceAll(s.name, " ", "-") + "-" + action
}

func (s providerScenario) email(action string) string {
	return s.login(action) + "@example.com"
}

type externalUserFixture struct {
	t        *testing.T
	cfg      *setting.Cfg
	hs       *HTTPServer
	users    user.Service
	userSync *sync.UserSync
	notifier *recordingNotifications
	mailer   *captureMailer
	form     *clients.Form
	server   *webtest.Server
}

func (f *externalUserFixture) scenarios() []providerScenario {
	return []providerScenario{
		{
			name: "ldap then disabled jwt",
			providers: []authProvider{
				{module: login.LDAPAuthModule, authID: "ldap-id"},
				{module: login.JWTModule, authID: "jwt-id"},
			},
		},
		{
			name: "github then disabled gitlab",
			providers: []authProvider{
				{module: login.GithubAuthModule, authID: "github-id"},
				{module: login.GitLabAuthModule, authID: "gitlab-id"},
			},
		},
	}
}

func newExternalUserFixture(t *testing.T) *externalUserFixture {
	t.Helper()

	cfg, err := setting.NewCfgFromArgs(setting.CommandLineArgs{
		HomePath: "../../",
		Config:   "../../conf/defaults.ini",
	})
	require.NoError(t, err)
	cfg.LDAPAuthEnabled = true
	cfg.LDAPAllowSignup = true
	cfg.PublicDashboardsEnabled = false
	cfg.VerifyEmailEnabled = false
	cfg.Smtp.Enabled = true
	cfg.Smtp.FromAddress = "grafana@example.com"
	cfg.Smtp.FromName = "Grafana"
	cfg.Smtp.ContentTypes = []string{"text/html", "text/plain"}
	cfg.SecretKey = "placeholder-secret-key"
	cfg.BruteForceLoginProtectionMaxAttempts = 100
	cfg.DisableIPAddressLoginProtection = true

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	sqlstore.SeedDefaultOrgAndUser(t, sqlStore)
	sql := legacysql.NewDatabaseProvider(sqlStore)
	tracer := tracing.InitializeTracerForTest()
	quota := quotatest.New(false, nil)
	orgService, err := orgimpl.ProvideService(sql, cfg, quota)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		sql, orgService, cfg, nil, localcache.ProvideService(), tracer, quota,
		supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	secrets := fakes.NewFakeSecretsService()
	authStore, err := authinfoimpl.ProvideStore(context.Background(), sql, secrets)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secrets)
	userSync := sync.ProvideUserSync(
		userService, authinfoimpl.ProvideOSSUserProtectionService(), authInfo, quota, tracer,
		featuremgmt.WithFeatures(), cfg, nil,
	)

	lock := serverlock.ProvideService(sql, tracer)
	attempts := loginattemptimpl.ProvideService(sqlStore, cfg, lock)

	mailer := &captureMailer{notify: make(chan struct{}, 8), mu: make(chan struct{}, 1)}
	ns, err := notifications.ProvideService(bus.ProvideBus(tracer), cfg, mailer, nil)
	require.NoError(t, err)
	mailCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ns.Run(mailCtx) }()
	recorder := &recordingNotifications{inner: ns, mu: make(chan struct{}, 1)}

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	providers := &oauthProviderState{infos: map[string]*social.OAuthInfo{
		social.GitHubProviderName: {Enabled: true},
		social.GitlabProviderName: {Enabled: false},
	}}
	authnSvc := authnimpl.ProvideService(cfg, tracer, authtest.NewFakeUserAuthTokenService(), &usagestats.NoopUsageStats{}, prometheus.NewRegistry(), authInfo)
	for _, name := range []string{social.GitHubProviderName, social.GitlabProviderName} {
		authnSvc.RegisterClient(clients.ProvideOAuth(
			authn.ClientWithPrefix(name), cfgProvider, nil, providers, setting.ProvideProvider(cfg),
			featuremgmt.WithFeatures(), tracer,
		))
	}

	form := clients.ProvideForm(clients.ProvidePassword(
		attempts, tracer,
		clients.ProvideLDAP(cfg, rejectingDirectory{}, userService, authInfo, tracer),
		clients.ProvideGrafana(cfg, userService, tracer),
	))

	f := &externalUserFixture{
		t:        t,
		cfg:      cfg,
		users:    userService,
		userSync: userSync,
		notifier: recorder,
		mailer:   mailer,
		form:     form,
	}

	f.server = SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.authInfoService = authInfo
		hs.userService = userService
		hs.NotificationService = recorder
		hs.loginAttemptService = attempts
		hs.AuthTokenService = authtest.NewFakeUserAuthTokenService()
		hs.authnService = authnSvc
		hs.SQLStore = sqlStore
		hs.log = log.New("api-test")
		f.hs = hs
	})
	// Admin password changes are behind a permission check. Bind the same handler
	// without that check so the test observes the external-user guard itself.
	f.server.Mux.Put("/api/testing/admin/users/:id/password", routing.Wrap(f.hs.AdminUpdateUserPassword))

	clock := time.Now()
	authinfoimpl.GetTime = func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}
	t.Cleanup(func() { authinfoimpl.GetTime = time.Now })

	return f
}

func (f *externalUserFixture) account(t *testing.T, loginName, email string, providers []authProvider) *user.User {
	t.Helper()
	var synced *authn.Identity
	for _, provider := range providers {
		emailCopy := email
		loginCopy := loginName
		synced = &authn.Identity{
			Login:           loginName,
			Email:           email,
			Name:            loginName,
			AuthID:          provider.authID + ":" + loginName,
			AuthenticatedBy: provider.module,
			ClientParams: authn.ClientParams{
				SyncUser:    true,
				AllowSignUp: true,
				LookUpParams: login.UserLookupParams{
					Email: &emailCopy,
					Login: &loginCopy,
				},
			},
		}
		require.NoError(t, f.userSync.SyncUserHook(context.Background(), synced, &authn.Request{}))
	}
	return f.reload(t, loginName)
}

func (f *externalUserFixture) reload(t *testing.T, loginName string) *user.User {
	t.Helper()
	usr, err := f.users.GetByLoginWithPassword(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: loginName})
	require.NoError(t, err)
	return usr
}

func (f *externalUserFixture) setPassword(t *testing.T, userID int64, password user.Password) {
	t.Helper()
	require.NoError(t, f.users.Update(context.Background(), &user.UpdateUserCommand{UserID: userID, Password: &password}))
}

func (f *externalUserFixture) postJSON(t *testing.T, path string, body any, usr *user.SignedInUser) *http.Response {
	t.Helper()
	return f.sendJSON(t, http.MethodPost, path, body, usr)
}

func (f *externalUserFixture) sendJSON(t *testing.T, method, path string, body any, usr *user.SignedInUser) *http.Response {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := f.server.NewRequest(method, path, strings.NewReader(string(payload)))
	if usr != nil {
		req = webtest.RequestWithSignedInUser(req, usr)
	}
	res, err := f.server.SendJSON(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func (f *externalUserFixture) mintResetCode(t *testing.T, usr *user.User) string {
	t.Helper()
	before := f.mailer.count()
	require.NoError(t, f.notifier.inner.SendResetPasswordEmail(context.Background(), &notifications.SendResetPasswordEmailCommand{User: usr}))
	return f.readResetCode(t, before)
}

func (f *externalUserFixture) readResetCode(t *testing.T, before int) string {
	t.Helper()
	var body string
	require.Eventually(t, func() bool {
		msgs := f.mailer.snapshot()
		if len(msgs) <= before {
			return false
		}
		msg := msgs[len(msgs)-1]
		body = msg.Body["text/html"]
		if body == "" {
			body = msg.Body["text/plain"]
		}
		return strings.Contains(body, "code=")
	}, 3*time.Second, 10*time.Millisecond)
	match := resetCodePattern.FindStringSubmatch(body)
	require.Len(t, match, 2)
	return match[1]
}

func (f *externalUserFixture) assertPasswordUnchanged(t *testing.T, before *user.User, loginName, rejectedPassword string) {
	t.Helper()
	after := f.reload(t, loginName)
	require.True(t, samePassword(before, after), "stored password changed")
	f.assertFormLoginRejected(t, loginName, rejectedPassword)
}

func (f *externalUserFixture) assertFormLoginRejected(t *testing.T, username, password string) {
	t.Helper()
	identity, err := f.authenticateForm(t, username, password)
	authenticatedBy := ""
	if identity != nil {
		authenticatedBy = identity.AuthenticatedBy
	}
	require.Error(t, err, "form accepted the password, authenticatedBy=%s", authenticatedBy)
	require.Nil(t, identity)
}

func (f *externalUserFixture) assertFormLoginAccepted(t *testing.T, username, password string) {
	t.Helper()
	identity, err := f.authenticateForm(t, username, password)
	require.NoError(t, err)
	require.NotNil(t, identity)
	require.Equal(t, login.PasswordAuthModule, identity.AuthenticatedBy)
}

func (f *externalUserFixture) authenticateForm(t *testing.T, username, password string) (*authn.Identity, error) {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"user": username, "password": password})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.20:443"
	return f.form.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

var resetCodePattern = regexp.MustCompile(`code=([0-9A-Fa-f]+)`)

func signedIn(usr *user.User) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  usr.ID,
		UserUID: usr.UID,
		Login:   usr.Login,
		Email:   usr.Email,
		Name:    usr.Name,
		OrgID:   usr.OrgID,
	}
}

func samePassword(before, after *user.User) bool {
	if before.Salt != after.Salt {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(before.Password), []byte(after.Password)) == 1
}

func bodyString(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

var errOAuthProviderUnused = errors.New("oauth provider is not used by this test")

// rejectingDirectory is the external directory the login form consults before
// the local password. It refuses every password, which is the attacker's
// position when the still-enabled provider would not accept that password.
type rejectingDirectory struct{}

func (rejectingDirectory) Login(*login.LoginUserQuery) (*login.ExternalUserInfo, error) {
	return nil, multildap.ErrInvalidCredentials
}

func (rejectingDirectory) User(string) (*login.ExternalUserInfo, error) {
	return nil, multildap.ErrCouldNotFindUser
}

func (rejectingDirectory) Enabled() bool { return true }

type oauthProviderState struct {
	infos map[string]*social.OAuthInfo
}

func (o *oauthProviderState) GetOAuthProviders(context.Context) (map[string]bool, error) {
	out := make(map[string]bool, len(o.infos))
	for name, info := range o.infos {
		out[name] = info.Enabled
	}
	return out, nil
}

func (o *oauthProviderState) GetOAuthHttpClient(context.Context, string) (*http.Client, error) {
	return nil, errOAuthProviderUnused
}

func (o *oauthProviderState) GetConnector(context.Context, string) (social.SocialConnector, error) {
	return nil, errOAuthProviderUnused
}

func (o *oauthProviderState) GetOAuthInfoProvider(_ context.Context, name string) (*social.OAuthInfo, error) {
	info, ok := o.infos[name]
	if !ok {
		return nil, errOAuthProviderUnused
	}
	return info, nil
}

func (o *oauthProviderState) GetOAuthInfoProviders(context.Context) (map[string]*social.OAuthInfo, error) {
	return o.infos, nil
}

type recordingNotifications struct {
	inner             *notifications.NotificationService
	mu                chan struct{}
	resetCount        int
	emailCount        int
	emailSyncCount    int
	verificationCount int
	webhookCount      int
}

func (r *recordingNotifications) lock() func() {
	if r.mu == nil {
		r.mu = make(chan struct{}, 1)
	}
	r.mu <- struct{}{}
	return func() { <-r.mu }
}

func (r *recordingNotifications) counts() (reset int, emails int) {
	unlock := r.lock()
	defer unlock()
	return r.resetCount, r.emailCount
}

func (r *recordingNotifications) SendResetPasswordEmail(ctx context.Context, cmd *notifications.SendResetPasswordEmailCommand) error {
	unlock := r.lock()
	r.resetCount++
	unlock()
	return r.inner.SendResetPasswordEmail(ctx, cmd)
}

func (r *recordingNotifications) SendEmailCommandHandler(ctx context.Context, cmd *notifications.SendEmailCommand) error {
	unlock := r.lock()
	r.emailCount++
	unlock()
	return r.inner.SendEmailCommandHandler(ctx, cmd)
}

func (r *recordingNotifications) SendEmailCommandHandlerSync(ctx context.Context, cmd *notifications.SendEmailCommandSync) error {
	unlock := r.lock()
	r.emailSyncCount++
	unlock()
	return r.inner.SendEmailCommandHandlerSync(ctx, cmd)
}

func (r *recordingNotifications) SendVerificationEmail(ctx context.Context, cmd *notifications.SendVerifyEmailCommand) error {
	unlock := r.lock()
	r.verificationCount++
	unlock()
	return r.inner.SendVerificationEmail(ctx, cmd)
}

func (r *recordingNotifications) SendWebhookSync(ctx context.Context, cmd *notifications.SendWebhookSync) error {
	unlock := r.lock()
	r.webhookCount++
	unlock()
	return r.inner.SendWebhookSync(ctx, cmd)
}

func (r *recordingNotifications) ValidateResetPasswordCode(ctx context.Context, query *notifications.ValidateResetPasswordCodeQuery, userByLogin notifications.GetUserByLoginFunc) (*user.User, error) {
	return r.inner.ValidateResetPasswordCode(ctx, query, userByLogin)
}

type captureMailer struct {
	mu     chan struct{}
	sent   []*notifications.Message
	notify chan struct{}
}

func (m *captureMailer) lock() func() {
	if m.mu == nil {
		m.mu = make(chan struct{}, 1)
	}
	m.mu <- struct{}{}
	return func() { <-m.mu }
}

func (m *captureMailer) Send(_ context.Context, messages ...*notifications.Message) (int, error) {
	unlock := m.lock()
	m.sent = append(m.sent, messages...)
	unlock()
	select {
	case m.notify <- struct{}{}:
	default:
	}
	return len(messages), nil
}

func (m *captureMailer) count() int {
	unlock := m.lock()
	defer unlock()
	return len(m.sent)
}

func (m *captureMailer) snapshot() []*notifications.Message {
	unlock := m.lock()
	defer unlock()
	out := make([]*notifications.Message, len(m.sent))
	copy(out, m.sent)
	return out
}
