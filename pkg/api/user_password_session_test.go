package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// TestIntegrationProfilePasswordChangeRevokesExistingSessions is the security
// property for PUT /api/user/password: after that change succeeds, every
// session cookie issued for that user beforehand must fail session
// authentication. A session belonging to a different user must still succeed.
// A rejected change must not end any session.
func TestIntegrationProfilePasswordChangeRevokesExistingSessions(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		currentPassword  = "placeholder-current"
		updatedPassword  = "placeholder-updated"
		rejectedPassword = "placeholder-rejected"
	)

	env := setupPasswordSessionEnv(t)
	owner := env.createUser(t, "profile-owner", currentPassword)
	other := env.createUser(t, "profile-other", currentPassword)

	ownerBrowser := env.issueSession(t, owner.ID)
	stolen := env.issueSession(t, owner.ID)
	otherSession := env.issueSession(t, other.ID)

	env.requireSession(t, ownerBrowser, owner.ID)
	env.requireSession(t, stolen, owner.ID)
	env.requireSession(t, otherSession, other.ID)
	env.requirePassword(t, owner.Login, currentPassword, owner.ID)
	env.requirePasswordRejected(t, owner.Login, updatedPassword)

	rejected := env.changePassword(t, owner, rejectedPassword, updatedPassword, ownerBrowser)
	require.GreaterOrEqual(t, rejected.Status(), 400)
	env.requirePassword(t, owner.Login, currentPassword, owner.ID)
	env.requireSession(t, ownerBrowser, owner.ID)
	env.requireSession(t, stolen, owner.ID)
	env.requireSession(t, otherSession, other.ID)

	changed := env.changePassword(t, owner, currentPassword, updatedPassword, ownerBrowser)
	require.Less(t, changed.Status(), 300, "profile password change should succeed for a local user")
	env.requirePassword(t, owner.Login, updatedPassword, owner.ID)
	env.requirePasswordRejected(t, owner.Login, currentPassword)

	env.requireSessionEnded(t, ownerBrowser, owner.ID)
	env.requireSessionEnded(t, stolen, owner.ID)
	env.requireSession(t, otherSession, other.ID)

	fresh := env.issueSession(t, owner.ID)
	env.requireSession(t, fresh, owner.ID)
}

type passwordSessionEnv struct {
	cfg      *setting.Cfg
	users    user.Service
	tokens   auth.UserTokenService
	sessions *clients.Session
	password *clients.Grafana
	hs       *HTTPServer
}

func setupPasswordSessionEnv(t *testing.T) *passwordSessionEnv {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.LoginCookieName = "grafana_session"
	cfg.LoginMaxInactiveLifetime = 7 * 24 * time.Hour
	cfg.LoginMaxLifetime = 30 * 24 * time.Hour
	cfg.TokenRotationIntervalMinutes = 10
	cfg.SecretKey = "test-secret-key"
	cfg.BasicAuthStrongPasswordPolicy = false
	cfg.DisableLogin = false

	sqlStore := db.NewTestStore(t, db.WithCfg(cfg))
	sql := legacysql.NewDatabaseProvider(sqlStore)
	tracer := tracing.InitializeTracerForTest()
	quotaSvc := quotatest.New(false, nil)

	userSvc, err := userimpl.ProvideService(
		sql,
		orgtest.NewOrgServiceFake(),
		cfg,
		teamtest.NewFakeService(),
		localcache.ProvideService(),
		tracer,
		quotaSvc,
		supportbundlestest.NewFakeBundleService(),
		nil,
	)
	require.NoError(t, err)

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	tokenSvc, err := authimpl.ProvideUserAuthTokenService(
		context.Background(),
		sql,
		serverlock.ProvideService(sql, tracer),
		quotaSvc,
		fakes.NewFakeSecretsService(),
		cfgProvider,
		tracer,
		featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)

	authInfo := &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound}
	hs := &HTTPServer{
		log:              log.New("test"),
		Cfg:              cfg,
		AuthTokenService: tokenSvc,
		userService:      userSvc,
		authInfoService:  authInfo,
	}

	return &passwordSessionEnv{
		cfg:      cfg,
		users:    userSvc,
		tokens:   tokenSvc,
		sessions: clients.ProvideSession(cfgProvider, tokenSvc, authInfo, tracer),
		password: clients.ProvideGrafana(cfg, userSvc, tracer),
		hs:       hs,
	}
}

func (e *passwordSessionEnv) createUser(t *testing.T, login, password string) *user.User {
	t.Helper()

	created, err := e.users.Create(context.Background(), &user.CreateUserCommand{
		Login:        login,
		Email:        login + "@example.com",
		Password:     user.Password(password),
		SkipOrgSetup: true,
	})
	require.NoError(t, err)
	require.NotZero(t, created.ID)
	return created
}

func (e *passwordSessionEnv) issueSession(t *testing.T, userID int64) *auth.UserToken {
	t.Helper()

	token, err := e.tokens.CreateToken(context.Background(), &auth.CreateTokenCommand{
		User:      &user.User{ID: userID},
		ClientIP:  net.ParseIP("192.0.2.10"),
		UserAgent: "profile-password-test",
	})
	require.NoError(t, err)
	require.NotEmpty(t, token.UnhashedToken)
	return token
}

func (e *passwordSessionEnv) changePassword(t *testing.T, account *user.User, oldPassword, newPassword string, browser *auth.UserToken) *responseStatus {
	t.Helper()

	body, err := json.Marshal(user.ChangeUserPasswordCommand{
		OldPassword: user.Password(oldPassword),
		NewPassword: user.Password(newPassword),
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPut, "/api/user/password", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{Req: req},
		SignedInUser: &user.SignedInUser{
			UserID: account.ID,
			Login:  account.Login,
			Email:  account.Email,
		},
		IsSignedIn: true,
		UserToken:  browser,
		Logger:     log.New("test"),
	}

	resp := e.hs.ChangeUserPassword(reqCtx)
	require.NotNil(t, resp)
	return &responseStatus{status: resp.Status()}
}

type responseStatus struct {
	status int
}

func (r *responseStatus) Status() int {
	return r.status
}

func (e *passwordSessionEnv) requireSession(t *testing.T, token *auth.UserToken, userID int64) {
	t.Helper()

	ident, err := e.authenticateSession(token)
	require.NoError(t, err)
	require.Equal(t, strconv.FormatInt(userID, 10), ident.ID)
}

func (e *passwordSessionEnv) requireSessionEnded(t *testing.T, token *auth.UserToken, userID int64) {
	t.Helper()

	ident, err := e.authenticateSession(token)
	if err == nil {
		t.Fatalf("session issued before the password change still authenticated user %s", ident.ID)
	}
	if ident != nil && ident.ID == strconv.FormatInt(userID, 10) {
		t.Fatalf("session issued before the password change still authenticated user %s", ident.ID)
	}
}

func (e *passwordSessionEnv) authenticateSession(token *auth.UserToken) (*authn.Identity, error) {
	req := httptest.NewRequest(http.MethodGet, "/api/user", nil)
	req.AddCookie(&http.Cookie{Name: e.cfg.LoginCookieName, Value: token.UnhashedToken})
	return e.sessions.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func (e *passwordSessionEnv) requirePassword(t *testing.T, login, password string, userID int64) {
	t.Helper()

	ident, err := e.password.AuthenticatePassword(context.Background(), &authn.Request{
		HTTPRequest: httptest.NewRequest(http.MethodPost, "/login", nil),
	}, login, password)
	require.NoError(t, err)
	require.Equal(t, strconv.FormatInt(userID, 10), ident.ID)
}

func (e *passwordSessionEnv) requirePasswordRejected(t *testing.T, login, password string) {
	t.Helper()

	ident, err := e.password.AuthenticatePassword(context.Background(), &authn.Request{
		HTTPRequest: httptest.NewRequest(http.MethodPost, "/login", nil),
	}, login, password)
	require.Error(t, err)
	require.Nil(t, ident)
}
