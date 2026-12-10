package api

import (
	"bytes"
	"context"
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
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/models/usertoken"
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

// Placeholders only. These are not credentials for any deployed system.
const (
	changeOldPassword   = "placeholder-old-password"
	changeNewPassword   = "placeholder-new-password"
	changeWrongPassword = "placeholder-wrong-password"
)

type passwordChangeEnv struct {
	cfg      *setting.Cfg
	store    db.DB
	users    user.Service
	tokens   *authimpl.UserAuthTokenService
	sessions *clients.Session
	hs       *HTTPServer
}

func newPasswordChangeEnv(t *testing.T) *passwordChangeEnv {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.SecretKey = "placeholder-secret-key"
	cfg.LoginCookieName = "grafana_session"
	cfg.LoginMaxLifetime = 720 * time.Hour
	cfg.LoginMaxInactiveLifetime = 168 * time.Hour
	cfg.TokenRotationIntervalMinutes = 10

	store := db.NewTestStore(t, db.WithCfg(cfg))
	sqlProvider := legacysql.NewDatabaseProvider(store)
	tracer := tracing.InitializeTracerForTest()

	userSvc, err := userimpl.NewLegacyService(
		sqlProvider,
		orgtest.NewOrgServiceFake(),
		cfg,
		teamtest.NewFakeService(),
		localcache.ProvideService(),
		tracer,
		quotatest.New(false, nil),
		supportbundlestest.NewFakeBundleService(),
	)
	require.NoError(t, err)

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	tokenSvc, err := authimpl.ProvideUserAuthTokenService(
		context.Background(),
		sqlProvider,
		nil,
		quotatest.New(false, nil),
		fakes.NewFakeSecretsService(),
		cfgProvider,
		tracer,
		featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)

	return &passwordChangeEnv{
		cfg:    cfg,
		store:  store,
		users:  userSvc,
		tokens: tokenSvc,
		sessions: clients.ProvideSession(
			cfgProvider,
			tokenSvc,
			&authinfotest.FakeService{ExpectedError: user.ErrUserNotFound},
			tracer,
		),
		hs: &HTTPServer{
			Cfg:              cfg,
			userService:      userSvc,
			authInfoService:  &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound},
			AuthTokenService: tokenSvc,
		},
	}
}

func (e *passwordChangeEnv) createUser(t *testing.T, login string) *user.User {
	t.Helper()
	created, err := e.users.Create(context.Background(), &user.CreateUserCommand{
		Login:        login,
		Email:        login + "@example.com",
		Name:         login,
		Password:     user.Password(changeOldPassword),
		SkipOrgSetup: true,
	})
	require.NoError(t, err)
	return created
}

func (e *passwordChangeEnv) issueSession(t *testing.T, account *user.User) string {
	t.Helper()
	issued, err := e.tokens.CreateToken(context.Background(), &auth.CreateTokenCommand{
		User:      account,
		ClientIP:  net.ParseIP("192.0.2.21"),
		UserAgent: "session-test",
	})
	require.NoError(t, err)
	require.NotEmpty(t, issued.UnhashedToken)
	return issued.UnhashedToken
}

func (e *passwordChangeEnv) authenticate(rawToken string) (*authn.Identity, error) {
	req := httptest.NewRequest(http.MethodGet, "/api/user", nil)
	recorder := httptest.NewRecorder()
	authn.WriteSessionCookie(recorder, e.cfg, &usertoken.UserToken{
		UnhashedToken: rawToken,
		RotatedAt:     time.Now().Unix(),
	})
	for _, cookie := range recorder.Result().Cookies() {
		req.AddCookie(cookie)
	}
	return e.sessions.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func requireChangedSessionFor(t *testing.T, env *passwordChangeEnv, rawToken string, userID int64) {
	t.Helper()
	ident, err := env.authenticate(rawToken)
	require.NoError(t, err)
	require.NotNil(t, ident)
	require.Equal(t, strconv.FormatInt(userID, 10), ident.ID)
}

func requireChangedSessionRejected(t *testing.T, env *passwordChangeEnv, rawToken string) {
	t.Helper()
	ident, err := env.authenticate(rawToken)
	require.Error(t, err)
	require.Nil(t, ident)
}

func storedChangedPassword(t *testing.T, users user.Service, userID int64) user.Password {
	t.Helper()
	account, err := users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: userID})
	require.NoError(t, err)
	return account.Password
}

func (e *passwordChangeEnv) changePassword(t *testing.T, account *user.User, oldPassword, newPassword string) responseStatus {
	t.Helper()
	body := []byte(`{"oldPassword":"` + oldPassword + `","newPassword":"` + newPassword + `"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/user/password", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := e.hs.ChangeUserPassword(&contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodPut, httptest.NewRecorder()),
		},
		SignedInUser: &user.SignedInUser{UserID: account.ID, Login: account.Login},
		IsSignedIn:   true,
		Logger:       log.New("user-password-session-test"),
	})
	require.NotNil(t, resp)
	return responseStatus{code: resp.Status()}
}

type responseStatus struct {
	code int
}

func TestIntegrationChangeUserPasswordRevokesOnlyThatUsersSessions(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordChangeEnv(t)
	bystander := env.createUser(t, "bystander-user")
	target := env.createUser(t, "target-user")
	bystanderSession := env.issueSession(t, bystander)
	targetSession := env.issueSession(t, target)
	targetSecondSession := env.issueSession(t, target)
	targetPasswordBefore := storedChangedPassword(t, env.users, target.ID)
	bystanderPasswordBefore := storedChangedPassword(t, env.users, bystander.ID)

	requireChangedSessionFor(t, env, bystanderSession, bystander.ID)
	requireChangedSessionFor(t, env, targetSession, target.ID)

	status := env.changePassword(t, target, changeOldPassword, changeNewPassword)
	require.Equal(t, http.StatusOK, status.code)
	require.NotEqual(t, targetPasswordBefore, storedChangedPassword(t, env.users, target.ID))
	require.Equal(t, bystanderPasswordBefore, storedChangedPassword(t, env.users, bystander.ID))
	requireChangedSessionRejected(t, env, targetSession)
	requireChangedSessionRejected(t, env, targetSecondSession)
	requireChangedSessionFor(t, env, bystanderSession, bystander.ID)
}

func TestIntegrationChangeUserPasswordDoesNotRevokeWhenOldPasswordIsRejected(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordChangeEnv(t)
	target := env.createUser(t, "rejected-user")
	session := env.issueSession(t, target)
	passwordBefore := storedChangedPassword(t, env.users, target.ID)

	status := env.changePassword(t, target, changeWrongPassword, changeNewPassword)
	require.NotEqual(t, http.StatusOK, status.code)
	require.Equal(t, passwordBefore, storedChangedPassword(t, env.users, target.ID))
	requireChangedSessionFor(t, env, session, target.ID)
}

func TestIntegrationChangeUserPasswordSurfacesRevocationFailure(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordChangeEnv(t)
	target := env.createUser(t, "revoke-user")
	_ = env.issueSession(t, target)

	err := env.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, execErr := sess.Exec("DROP TABLE user_auth_token")
		return execErr
	})
	require.NoError(t, err)

	status := env.changePassword(t, target, changeOldPassword, changeNewPassword)
	require.NotEqual(t, http.StatusOK, status.code)
}
