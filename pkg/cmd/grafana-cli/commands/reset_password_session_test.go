package commands

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"

	"github.com/grafana/grafana/pkg/cmd/grafana-cli/utils"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/server"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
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
)

// Placeholders only. These are not credentials for any deployed system.
const (
	resetOldPassword = "placeholder-old-password"
	resetNewPassword = "placeholder-new-password"
)

type passwordResetEnv struct {
	cfg      *setting.Cfg
	store    db.DB
	users    user.Service
	sessions *clients.Session
	tokens   *authimpl.UserAuthTokenService
}

func newPasswordResetEnv(t *testing.T) *passwordResetEnv {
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

	return &passwordResetEnv{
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
	}
}

func (e *passwordResetEnv) createUser(t *testing.T, login string, isAdmin bool) *user.User {
	t.Helper()
	created, err := e.users.Create(context.Background(), &user.CreateUserCommand{
		Login:        login,
		Email:        login + "@example.com",
		Name:         login,
		Password:     user.Password(resetOldPassword),
		IsAdmin:      isAdmin,
		SkipOrgSetup: true,
	})
	require.NoError(t, err)
	return created
}

func (e *passwordResetEnv) issueSession(t *testing.T, account *user.User) string {
	t.Helper()
	issued, err := e.tokens.CreateToken(context.Background(), &auth.CreateTokenCommand{
		User:      account,
		ClientIP:  net.ParseIP("192.0.2.20"),
		UserAgent: "session-test",
	})
	require.NoError(t, err)
	require.NotEmpty(t, issued.UnhashedToken)
	return issued.UnhashedToken
}

func (e *passwordResetEnv) authenticate(rawToken string) (*authn.Identity, error) {
	req := httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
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

func requireSessionFor(t *testing.T, env *passwordResetEnv, rawToken string, userID int64) {
	t.Helper()
	ident, err := env.authenticate(rawToken)
	require.NoError(t, err)
	require.NotNil(t, ident)
	require.Equal(t, strconv.FormatInt(userID, 10), ident.ID)
}

func requireSessionRejected(t *testing.T, env *passwordResetEnv, rawToken string) {
	t.Helper()
	ident, err := env.authenticate(rawToken)
	require.Error(t, err)
	require.Nil(t, ident)
}

func storedPassword(t *testing.T, users user.Service, userID int64) user.Password {
	t.Helper()
	account, err := users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: userID})
	require.NoError(t, err)
	return account.Password
}

func resetCommandLine(t *testing.T, userID int64, fromStdin bool, password string) utils.CommandLine {
	t.Helper()
	var line utils.CommandLine
	app := &cli.App{
		Commands: []*cli.Command{{
			Name: "reset-admin-password",
			Flags: []cli.Flag{
				&cli.BoolFlag{Name: "password-from-stdin"},
				&cli.IntFlag{Name: "user-id", Value: DefaultAdminUserId},
			},
			Action: func(ctx *cli.Context) error {
				line = &utils.ContextCommandLine{Context: ctx}
				return nil
			},
		}},
	}
	args := []string{"grafana-cli", "reset-admin-password", "--user-id", strconv.FormatInt(userID, 10)}
	if fromStdin {
		args = append(args, "--password-from-stdin")
	} else {
		args = append(args, password)
	}
	require.NoError(t, app.Run(args))
	require.NotNil(t, line)
	return line
}

func useStdin(t *testing.T, contents string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	original := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = original
		_ = reader.Close()
	})
	_, err = writer.WriteString(contents + "\n")
	require.NoError(t, err)
	require.NoError(t, writer.Close())
}

func (e *passwordResetEnv) runner() server.Runner {
	return server.Runner{Cfg: e.cfg, UserService: e.users, SQLStore: e.store}
}

func TestIntegrationResetAdminPasswordRevokesOnlyThatAdminsSessions(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordResetEnv(t)
	// Created first so the reset target is not the CLI default user id.
	bystander := env.createUser(t, "bystander-admin", true)
	target := env.createUser(t, "target-admin", true)
	require.NotEqual(t, int64(DefaultAdminUserId), target.ID)

	bystanderSession := env.issueSession(t, bystander)
	targetSession := env.issueSession(t, target)
	targetSecondSession := env.issueSession(t, target)
	targetPasswordBefore := storedPassword(t, env.users, target.ID)
	bystanderPasswordBefore := storedPassword(t, env.users, bystander.ID)

	requireSessionFor(t, env, bystanderSession, bystander.ID)
	requireSessionFor(t, env, targetSession, target.ID)
	requireSessionFor(t, env, targetSecondSession, target.ID)

	err := resetPasswordCommand(resetCommandLine(t, target.ID, false, resetNewPassword), env.runner())
	require.NoError(t, err)

	require.NotEqual(t, targetPasswordBefore, storedPassword(t, env.users, target.ID))
	require.Equal(t, bystanderPasswordBefore, storedPassword(t, env.users, bystander.ID))
	requireSessionRejected(t, env, targetSession)
	requireSessionRejected(t, env, targetSecondSession)
	requireSessionFor(t, env, bystanderSession, bystander.ID)
}

func TestIntegrationResetAdminPasswordFromStdinRevokesSessions(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordResetEnv(t)
	target := env.createUser(t, "stdin-admin", true)
	session := env.issueSession(t, target)
	requireSessionFor(t, env, session, target.ID)

	useStdin(t, resetNewPassword)
	err := resetPasswordCommand(resetCommandLine(t, target.ID, true, ""), env.runner())
	require.NoError(t, err)

	requireSessionRejected(t, env, session)
}

func TestIntegrationResetAdminPasswordKeepsSessionsWhenResetIsRefused(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordResetEnv(t)
	regular := env.createUser(t, "regular-user", false)
	admin := env.createUser(t, "policy-admin", true)
	regularSession := env.issueSession(t, regular)
	adminSession := env.issueSession(t, admin)
	regularPasswordBefore := storedPassword(t, env.users, regular.ID)
	adminPasswordBefore := storedPassword(t, env.users, admin.ID)

	err := resetPassword(regular.ID, user.Password(resetNewPassword), env.users)
	require.ErrorIs(t, err, ErrMustBeAdmin)
	require.Equal(t, regularPasswordBefore, storedPassword(t, env.users, regular.ID))
	requireSessionFor(t, env, regularSession, regular.ID)

	err = resetPasswordCommand(resetCommandLine(t, admin.ID, false, "x"), env.runner())
	require.Error(t, err)
	require.Equal(t, adminPasswordBefore, storedPassword(t, env.users, admin.ID))
	requireSessionFor(t, env, adminSession, admin.ID)
}

func TestIntegrationResetAdminPasswordSurfacesRevocationFailure(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordResetEnv(t)
	target := env.createUser(t, "revoke-admin", true)
	session := env.issueSession(t, target)
	requireSessionFor(t, env, session, target.ID)

	err := env.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, execErr := sess.Exec("DROP TABLE user_auth_token")
		return execErr
	})
	require.NoError(t, err)

	err = resetPassword(target.ID, user.Password(resetNewPassword), env.users)
	require.Error(t, err)
}

func TestIntegrationResetAdminPasswordCommandSurfacesRevocationFailure(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newPasswordResetEnv(t)
	target := env.createUser(t, "revoke-admin-command", true)
	_ = env.issueSession(t, target)

	err := env.store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, execErr := sess.Exec("DROP TABLE user_auth_token")
		return execErr
	})
	require.NoError(t, err)

	useStdin(t, resetNewPassword)
	err = resetPasswordCommand(resetCommandLine(t, target.ID, true, ""), env.runner())
	require.Error(t, err)
}
