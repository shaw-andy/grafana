package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	tempuser "github.com/grafana/grafana/pkg/services/temp_user"
	"github.com/grafana/grafana/pkg/services/temp_user/tempuserimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// placeholderPassword is a test fixture, not a credential.
const placeholderPassword = "placeholder-password"

const signupSessionCookie = "grafana_session"

// signupVerificationEnv exercises POST /api/user/signup/step2 with the real
// temp-user store, user service, and route registration.
type signupVerificationEnv struct {
	cfg    *setting.Cfg
	sql    *sqlstore.SQLStore
	temp   tempuser.Service
	users  user.Service
	orgs   org.Service
	server interface {
		NewPostRequest(target string, body io.Reader) *http.Request
		SendJSON(req *http.Request) (*http.Response, error)
	}
}

func setupSignupVerificationEnv(t *testing.T) *signupVerificationEnv {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.AllowUserSignUp = true
	cfg.VerifyEmailEnabled = true
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	cfg.UserInviteMaxLifetime = 15 * time.Minute
	cfg.VerificationEmailMaxLifetime = time.Hour
	cfg.LoginCookieName = signupSessionCookie

	sqlStore := db.NewTestStore(t, db.WithCfg(cfg))
	db.SeedDefaultOrgAndUser(t, sqlStore)

	tempUsers := tempuserimpl.ProvideService(sqlStore, cfg)
	quota := quotatest.New(false, nil)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quota)
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgSvc, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	tokens := authtest.NewFakeUserAuthTokenService()
	tokens.CreateTokenProvider = func(ctx context.Context, cmd *auth.CreateTokenCommand) (*auth.UserToken, error) {
		return &auth.UserToken{UserId: cmd.User.ID, UnhashedToken: "placeholder-session"}, nil
	}

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.SQLStore = sqlStore
		hs.log = log.New("signup-verification-test")
		hs.bus = bus.ProvideBus(tracing.InitializeTracerForTest())
		hs.userService = userSvc
		hs.tempUserService = tempUsers
		hs.orgService = orgSvc
		hs.AuthTokenService = tokens
	})

	return &signupVerificationEnv{
		cfg:    cfg,
		sql:    sqlStore,
		temp:   tempUsers,
		users:  userSvc,
		orgs:   orgSvc,
		server: server,
	}
}

func (env *signupVerificationEnv) insertCode(t *testing.T, email, code string, status tempuser.TempUserStatus, orgID int64) {
	t.Helper()
	_, err := env.temp.CreateTempUser(context.Background(), &tempuser.CreateTempUserCommand{
		Email:  email,
		Name:   email,
		OrgID:  orgID,
		Status: status,
		Code:   code,
		Role:   org.RoleEditor,
	})
	require.NoError(t, err)
}

func (env *signupVerificationEnv) ageCode(t *testing.T, code string, age time.Duration) {
	t.Helper()
	created := time.Now().Add(-age).Unix()
	err := env.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Exec("UPDATE "+env.sql.Quote("temp_user")+" SET created = ? WHERE code = ?", created, code)
		return err
	})
	require.NoError(t, err)
}

func (env *signupVerificationEnv) expirePastLifetime(t *testing.T) {
	t.Helper()
	cmd := &tempuser.ExpireTempUsersCommand{OlderThan: time.Now().Add(-env.cfg.UserInviteMaxLifetime)}
	require.NoError(t, env.temp.ExpireOldUserInvites(context.Background(), cmd))
	require.Positive(t, cmd.NumExpired)
}

func (env *signupVerificationEnv) codeStatus(t *testing.T, code string) tempuser.TempUserStatus {
	t.Helper()
	row, err := env.temp.GetTempUserByCode(context.Background(), &tempuser.GetTempUserByCodeQuery{Code: code})
	require.NoError(t, err)
	return row.Status
}

func (env *signupVerificationEnv) postSignup(t *testing.T, email, username, code string) *http.Response {
	t.Helper()
	body, err := json.Marshal(dtos.SignUpStep2Form{
		Email:    email,
		Name:     username,
		Username: username,
		Password: placeholderPassword,
		Code:     code,
	})
	require.NoError(t, err)
	req := env.server.NewPostRequest("/api/user/signup/step2", bytes.NewReader(body))
	res, err := env.server.SendJSON(req)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	})
	return res
}

func sessionCookieIssued(res *http.Response) bool {
	for _, cookie := range res.Cookies() {
		if cookie.Name == signupSessionCookie && cookie.Value != "" {
			return true
		}
	}
	return false
}

func (env *signupVerificationEnv) requireNoAccount(t *testing.T, email, username string) {
	t.Helper()
	_, err := env.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: email})
	require.ErrorIs(t, err, user.ErrUserNotFound, "signup completion created an account for %s", email)
	_, err = env.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: username})
	require.ErrorIs(t, err, user.ErrUserNotFound, "signup completion created an account with login %s", username)
}

func (env *signupVerificationEnv) requireRejected(t *testing.T, email, username, code string, statusBefore tempuser.TempUserStatus) {
	t.Helper()
	res := env.postSignup(t, email, username, code)
	require.GreaterOrEqual(t, res.StatusCode, 400, "signup completion returned success for a code that must not be accepted")
	require.False(t, sessionCookieIssued(res), "signup completion issued a session for a code that must not be accepted")
	env.requireNoAccount(t, email, username)
	require.Equal(t, statusBefore, env.codeStatus(t, code), "rejected signup changed the verification code")
}

func TestIntegrationSignupCompletionRejectsStaleVerificationCodes(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := setupSignupVerificationEnv(t)
	pastLifetime := env.cfg.UserInviteMaxLifetime + time.Minute

	t.Run("cleanup-expired signup code", func(t *testing.T) {
		const (
			email    = "expired-signup@example.com"
			username = "expired-signup"
			code     = "expired-signup-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserSignUpStarted, -1)
		env.ageCode(t, code, pastLifetime)
		env.expirePastLifetime(t)
		require.Equal(t, tempuser.TmpUserExpired, env.codeStatus(t, code))
		env.requireRejected(t, email, username, code, tempuser.TmpUserExpired)
	})

	t.Run("signup code older than configured lifetime and not yet marked expired", func(t *testing.T) {
		const (
			email    = "aged-signup@example.com"
			username = "aged-signup"
			code     = "aged-signup-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserSignUpStarted, -1)
		env.ageCode(t, code, pastLifetime)
		require.Equal(t, tempuser.TmpUserSignUpStarted, env.codeStatus(t, code))
		env.requireRejected(t, email, username, code, tempuser.TmpUserSignUpStarted)
	})

	t.Run("revoked invite code", func(t *testing.T) {
		const (
			email    = "revoked-invite@example.com"
			username = "revoked-invite"
			code     = "revoked-invite-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserInvitePending, 1)
		require.NoError(t, env.temp.UpdateTempUserStatus(context.Background(), &tempuser.UpdateTempUserStatusCommand{
			Code:   code,
			Status: tempuser.TmpUserRevoked,
		}))
		env.requireRejected(t, email, username, code, tempuser.TmpUserRevoked)
	})

	t.Run("cleanup-expired invite code", func(t *testing.T) {
		const (
			email    = "expired-invite@example.com"
			username = "expired-invite"
			code     = "expired-invite-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserInvitePending, 1)
		env.ageCode(t, code, pastLifetime)
		env.expirePastLifetime(t)
		require.Equal(t, tempuser.TmpUserExpired, env.codeStatus(t, code))
		env.requireRejected(t, email, username, code, tempuser.TmpUserExpired)
	})

	t.Run("email change code", func(t *testing.T) {
		const (
			email    = "email-change@example.com"
			username = "email-change"
			code     = "email-change-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserEmailUpdateStarted, 0)
		env.requireRejected(t, email, username, code, tempuser.TmpUserEmailUpdateStarted)
	})

	t.Run("expired email change code", func(t *testing.T) {
		const (
			email    = "email-change-expired@example.com"
			username = "email-change-expired"
			code     = "email-change-expired-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserEmailUpdateExpired, 0)
		env.requireRejected(t, email, username, code, tempuser.TmpUserEmailUpdateExpired)
	})

	t.Run("completed email change code", func(t *testing.T) {
		const (
			email    = "email-change-done@example.com"
			username = "email-change-done"
			code     = "email-change-done-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserEmailUpdateCompleted, 0)
		env.requireRejected(t, email, username, code, tempuser.TmpUserEmailUpdateCompleted)
	})

	t.Run("completed signup code after the account is removed", func(t *testing.T) {
		const (
			email    = "completed-signup@example.com"
			username = "completed-signup"
			code     = "completed-signup-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserSignUpStarted, -1)
		first := env.postSignup(t, email, username, code)
		require.Equal(t, http.StatusOK, first.StatusCode)
		require.True(t, sessionCookieIssued(first))
		created, err := env.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: email})
		require.NoError(t, err)
		require.True(t, created.EmailVerified)
		memberships, err := env.orgs.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: created.ID})
		require.NoError(t, err)
		require.NotEmpty(t, memberships)
		require.Equal(t, int64(env.cfg.AutoAssignOrgId), memberships[0].OrgID)
		require.Equal(t, org.RoleViewer, memberships[0].Role)
		require.Equal(t, tempuser.TmpUserCompleted, env.codeStatus(t, code))

		require.NoError(t, env.users.Delete(context.Background(), &user.DeleteUserCommand{UserID: created.ID}))
		env.requireNoAccount(t, email, username)

		env.requireRejected(t, email, username, code, tempuser.TmpUserCompleted)
	})

	t.Run("fresh unused signup code", func(t *testing.T) {
		const (
			email    = "fresh-signup@example.com"
			username = "fresh-signup"
			code     = "fresh-signup-code"
		)
		env.insertCode(t, email, code, tempuser.TmpUserSignUpStarted, -1)
		res := env.postSignup(t, email, username, code)
		require.Equal(t, http.StatusOK, res.StatusCode)
		require.True(t, sessionCookieIssued(res))
		created, err := env.users.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: email})
		require.NoError(t, err)
		require.True(t, created.EmailVerified)
		memberships, err := env.orgs.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: created.ID})
		require.NoError(t, err)
		require.NotEmpty(t, memberships)
		require.Equal(t, int64(env.cfg.AutoAssignOrgId), memberships[0].OrgID)
		require.Equal(t, org.RoleViewer, memberships[0].Role)
		require.Equal(t, tempuser.TmpUserCompleted, env.codeStatus(t, code))
	})
}
