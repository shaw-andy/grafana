package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	tempuser "github.com/grafana/grafana/pkg/services/temp_user"
	"github.com/grafana/grafana/pkg/services/temp_user/tempuserimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// placeholderPassword is an obvious test placeholder, not a product credential.
const placeholderPassword = "placeholder-password"

// TestIntegrationSignupStep2DoesNotClaimPendingInvites verifies that completing
// public signup does not grant pending organization invites unless the caller
// presents that invite's code. Shipped defaults leave email verification off;
// these cases enable user signup, which is the setting an operator must turn on
// before the public endpoint accepts the request.
func TestIntegrationSignupStep2DoesNotClaimPendingInvites(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const invitedEmail = "Invitee@Example.test"

	t.Run("omitted invite code does not grant matching invites", func(t *testing.T) {
		env := newSignupInviteEnv(t)
		secretOrgID := env.createOrg(t, "Invited Org")
		secretCode := "placeholder-invite-secret-org"
		mainCode := "placeholder-invite-main-org"
		env.createPendingInvite(t, secretOrgID, invitedEmail, org.RoleAdmin, secretCode)
		env.createPendingInvite(t, env.mainOrgID, invitedEmail, org.RoleEditor, mainCode)

		status, sessionSet := env.postSignup(t, map[string]any{
			"email":    "invitee@example.test",
			"username": "attacker-login",
			"password": placeholderPassword,
		})

		env.requireNotInOrg(t, "attacker-login", secretOrgID, status, sessionSet)
		env.requireRoleAbsent(t, "attacker-login", env.mainOrgID, org.RoleEditor, status)
		env.requireInvitePending(t, secretCode)
		env.requireInvitePending(t, mainCode)
	})

	t.Run("unrelated code does not authorize a different invite", func(t *testing.T) {
		env := newSignupInviteEnv(t)
		secretOrgID := env.createOrg(t, "Other Invited Org")
		secretCode := "placeholder-invite-other-org"
		env.createPendingInvite(t, secretOrgID, invitedEmail, org.RoleAdmin, secretCode)

		status, sessionSet := env.postSignup(t, map[string]any{
			"email":    "invitee@example.test",
			"username": "attacker-with-code",
			"password": placeholderPassword,
			"code":     "placeholder-unrelated-code",
		})

		env.requireNotInOrg(t, "attacker-with-code", secretOrgID, status, sessionSet)
		env.requireInvitePending(t, secretCode)
	})

	t.Run("blank email does not claim every pending invite", func(t *testing.T) {
		env := newSignupInviteEnv(t)
		secretOrgID := env.createOrg(t, "Unrelated Invited Org")
		secretCode := "placeholder-invite-unrelated-email"
		env.createPendingInvite(t, secretOrgID, invitedEmail, org.RoleAdmin, secretCode)

		status, sessionSet := env.postSignup(t, map[string]any{
			"email":    "",
			"username": "blank-email-attacker",
			"password": placeholderPassword,
		})

		env.requireNotInOrg(t, "blank-email-attacker", secretOrgID, status, sessionSet)
		env.requireInvitePending(t, secretCode)
	})
}

type signupInviteEnv struct {
	orgSvc     org.Service
	userSvc    user.Service
	tempUsers  tempuser.Service
	server     *webtest.Server
	mainOrgID  int64
	operatorID int64
}

func newSignupInviteEnv(t *testing.T) *signupInviteEnv {
	t.Helper()

	cfg := setting.NewCfg()
	// Operator turns signup on. Email verification stays at the shipped default.
	cfg.AllowUserSignUp = true
	cfg.VerifyEmailEnabled = false
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	cfg.LoginCookieName = "grafana_session"
	cfg.LoginMaxLifetime = 30 * 24 * time.Hour
	cfg.LoginMaxInactiveLifetime = 7 * 24 * time.Hour
	cfg.TokenRotationIntervalMinutes = 10

	sqlStore := db.NewTestStore(t, db.WithCfg(cfg))
	quotaSvc := quotatest.New(false, nil)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	tracer := tracing.InitializeTracerForTest()
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgSvc, cfg, nil, nil, tracer,
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	tempUsers := tempuserimpl.ProvideService(sqlStore, cfg)

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	tokenSvc, err := authimpl.ProvideUserAuthTokenService(
		context.Background(), legacysql.NewDatabaseProvider(sqlStore), nil, quotaSvc,
		fakes.NewFakeSecretsService(), cfgProvider, tracer, featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.log = log.New("signup-invite-test")
		hs.bus = bus.ProvideBus(tracer)
		hs.SQLStore = sqlStore
		hs.orgService = orgSvc
		hs.userService = userSvc
		hs.tempUserService = tempUsers
		hs.AuthTokenService = tokenSvc
	})

	// Auto-assign looks up organization 1, which a running server creates at startup.
	_, err = orgSvc.GetOrCreate(context.Background(), orgimpl.MainOrgName)
	require.NoError(t, err)

	operator, err := userSvc.Create(context.Background(), &user.CreateUserCommand{
		Email:    "operator@example.test",
		Login:    "org-operator",
		Name:     "Org Operator",
		Password: placeholderPassword,
	})
	require.NoError(t, err)
	require.NotZero(t, operator.OrgID)

	return &signupInviteEnv{
		orgSvc:     orgSvc,
		userSvc:    userSvc,
		tempUsers:  tempUsers,
		server:     server,
		mainOrgID:  operator.OrgID,
		operatorID: operator.ID,
	}
}

func (env *signupInviteEnv) createOrg(t *testing.T, name string) int64 {
	t.Helper()
	created, err := env.orgSvc.CreateWithMember(context.Background(), &org.CreateOrgCommand{
		Name:   name,
		UserID: env.operatorID,
	})
	require.NoError(t, err)
	require.NotEqual(t, env.mainOrgID, created.ID)
	return created.ID
}

func (env *signupInviteEnv) createPendingInvite(t *testing.T, orgID int64, email string, role org.RoleType, code string) {
	t.Helper()
	_, err := env.tempUsers.CreateTempUser(context.Background(), &tempuser.CreateTempUserCommand{
		OrgID:  orgID,
		Email:  email,
		Name:   "Invited Person",
		Status: tempuser.TmpUserInvitePending,
		Code:   code,
		Role:   role,
	})
	require.NoError(t, err)
}

func (env *signupInviteEnv) postSignup(t *testing.T, body map[string]any) (int, bool) {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := env.server.NewPostRequest("/api/user/signup/step2", bytes.NewReader(payload))
	// No session cookie: this is an anonymous caller.
	resp, err := env.server.SendJSON(req)
	require.NoError(t, err)
	defer func() {
		_ = resp.Body.Close()
	}()
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	sessionSet := false
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "grafana_session" && cookie.Value != "" {
			sessionSet = true
		}
	}
	return resp.StatusCode, sessionSet
}

func (env *signupInviteEnv) requireNotInOrg(t *testing.T, login string, orgID int64, status int, sessionSet bool) {
	t.Helper()
	role, ok := env.orgRole(t, login, orgID)
	assert.Falsef(t, ok, "signup response %d (session cookie set: %t) added %s to org %d as %s without that invite's code", status, sessionSet, login, orgID, role)
}

func (env *signupInviteEnv) requireRoleAbsent(t *testing.T, login string, orgID int64, role org.RoleType, status int) {
	t.Helper()
	got, ok := env.orgRole(t, login, orgID)
	if !ok {
		return
	}
	require.NotEqualf(t, role, got, "signup response %d gave %s role %s in org %d without that invite's code", status, login, got, orgID)
}

func (env *signupInviteEnv) orgRole(t *testing.T, login string, orgID int64) (org.RoleType, bool) {
	t.Helper()
	usr, err := env.userSvc.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: login})
	if err != nil {
		require.ErrorIs(t, err, user.ErrUserNotFound)
		return "", false
	}
	orgs, err := env.orgSvc.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: usr.ID})
	require.NoError(t, err)
	for _, membership := range orgs {
		if membership.OrgID == orgID {
			return membership.Role, true
		}
	}
	return "", false
}

func (env *signupInviteEnv) requireInvitePending(t *testing.T, code string) {
	t.Helper()
	invite, err := env.tempUsers.GetTempUserByCode(context.Background(), &tempuser.GetTempUserByCodeQuery{Code: code})
	require.NoError(t, err)
	assert.Equal(t, tempuser.TmpUserInvitePending, invite.Status)
}
