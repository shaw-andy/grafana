package authnimpl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ldap "github.com/grafana/grafana/pkg/services/ldap"
	"github.com/grafana/grafana/pkg/services/ldap/multildap"
	ldapservice "github.com/grafana/grafana/pkg/services/ldap/service"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

const (
	// Obvious placeholders. These are not credentials from any deployment.
	placeholderPassword = "placeholder-password"
	placeholderSession  = "placeholder-session"

	localUserID    int64 = 7
	localUserLogin       = "local-admin"
	localUserEmail       = "local-admin@example.com"
	localOrgID     int64 = 1
)

// disabledLDAP matches the shipped default: LDAP is registered ahead of the
// local password client and does not handle the request when it is off.
type disabledLDAP struct{}

func (disabledLDAP) Config() *ldap.ServersConfig { return nil }
func (disabledLDAP) Enabled() bool               { return false }
func (disabledLDAP) Client() multildap.IMultiLDAP {
	return nil
}
func (disabledLDAP) Login(*login.LoginUserQuery) (*login.ExternalUserInfo, error) {
	return nil, nil
}
func (disabledLDAP) User(string) (*login.ExternalUserInfo, error) { return nil, nil }

var _ ldapservice.LDAP = disabledLDAP{}

type allowUserMapping struct{}

func (allowUserMapping) AllowUserMapping(context.Context, *user.User, string) error { return nil }
func (allowUserMapping) ShouldProtect(context.Context, *user.User) (bool, error) {
	return false, nil
}

// authInfoRecorder is the user_auth table the session client and user sync read.
// Writes are counted so a refusal that inserts a connection first still fails.
type authInfoRecorder struct {
	authinfotest.FakeService
	records []*login.UserAuth
	writes  int
}

func (a *authInfoRecorder) GetAuthInfo(_ context.Context, query *login.GetAuthInfoQuery) (*login.UserAuth, error) {
	for _, info := range a.records {
		if query.UserId != 0 && info.UserId != query.UserId {
			continue
		}
		if query.AuthModule != "" && info.AuthModule != query.AuthModule {
			continue
		}
		if query.AuthId != "" && info.AuthId != query.AuthId {
			continue
		}
		return info, nil
	}
	return nil, user.ErrUserNotFound
}

func (a *authInfoRecorder) SetAuthInfo(_ context.Context, cmd *login.SetAuthInfoCommand) error {
	a.writes++
	a.records = append(a.records, &login.UserAuth{
		UserId:     cmd.UserId,
		AuthModule: cmd.AuthModule,
		AuthId:     cmd.AuthId,
	})
	return nil
}

func (a *authInfoRecorder) UpdateAuthInfo(_ context.Context, cmd *login.UpdateAuthInfoCommand) error {
	a.writes++
	return nil
}

func (a *authInfoRecorder) DeleteUserAuthInfo(_ context.Context, userID int64) error {
	a.writes++
	return nil
}

type signInHarness struct {
	svc            *Service
	account        *user.User
	sessions       *authtest.FakeUserAuthTokenService
	authInfo       *authInfoRecorder
	sessionsIssued int
	userWrites     int
}

func newSignInHarness(t *testing.T, provisioned bool, rejectNonProvisioned bool, authModule string) *signInHarness {
	t.Helper()

	hash, err := util.EncodePassword(placeholderPassword, "testsalt")
	require.NoError(t, err)

	account := &user.User{
		ID:            localUserID,
		UID:           "local-admin-uid",
		Login:         localUserLogin,
		Email:         localUserEmail,
		Name:          "Local Admin",
		Password:      user.Password(hash),
		Salt:          "testsalt",
		IsAdmin:       true,
		IsProvisioned: provisioned,
		OrgID:         localOrgID,
	}
	signedIn := &user.SignedInUser{
		UserID:         account.ID,
		UserUID:        account.UID,
		Login:          account.Login,
		Email:          account.Email,
		Name:           account.Name,
		OrgID:          localOrgID,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: true,
	}

	h := &signInHarness{account: account, authInfo: &authInfoRecorder{}}
	if authModule != "" {
		h.authInfo.records = append(h.authInfo.records, &login.UserAuth{
			UserId:      account.ID,
			AuthModule:  authModule,
			AuthId:      "placeholder-auth-id",
			ExternalUID: "placeholder-external-uid",
		})
	}

	users := &usertest.FakeUserService{
		ExpectedUser:         account,
		ExpectedSignedInUser: signedIn,
	}
	users.GetByLoginFn = func(_ context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
		if query.LoginOrEmail != account.Login && query.LoginOrEmail != account.Email {
			return nil, user.ErrUserNotFound
		}
		return account, nil
	}
	users.GetByEmailFn = func(_ context.Context, query *user.GetUserByEmailQuery) (*user.User, error) {
		if query.Email != account.Email {
			return nil, user.ErrUserNotFound
		}
		return account, nil
	}
	users.GetSignedInUserFn = func(_ context.Context, query *user.GetSignedInUserQuery) (*user.SignedInUser, error) {
		if query.UserID != account.ID {
			return nil, user.ErrUserNotFound
		}
		copyUser := *signedIn
		copyUser.IsGrafanaAdmin = account.IsAdmin
		return &copyUser, nil
	}
	users.UpdateFn = func(_ context.Context, cmd *user.UpdateUserCommand) error {
		h.userWrites++
		if cmd.UserID != account.ID {
			return user.ErrUserNotFound
		}
		if cmd.IsProvisioned != nil {
			account.IsProvisioned = *cmd.IsProvisioned
		}
		if cmd.IsGrafanaAdmin != nil {
			account.IsAdmin = *cmd.IsGrafanaAdmin
			signedIn.IsGrafanaAdmin = *cmd.IsGrafanaAdmin
		}
		if cmd.IsDisabled != nil {
			account.IsDisabled = *cmd.IsDisabled
			signedIn.IsDisabled = *cmd.IsDisabled
		}
		return nil
	}

	h.sessions = authtest.NewFakeUserAuthTokenService()
	h.sessions.CreateTokenProvider = func(_ context.Context, cmd *auth.CreateTokenCommand) (*auth.UserToken, error) {
		h.sessionsIssued++
		require.NotNil(t, cmd.User)
		require.Equal(t, account.ID, cmd.User.ID)
		return &usertoken.UserToken{Id: 1, UserId: cmd.User.ID, AuthTokenSeen: true, RotatedAt: time.Now().Unix()}, nil
	}
	h.sessions.LookupTokenProvider = func(_ context.Context, unhashedToken string) (*auth.UserToken, error) {
		if unhashedToken != placeholderSession {
			return nil, auth.ErrUserTokenNotFound
		}
		return &usertoken.UserToken{
			Id:            1,
			UserId:        account.ID,
			AuthTokenSeen: true,
			RotatedAt:     time.Now().Unix(),
		}, nil
	}

	cfg := setting.NewCfg()
	// Shipped defaults: login form and basic auth are on, and the session cookie is named grafana_session.
	cfg.LoginCookieName = "grafana_session"
	cfg.BasicAuthEnabled = true
	cfg.DisableLogin = false
	cfg.DisableLoginForm = false
	cfg.TokenRotationIntervalMinutes = 10
	cfg.Raw.Section("auth.scim").Key("user_sync_enabled").SetValue("true")
	cfg.Raw.Section("auth.scim").Key("reject_non_provisioned_users").SetValue(strconv.FormatBool(rejectNonProvisioned))

	features, err := featuremgmt.ProvideManagerService(cfg)
	require.NoError(t, err)
	require.True(t, features.IsEnabledGlobally(featuremgmt.FlagEnableSCIM), "SCIM is enabled in the shipped feature defaults")

	tracer := tracing.InitializeTracerForTest()
	h.svc = ProvideService(cfg, tracer, h.sessions, &usagestats.NoopUsageStats{}, nil, h.authInfo)

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	if cfg.LoginCookieName != "" {
		h.svc.RegisterClient(clients.ProvideSession(cfgProvider, h.sessions, h.authInfo, tracer))
	}

	// Same client order as authnimpl.ProvideRegistration: LDAP, then the built-in password client,
	// then basic auth and the login form when those defaults are on.
	if !cfg.DisableLogin {
		passwordClient := clients.ProvidePassword(
			loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
			tracer,
			clients.ProvideLDAP(cfg, disabledLDAP{}, users, h.authInfo, tracer),
			clients.ProvideGrafana(cfg, users, tracer),
		)
		if cfg.BasicAuthEnabled {
			h.svc.RegisterClient(clients.ProvideBasic(passwordClient))
		}
		if !cfg.DisableLoginForm {
			h.svc.RegisterClient(clients.ProvideForm(passwordClient))
		}
	}

	userSync := sync.ProvideUserSync(users, allowUserMapping{}, h.authInfo, quotatest.New(false, nil), tracer, features, cfg, nil)
	h.svc.RegisterPostAuthHook(userSync.SyncUserHook, 10)
	h.svc.RegisterPostAuthHook(userSync.EnableUserHook, 20)
	if features.IsEnabledGlobally(featuremgmt.FlagEnableSCIM) {
		h.svc.RegisterPostAuthHook(userSync.ValidateUserProvisioningHook, 30)
	}
	h.svc.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)

	permissions := actest.FakeService{
		ExpectedPermissions: []accesscontrol.Permission{{
			Action: accesscontrol.ActionUsersRead,
			Scope:  accesscontrol.ScopeUsersAll,
		}},
	}
	h.svc.RegisterPostAuthHook(sync.ProvideRBACSync(cfg, permissions, tracer, nil).SyncPermissionsHook, 120)

	return h
}

func (h *signInHarness) loginForm(t *testing.T) (*authn.Identity, error) {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"user":     localUserLogin,
		"password": placeholderPassword,
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	return h.svc.Login(context.Background(), authn.ClientForm, &authn.Request{HTTPRequest: req})
}

func (h *signInHarness) basicAuth(t *testing.T) (*authn.Identity, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/org", nil)
	req.SetBasicAuth(localUserLogin, placeholderPassword)
	return h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func (h *signInHarness) sessionCookie(t *testing.T) (*authn.Identity, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/org", nil)
	req.AddCookie(&http.Cookie{Name: "grafana_session", Value: placeholderSession})
	return h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func (h *signInHarness) requireRejected(t *testing.T, id *authn.Identity, err error) {
	t.Helper()
	require.Error(t, err)
	require.Nil(t, id)
	require.Zero(t, h.sessionsIssued, "a refused sign-in must not create a session")
	require.Zero(t, h.userWrites, "a refused sign-in must not change the user")
	require.Zero(t, h.authInfo.writes, "a refused sign-in must not write an auth connection")
	require.False(t, h.account.IsProvisioned)
}

func (h *signInHarness) requireKeepsAdminAccess(t *testing.T, id *authn.Identity, err error, wantSession bool) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, id)
	require.Equal(t, strconv.FormatInt(h.account.ID, 10), id.ID)
	require.True(t, id.GetIsGrafanaAdmin(), "server admin flag from the account")
	require.Equal(t, org.RoleAdmin, id.GetOrgRole(), "organization role from the account")
	require.NotEmpty(t, id.GetPermissions()[accesscontrol.ActionUsersRead], "permissions loaded for the account")
	if wantSession {
		require.NotZero(t, h.sessionsIssued)
		require.NotNil(t, id.SessionToken)
	}
	require.False(t, id.IsDisabled)
}

func TestLocalSignInProvisioningRestriction(t *testing.T) {
	t.Run("non-provisioned password form is rejected and keeps no admin session", func(t *testing.T) {
		h := newSignInHarness(t, false, true, "")
		id, err := h.loginForm(t)
		h.requireRejected(t, id, err)
	})

	t.Run("non-provisioned basic auth is rejected and keeps no admin identity", func(t *testing.T) {
		h := newSignInHarness(t, false, true, "")
		id, err := h.basicAuth(t)
		h.requireRejected(t, id, err)
	})

	t.Run("non-provisioned session cookie is rejected and keeps no admin identity", func(t *testing.T) {
		h := newSignInHarness(t, false, true, "")
		id, err := h.sessionCookie(t)
		h.requireRejected(t, id, err)
	})

	t.Run("provisioned password form still signs in", func(t *testing.T) {
		h := newSignInHarness(t, true, true, login.SAMLAuthModule)
		id, err := h.loginForm(t)
		h.requireKeepsAdminAccess(t, id, err, true)
		require.True(t, h.account.IsProvisioned)
	})

	t.Run("provisioned basic auth still signs in", func(t *testing.T) {
		h := newSignInHarness(t, true, true, login.SAMLAuthModule)
		id, err := h.basicAuth(t)
		h.requireKeepsAdminAccess(t, id, err, false)
		require.True(t, h.account.IsProvisioned)
	})

	t.Run("provisioned session cookie still signs in", func(t *testing.T) {
		h := newSignInHarness(t, true, true, login.SAMLAuthModule)
		id, err := h.sessionCookie(t)
		h.requireKeepsAdminAccess(t, id, err, false)
		require.True(t, h.account.IsProvisioned)
	})

	t.Run("cloud portal session is still accepted", func(t *testing.T) {
		h := newSignInHarness(t, false, true, login.GrafanaComAuthModule)
		id, err := h.sessionCookie(t)
		require.NoError(t, err)
		require.NotNil(t, id)
		require.Equal(t, strconv.FormatInt(localUserID, 10), id.ID)
		require.False(t, h.account.IsProvisioned)
		require.Zero(t, h.userWrites)
	})

	t.Run("non-provisioned password form signs in when the restriction is off", func(t *testing.T) {
		h := newSignInHarness(t, false, false, "")
		id, err := h.loginForm(t)
		h.requireKeepsAdminAccess(t, id, err, true)
		require.False(t, h.account.IsProvisioned)
	})
}
