package authnimpl

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	authjwt "github.com/grafana/grafana/pkg/services/auth/jwt"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ldap"
	"github.com/grafana/grafana/pkg/services/ldap/multildap"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

// Placeholders stand in for the local password and the external directory password.
// They are not credentials for any real account.
const (
	localPasswordPlaceholder = "placeholder-password"
	ldapPasswordPlaceholder  = "placeholder-ldap-password"
	localSalt                = "placeholder-salt"
)

// TestRejectedProvisioningSignInLeavesLocalAccountUnchanged checks that a sign-in
// denied by SCIM reject_non_provisioned_users does not change the matched local
// account, and that a later local password sign-in still sees that account.
//
// OAuth and SAML share the same post-auth hooks but are not registered by
// ProvideRegistration unless an OAuth provider or an enterprise SAML client is
// configured, so those entry points are not exercised here.
func TestRejectedProvisioningSignInLeavesLocalAccountUnchanged(t *testing.T) {
	admin := true

	t.Run("ldap matches by email and rewrites login", func(t *testing.T) {
		dir := newAccountDirectory(t, accountFixture{disabled: true})
		svc := registerSignIn(t, dir, signInOptions{
			ldap: &scriptedLDAP{
				enabled: true,
				login: func(username, password string) (*login.ExternalUserInfo, error) {
					if password != ldapPasswordPlaceholder {
						return nil, ldap.ErrInvalidCredentials
					}
					return externalAccount("ldap-bind-dn", "attacker-login", "local-user@example.com", "Attacker Name", &admin), nil
				},
			},
		})

		_, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user@example.com", ldapPasswordPlaceholder))
		require.Error(t, err)
		dir.requireUnchanged(t)

		identity, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user", localPasswordPlaceholder))
		require.Error(t, err)
		require.Nil(t, identity)
		dir.requireUnchanged(t)
	})

	t.Run("ldap password sign-in", func(t *testing.T) {
		dir := newAccountDirectory(t, accountFixture{
			disabled: true,
		})
		svc := registerSignIn(t, dir, signInOptions{
			ldap: &scriptedLDAP{
				enabled: true,
				login: func(username, password string) (*login.ExternalUserInfo, error) {
					if password != ldapPasswordPlaceholder {
						return nil, ldap.ErrInvalidCredentials
					}
					return externalAccount("ldap-bind-dn", "local-user", "attacker@example.com", "Attacker Name", &admin), nil
				},
			},
		})

		_, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user", ldapPasswordPlaceholder))
		require.Error(t, err)
		dir.requireUnchanged(t)

		identity, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user", localPasswordPlaceholder))
		require.Error(t, err)
		require.Nil(t, identity)
		dir.requireUnchanged(t)
	})

	t.Run("jwt sign-in", func(t *testing.T) {
		dir := newAccountDirectory(t, accountFixture{})
		svc := registerSignIn(t, dir, signInOptions{
			jwtClaims: map[string]any{
				"sub":                "jwt-subject",
				"email":              "attacker@example.com",
				"preferred_username": "local-user",
				"name":               "Attacker Name",
				"roles":              "GrafanaAdmin",
			},
		})

		_, err := svc.Authenticate(context.Background(), jwtRequest(t))
		require.Error(t, err)
		dir.requireUnchanged(t)

		identity, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user", localPasswordPlaceholder))
		require.NoError(t, err)
		require.NotNil(t, identity)
		require.False(t, identity.GetIsGrafanaAdmin())
		require.Equal(t, "local-user", identity.Login)
		require.Equal(t, "local-user@example.com", identity.Email)
		require.False(t, identity.IsDisabled)
		dir.requireUnchanged(t)
	})

	t.Run("auth proxy sign-in", func(t *testing.T) {
		dir := newAccountDirectory(t, accountFixture{})
		svc := registerSignIn(t, dir, signInOptions{
			proxy: true,
			ldap:  &scriptedLDAP{enabled: false},
		})

		_, err := svc.Authenticate(context.Background(), proxyRequest(t, map[string]string{
			"X-WEBAUTH-USER": "local-user",
			"X-Email":        "attacker@example.com",
			"X-Name":         "Attacker Name",
		}))
		require.Error(t, err)
		dir.requireUnchanged(t)

		identity, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user", localPasswordPlaceholder))
		require.NoError(t, err)
		require.NotNil(t, identity)
		require.False(t, identity.GetIsGrafanaAdmin())
		require.Equal(t, "local-user@example.com", identity.Email)
		require.Equal(t, "Local User", identity.Name)
		dir.requireUnchanged(t)
	})

	t.Run("auth proxy through ldap", func(t *testing.T) {
		dir := newAccountDirectory(t, accountFixture{disabled: true})
		svc := registerSignIn(t, dir, signInOptions{
			proxy: true,
			ldap: &scriptedLDAP{
				enabled: true,
				user: func(username string) (*login.ExternalUserInfo, error) {
					return externalAccount("ldap-user-dn", "local-user", "attacker@example.com", "Attacker Name", &admin), nil
				},
			},
		})

		_, err := svc.Authenticate(context.Background(), proxyRequest(t, map[string]string{
			"X-WEBAUTH-USER": "local-user",
		}))
		require.Error(t, err)
		dir.requireUnchanged(t)

		identity, err := svc.Authenticate(context.Background(), basicRequest(t, "local-user", localPasswordPlaceholder))
		require.Error(t, err)
		require.Nil(t, identity)
		dir.requireUnchanged(t)
	})
}

type accountFixture struct {
	disabled bool
}

type signInOptions struct {
	ldap      *scriptedLDAP
	jwtClaims map[string]any
	proxy     bool
}

func registerSignIn(t *testing.T, dir *accountDirectory, opts signInOptions) *Service {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.LoginCookieName = ""
	cfg.BasicAuthEnabled = true
	cfg.DisableLoginForm = true
	cfg.LDAPAllowSignup = false
	cfg.Raw.Section("auth.scim").Key("user_sync_enabled").SetValue("true")
	cfg.Raw.Section("auth.scim").Key("reject_non_provisioned_users").SetValue("true")

	if opts.proxy {
		cfg.AuthProxy.Enabled = true
		cfg.AuthProxy.HeaderName = "X-WEBAUTH-USER"
		cfg.AuthProxy.HeaderProperty = "username"
		cfg.AuthProxy.AutoSignUp = false
		cfg.AuthProxy.SyncTTL = 0
		cfg.AuthProxy.Headers = map[string]string{
			"Email":  "X-Email",
			"Login":  "X-Login",
			"Name":   "X-Name",
			"Role":   "X-Role",
			"Groups": "X-Groups",
		}
	}

	jwtSvc := authjwt.NewFakeJWTService()
	if opts.jwtClaims != nil {
		cfg.JWTAuth.Enabled = true
		cfg.JWTAuth.HeaderName = "X-JWT-Assertion"
		cfg.JWTAuth.EmailClaim = "email"
		cfg.JWTAuth.UsernameClaim = "preferred_username"
		cfg.JWTAuth.RoleAttributePath = "roles"
		cfg.JWTAuth.AllowAssignGrafanaAdmin = true
		cfg.JWTAuth.AutoSignUp = false
		claims := opts.jwtClaims
		jwtSvc.VerifyProvider = func(context.Context, string) (map[string]any, error) {
			return claims, nil
		}
	}

	ldapSvc := opts.ldap
	if ldapSvc == nil {
		ldapSvc = &scriptedLDAP{enabled: false}
	}

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	svc := ProvideService(cfg, tracing.InitializeTracerForTest(), nil, &usagestats.NoopUsageStats{}, prometheus.NewRegistry(), dir)
	_, err = ProvideRegistration(
		context.Background(),
		cfgProvider,
		svc,
		nil,
		nil,
		actest.FakeService{},
		permreg.ProvidePermissionRegistry(),
		nil,
		dir,
		jwtSvc,
		authinfoimpl.ProvideOSSUserProtectionService(),
		loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
		quotatest.New(false, nil),
		dir,
		nil,
		featuremgmt.WithFeatures(featuremgmt.FlagEnableSCIM),
		nil,
		&socialtest.FakeSocialService{ExpectedOAuthProviders: map[string]bool{}},
		nil,
		ldapSvc,
		setting.ProvideProvider(cfg),
		tracing.InitializeTracerForTest(),
		nil,
		nil,
	)
	require.NoError(t, err)
	return svc
}

func externalAccount(authID, loginName, email, name string, isAdmin *bool) *login.ExternalUserInfo {
	return &login.ExternalUserInfo{
		AuthModule:     login.LDAPAuthModule,
		AuthId:         authID,
		Login:          loginName,
		Email:          email,
		Name:           name,
		IsGrafanaAdmin: isAdmin,
	}
}

func basicRequest(t *testing.T, username, password string) *authn.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/login", nil)
	require.NoError(t, err)
	req.SetBasicAuth(username, password)
	req.RemoteAddr = "192.0.2.10:1234"
	return &authn.Request{HTTPRequest: req}
}

func jwtRequest(t *testing.T) *authn.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/login", nil)
	require.NoError(t, err)
	req.Header.Set("X-JWT-Assertion", signedSubjectToken(t))
	req.RemoteAddr = "192.0.2.10:1234"
	return &authn.Request{HTTPRequest: req}
}

func proxyRequest(t *testing.T, headers map[string]string) *authn.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://grafana.example/login", nil)
	require.NoError(t, err)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	req.RemoteAddr = "192.0.2.10:1234"
	return &authn.Request{HTTPRequest: req}
}

func signedSubjectToken(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, nil)
	require.NoError(t, err)
	raw, err := josejwt.Signed(signer).Claims(josejwt.Claims{Subject: "jwt-subject"}).Serialize()
	require.NoError(t, err)
	return raw
}

type scriptedLDAP struct {
	enabled bool
	login   func(username, password string) (*login.ExternalUserInfo, error)
	user    func(username string) (*login.ExternalUserInfo, error)
}

func (s *scriptedLDAP) Config() *ldap.ServersConfig { return nil }

func (s *scriptedLDAP) Enabled() bool { return s.enabled }

func (s *scriptedLDAP) Client() multildap.IMultiLDAP { return nil }

func (s *scriptedLDAP) Login(query *login.LoginUserQuery) (*login.ExternalUserInfo, error) {
	if s.login == nil {
		return nil, ldap.ErrCouldNotFindUser
	}
	return s.login(query.Username, query.Password)
}

func (s *scriptedLDAP) User(username string) (*login.ExternalUserInfo, error) {
	if s.user == nil {
		return nil, multildap.ErrDidNotFindUser
	}
	return s.user(username)
}

type accountDirectory struct {
	mu       sync.Mutex
	user     user.User
	authInfo []login.UserAuth
	initial  user.User
}

func newAccountDirectory(t *testing.T, fixture accountFixture) *accountDirectory {
	t.Helper()
	hashed, err := util.EncodePassword(localPasswordPlaceholder, localSalt)
	require.NoError(t, err)
	account := user.User{
		ID:         1,
		UID:        "local-user-uid",
		Login:      "local-user",
		Email:      "local-user@example.com",
		Name:       "Local User",
		Password:   user.Password(hashed),
		Salt:       localSalt,
		IsAdmin:    false,
		IsDisabled: fixture.disabled,
		OrgID:      1,
	}
	return &accountDirectory{user: account, initial: account}
}

type storedAccount struct {
	Login         string
	Email         string
	Name          string
	IsAdmin       bool
	IsDisabled    bool
	EmailVerified bool
	AuthLinks     int
}

func (d *accountDirectory) requireUnchanged(t *testing.T) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	require.Equal(t, storedAccount{
		Login:         d.initial.Login,
		Email:         d.initial.Email,
		Name:          d.initial.Name,
		IsAdmin:       d.initial.IsAdmin,
		IsDisabled:    d.initial.IsDisabled,
		EmailVerified: d.initial.EmailVerified,
		AuthLinks:     0,
	}, storedAccount{
		Login:         d.user.Login,
		Email:         d.user.Email,
		Name:          d.user.Name,
		IsAdmin:       d.user.IsAdmin,
		IsDisabled:    d.user.IsDisabled,
		EmailVerified: d.user.EmailVerified,
		AuthLinks:     len(d.authInfo),
	})
}

func (d *accountDirectory) copy() *user.User {
	account := d.user
	return &account
}

func (d *accountDirectory) GetUsageStats(context.Context) map[string]any { return map[string]any{} }

func (d *accountDirectory) Create(context.Context, *user.CreateUserCommand) (*user.User, error) {
	return nil, user.ErrUserAlreadyExists
}

func (d *accountDirectory) CreateServiceAccount(context.Context, *user.CreateUserCommand) (*user.User, error) {
	return nil, user.ErrUserAlreadyExists
}

func (d *accountDirectory) Delete(context.Context, *user.DeleteUserCommand) error {
	return user.ErrUserNotFound
}

func (d *accountDirectory) GetByID(_ context.Context, query *user.GetUserByIDQuery) (*user.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if query.ID != d.user.ID {
		return nil, user.ErrUserNotFound
	}
	return d.copy(), nil
}

func (d *accountDirectory) GetByUID(_ context.Context, query *user.GetUserByUIDQuery) (*user.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if query.UID != d.user.UID {
		return nil, user.ErrUserNotFound
	}
	return d.copy(), nil
}

func (d *accountDirectory) ListByIdOrUID(context.Context, []string, []int64) ([]*user.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return []*user.User{d.copy()}, nil
}

func (d *accountDirectory) GetByLogin(_ context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	needle := strings.ToLower(query.LoginOrEmail)
	if needle == "" {
		return nil, user.ErrUserNotFound
	}
	if strings.Contains(needle, "@") && needle == strings.ToLower(d.user.Email) {
		return d.copy(), nil
	}
	if needle == strings.ToLower(d.user.Login) || needle == strings.ToLower(d.user.Email) {
		return d.copy(), nil
	}
	return nil, user.ErrUserNotFound
}

func (d *accountDirectory) GetByLoginWithPassword(ctx context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
	return d.GetByLogin(ctx, query)
}

func (d *accountDirectory) GetByEmail(_ context.Context, query *user.GetUserByEmailQuery) (*user.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.EqualFold(query.Email, d.user.Email) {
		return d.copy(), nil
	}
	return nil, user.ErrUserNotFound
}

func (d *accountDirectory) Update(_ context.Context, cmd *user.UpdateUserCommand) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cmd.UserID != d.user.ID || d.user.IsServiceAccount {
		return user.ErrUserNotFound
	}
	// Same columns as the legacy user update: only non-empty profile fields and
	// set flags are written.
	if cmd.Email != "" {
		d.user.Email = strings.ToLower(cmd.Email)
	}
	if cmd.EmailVerified != nil {
		d.user.EmailVerified = *cmd.EmailVerified
	}
	if cmd.Name != "" {
		d.user.Name = cmd.Name
	}
	if cmd.Login != "" {
		d.user.Login = strings.ToLower(cmd.Login)
	}
	if cmd.IsDisabled != nil {
		d.user.IsDisabled = *cmd.IsDisabled
	}
	if cmd.IsGrafanaAdmin != nil {
		d.user.IsAdmin = *cmd.IsGrafanaAdmin
	}
	return nil
}

func (d *accountDirectory) UpdateLastSeenAt(context.Context, *user.UpdateUserLastSeenAtCommand) error {
	return nil
}

func (d *accountDirectory) GetSignedInUser(_ context.Context, query *user.GetSignedInUserQuery) (*user.SignedInUser, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if query.UserID != d.user.ID {
		return nil, user.ErrUserNotFound
	}
	return &user.SignedInUser{
		UserID:         d.user.ID,
		UserUID:        d.user.UID,
		OrgID:          d.user.OrgID,
		Login:          d.user.Login,
		Name:           d.user.Name,
		Email:          d.user.Email,
		EmailVerified:  d.user.EmailVerified,
		IsGrafanaAdmin: d.user.IsAdmin,
		IsDisabled:     d.user.IsDisabled,
	}, nil
}

func (d *accountDirectory) Search(context.Context, *user.SearchUsersQuery) (*user.SearchUserQueryResult, error) {
	return &user.SearchUserQueryResult{}, nil
}

func (d *accountDirectory) BatchDisableUsers(context.Context, *user.BatchDisableUsersCommand) error {
	return nil
}

func (d *accountDirectory) GetProfile(context.Context, *user.GetUserProfileQuery) (*user.UserProfileDTO, error) {
	return nil, user.ErrUserNotFound
}

func (d *accountDirectory) GetAuthInfo(_ context.Context, query *login.GetAuthInfoQuery) (*login.UserAuth, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.authInfo {
		info := d.authInfo[i]
		if query.AuthModule != "" && info.AuthModule != query.AuthModule {
			continue
		}
		if query.AuthId != "" && info.AuthId != query.AuthId {
			continue
		}
		if query.UserId != 0 && info.UserId != query.UserId {
			continue
		}
		if query.AuthModule == "" && query.AuthId == "" && query.UserId == 0 {
			continue
		}
		copy := info
		return &copy, nil
	}
	return nil, user.ErrUserNotFound
}

func (d *accountDirectory) GetUsersRecentlyUsedLabel(context.Context, login.GetUserLabelsQuery) (map[int64]string, error) {
	return map[int64]string{}, nil
}

func (d *accountDirectory) GetUserAuthModuleLabels(context.Context, int64) ([]string, error) {
	return nil, nil
}

func (d *accountDirectory) SetAuthInfo(_ context.Context, cmd *login.SetAuthInfoCommand) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cmd.UserId == 0 || cmd.UserUID == "" || cmd.AuthModule == "" {
		return user.ErrUserNotFound
	}
	d.authInfo = append(d.authInfo, login.UserAuth{
		UserId:     cmd.UserId,
		UserUID:    cmd.UserUID,
		AuthModule: cmd.AuthModule,
		AuthId:     cmd.AuthId,
	})
	return nil
}

func (d *accountDirectory) UpdateAuthInfo(_ context.Context, cmd *login.UpdateAuthInfoCommand) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.authInfo {
		if d.authInfo[i].UserId == cmd.UserId && d.authInfo[i].AuthModule == cmd.AuthModule {
			d.authInfo[i].AuthId = cmd.AuthId
			return nil
		}
	}
	return user.ErrUserNotFound
}

func (d *accountDirectory) DeleteUserAuthInfo(_ context.Context, userID int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := d.authInfo[:0]
	for _, info := range d.authInfo {
		if info.UserId != userID {
			kept = append(kept, info)
		}
	}
	d.authInfo = kept
	return nil
}
