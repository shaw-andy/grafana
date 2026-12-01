package authnimpl

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	ldaplib "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ldap"
	"github.com/grafana/grafana/pkg/services/ldap/multildap"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/loginattempt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	secretstest "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// directoryPasswordPlaceholder is not a real credential. The directory stand-in
// accepts it as the bind and user password the login form submits.
const directoryPasswordPlaceholder = "placeholder"

const (
	attackerDN        = "cn=directory-user,ou=users,dc=grafana,dc=org"
	directoryBindDN   = "cn=admin,dc=grafana,dc=org"
	attackerGivenName = "Ada"
	attackerSurname   = "Lovelace"
)

// TestLDAPLoginDoesNotTakeOverExistingUser is the spec for directory login
// account linking. It fails while LDAP login can attach a directory identity
// to an existing Grafana user by email or login.
func TestLDAPLoginDoesNotTakeOverExistingUser(t *testing.T) {
	t.Run("mail attribute matches an unlinked organization administrator", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute: "mail",
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin",
		})
		h.useDirectoryEntry(victim.email, "directory-user")

		first := h.loginForm(t, "directory-user")
		h.directoryEmail = "directory-user@directory.example"
		second := h.loginForm(t, "directory-user")

		h.requireVictimUntouched(t, victim, first, second)
	})

	t.Run("sample ldap.toml email attribute and group mappings do not replace the account", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute: "email",
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin",
		})
		h.useDirectoryEntry(victim.email, "directory-user")
		h.groups = shippedLDAPGroupMappings(victim.orgID)

		result := h.loginForm(t, "directory-user")
		h.requireVictimUntouched(t, victim, result)
	})

	t.Run("directory username matches an existing login when the email does not", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute: "mail",
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin",
		})
		h.useDirectoryEntry("directory-user@directory.example", victim.login)

		result := h.loginForm(t, victim.login)
		h.requireVictimUntouched(t, victim, result)
	})

	t.Run("existing user already has a different auth module", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute: "mail",
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin",
		})
		require.NoError(t, h.authInfo.SetAuthInfo(context.Background(), &login.SetAuthInfoCommand{
			UserId:     victim.id,
			UserUID:    victim.uid,
			AuthModule: login.GoogleAuthModule,
			AuthId:     "google-subject",
		}))
		h.useDirectoryEntry(victim.email, "directory-user")

		result := h.loginForm(t, "directory-user")
		h.requireVictimUntouched(t, victim, result)

		preserved, err := h.authInfo.GetAuthInfo(context.Background(), &login.GetAuthInfoQuery{
			UserId:     victim.id,
			AuthModule: login.GoogleAuthModule,
		})
		require.NoError(t, err)
		require.Equal(t, "google-subject", preserved.AuthId)
	})

	t.Run("basic auth reaches the same directory lookup", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute: "mail",
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin",
		})
		h.useDirectoryEntry(victim.email, "directory-user")

		result := h.loginBasic(t, "directory-user")
		h.requireVictimUntouched(t, victim, result)
	})

	t.Run("auth proxy reaches the same directory lookup", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute:  "mail",
			enableAuthProxy: true,
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin",
		})
		h.useDirectoryEntry(victim.email, "directory-user")

		result := h.loginProxy(t, "directory-user")
		h.requireVictimUntouched(t, victim, result)
	})

	t.Run("server admin is not linked when another server admin remains", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute: "mail",
		})
		h.createUser(t, userSpec{
			login: "other-admin", email: "other-admin@grafana.example", name: "Other Admin", serverAdmin: true,
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin", serverAdmin: true,
		})
		h.useDirectoryEntry(victim.email, "directory-user")

		result := h.loginForm(t, "directory-user")
		h.requireVictimUntouched(t, victim, result)
	})

	t.Run("skip org role sync still does not link the only server admin", func(t *testing.T) {
		h := newLDAPLinkHarness(t, ldapLinkOptions{
			emailAttribute:  "mail",
			skipOrgRoleSync: true,
		})
		victim := h.createUser(t, userSpec{
			login: "local-admin", email: "local-admin@grafana.example", name: "Local Admin", serverAdmin: true,
		})
		h.useDirectoryEntry(victim.email, "directory-user")

		result := h.loginForm(t, "directory-user")
		h.requireVictimUntouched(t, victim, result)
	})
}

type ldapLinkOptions struct {
	emailAttribute  string
	skipOrgRoleSync bool
	enableAuthProxy bool
}

type userSpec struct {
	login       string
	email       string
	name        string
	serverAdmin bool
}

type victimAccount struct {
	id          int64
	uid         string
	orgID       int64
	login       string
	email       string
	name        string
	serverAdmin bool
	orgRole     org.RoleType
}

type loginResult struct {
	identity      *authn.Identity
	sessionUserID int64
	err           error
}

type ldapLinkHarness struct {
	t              *testing.T
	cfg            *setting.Cfg
	users          user.Service
	orgs           org.Service
	authInfo       login.AuthInfoService
	authn          *Service
	emailAttribute string
	directoryEmail string
	directoryLogin string
	groups         []*ldap.GroupToOrgRole
	memberOf       []string
	searches       []string
	binds          []string
	sessionUserID  *int64
}

func newLDAPLinkHarness(t *testing.T, opts ldapLinkOptions) *ldapLinkHarness {
	t.Helper()

	sqlStore := sqlstore.NewTestStore(t)
	cfg := setting.NewCfg()
	cfg.LDAPAuthEnabled = true
	cfg.LDAPAllowSignup = true
	cfg.LDAPSkipOrgRoleSync = opts.skipOrgRoleSync
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = string(org.RoleAdmin)
	if opts.enableAuthProxy {
		cfg.AuthProxy.Enabled = true
		cfg.AuthProxy.HeaderName = "X-WEBAUTH-USER"
		cfg.AuthProxy.HeaderProperty = "username"
	}

	dbProvider := legacysql.NewDatabaseProvider(sqlStore)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), dbProvider, cfgProvider)
	orgService, err := orgimpl.ProvideService(dbProvider, cfg, quotaService)
	require.NoError(t, err)
	tracer := tracing.InitializeTracerForTest()
	userService, err := userimpl.ProvideService(
		dbProvider, orgService, cfg, &teamtest.FakeService{}, localcache.New(0, 0), tracer,
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	authStore, err := authinfoimpl.ProvideStore(context.Background(), dbProvider, secretstest.NewFakeSecretsService())
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secretstest.NewFakeSecretsService())

	h := &ldapLinkHarness{
		t:              t,
		cfg:            cfg,
		users:          userService,
		orgs:           orgService,
		authInfo:       authInfo,
		emailAttribute: opts.emailAttribute,
	}
	h.ensureMainOrg(t)

	features := featuremgmt.WithFeatures()
	userSync := sync.ProvideUserSync(userService, authinfoimpl.ProvideOSSUserProtectionService(), authInfo, quotaService, tracer, features, cfg, nil)
	orgSync := sync.ProvideOrgSync(userService, orgService, actest.FakeService{}, cfg, tracer)

	tokens := authtest.NewFakeUserAuthTokenService()
	authnService := ProvideService(cfg, tracer, tokens, &usagestats.NoopUsageStats{}, nil, authInfo)
	h.sessionUserID = new(int64)
	tokens.CreateTokenProvider = func(_ context.Context, cmd *auth.CreateTokenCommand) (*auth.UserToken, error) {
		if cmd != nil && cmd.User != nil {
			*h.sessionUserID = cmd.User.ID
		}
		return &auth.UserToken{UserId: *h.sessionUserID}, nil
	}
	h.authn = authnService

	directory := &recordingDirectory{harness: h, skipOrgRoleSync: opts.skipOrgRoleSync}
	ldapClient := clients.ProvideLDAP(cfg, directory, userService, authInfo, tracer)
	grafanaClient := clients.ProvideGrafana(cfg, userService, tracer)
	passwords := clients.ProvidePassword(allowLoginAttempts{}, tracer, ldapClient, grafanaClient)
	authnService.RegisterClient(clients.ProvideForm(passwords))
	authnService.RegisterClient(clients.ProvideBasic(passwords))
	if opts.enableAuthProxy {
		proxy, err := clients.ProvideProxy(cfg, remotecache.NewFakeCacheStorage(), tracer, ldapClient, grafanaClient)
		require.NoError(t, err)
		authnService.RegisterClient(proxy)
	}

	authnService.RegisterPostAuthHook(userSync.SyncUserHook, 10)
	authnService.RegisterPostAuthHook(userSync.EnableUserHook, 20)
	authnService.RegisterPostAuthHook(orgSync.SyncOrgRolesHook, 40)
	authnService.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)
	return h
}

func (h *ldapLinkHarness) ensureMainOrg(t *testing.T) {
	t.Helper()
	// Auto-assign looks up org 1. Create it the same way the first user would,
	// then turn auto-assign on so later accounts join that org as administrators.
	h.cfg.AutoAssignOrg = false
	_, err := h.users.Create(context.Background(), &user.CreateUserCommand{
		Login: "org-anchor",
		Email: "org-anchor@grafana.example",
		Name:  "Org Anchor",
	})
	require.NoError(t, err)
	h.cfg.AutoAssignOrg = true
}

func (h *ldapLinkHarness) createUser(t *testing.T, spec userSpec) victimAccount {
	t.Helper()
	created, err := h.users.Create(context.Background(), &user.CreateUserCommand{
		Login:   spec.login,
		Email:   spec.email,
		Name:    spec.name,
		IsAdmin: spec.serverAdmin,
	})
	require.NoError(t, err)
	reloaded, err := h.users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: created.ID})
	require.NoError(t, err)
	memberships, err := h.orgs.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: reloaded.ID})
	require.NoError(t, err)
	require.NotEmpty(t, memberships)
	return victimAccount{
		id:          reloaded.ID,
		uid:         reloaded.UID,
		orgID:       memberships[0].OrgID,
		login:       reloaded.Login,
		email:       reloaded.Email,
		name:        reloaded.Name,
		serverAdmin: reloaded.IsAdmin,
		orgRole:     memberships[0].Role,
	}
}

func (h *ldapLinkHarness) useDirectoryEntry(email, loginName string) {
	h.directoryEmail = email
	h.directoryLogin = loginName
}

func (h *ldapLinkHarness) loginForm(t *testing.T, username string) loginResult {
	t.Helper()
	body := []byte(`{"user":"` + username + `","password":"` + directoryPasswordPlaceholder + `"}`)
	req := httptestRequest(http.MethodPost, "/login", body)
	req.Header.Set("Content-Type", "application/json")
	return h.login(t, authn.ClientForm, req)
}

func (h *ldapLinkHarness) loginBasic(t *testing.T, username string) loginResult {
	t.Helper()
	req := httptestRequest(http.MethodGet, "/api/user", nil)
	req.SetBasicAuth(username, directoryPasswordPlaceholder)
	return h.login(t, authn.ClientBasic, req)
}

func (h *ldapLinkHarness) loginProxy(t *testing.T, username string) loginResult {
	t.Helper()
	req := httptestRequest(http.MethodGet, "/", nil)
	req.Header.Set(h.cfg.AuthProxy.HeaderName, username)
	return h.login(t, authn.ClientProxy, req)
}

func (h *ldapLinkHarness) login(t *testing.T, client string, req *http.Request) loginResult {
	t.Helper()
	*h.sessionUserID = 0
	req.RemoteAddr = "192.0.2.8:40000"
	if h.groups != nil {
		req.Header.Set("X-Grafana-Org-Id", strconv.FormatInt(h.groups[0].OrgId, 10))
	}
	identity, err := h.authn.Login(context.Background(), client, &authn.Request{HTTPRequest: req})
	return loginResult{identity: identity, sessionUserID: *h.sessionUserID, err: err}
}

func (h *ldapLinkHarness) requireVictimUntouched(t *testing.T, victim victimAccount, results ...loginResult) {
	t.Helper()
	require.NotEmpty(t, h.binds, "directory bind was not attempted")
	require.Contains(t, h.binds, directoryBindDN)
	matchedLogin := false
	for _, filter := range h.searches {
		if strings.Contains(filter, ldaplib.EscapeFilter(h.directoryLogin)) {
			matchedLogin = true
			break
		}
	}
	require.True(t, matchedLogin, "directory search did not use the submitted username: %v", h.searches)

	current, err := h.users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: victim.id})
	require.NoError(t, err)
	require.Equal(t, victim.login, current.Login, "directory login rewrote the existing account login")
	require.Equal(t, victim.email, current.Email, "directory login rewrote the existing account email")
	require.Equal(t, victim.name, current.Name, "directory login rewrote the existing account name")
	require.Equal(t, victim.serverAdmin, current.IsAdmin, "directory login rewrote the server-admin flag")

	memberships, err := h.orgs.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: victim.id})
	require.NoError(t, err)
	require.NotEmpty(t, memberships)
	require.Equal(t, victim.orgRole, memberships[0].Role, "directory login replaced the organization role")

	linked, err := h.authInfo.GetAuthInfo(context.Background(), &login.GetAuthInfoQuery{
		UserId:     victim.id,
		AuthModule: login.LDAPAuthModule,
	})
	require.ErrorIs(t, err, user.ErrUserNotFound)
	require.Nil(t, linked)

	byDN, err := h.authInfo.GetAuthInfo(context.Background(), &login.GetAuthInfoQuery{
		AuthId:     attackerDN,
		AuthModule: login.LDAPAuthModule,
	})
	if err == nil {
		require.NotEqual(t, victim.id, byDN.UserId, "directory DN was stored on the existing account")
	} else {
		require.ErrorIs(t, err, user.ErrUserNotFound)
	}

	for _, result := range results {
		if result.err != nil || result.identity == nil {
			continue
		}
		require.NotEqual(t, strconv.FormatInt(victim.id, 10), result.identity.ID, "directory login signed in as the existing account")
		require.NotEqual(t, victim.id, result.sessionUserID, "session was created for the existing account")
	}
}

type recordingDirectory struct {
	harness         *ldapLinkHarness
	skipOrgRoleSync bool
}

func (d *recordingDirectory) Enabled() bool { return true }

func (d *recordingDirectory) Login(query *login.LoginUserQuery) (*login.ExternalUserInfo, error) {
	server := d.server()
	return server.Login(query)
}

func (d *recordingDirectory) User(username string) (*login.ExternalUserInfo, error) {
	server := d.server()
	if err := server.Bind(); err != nil {
		return nil, err
	}
	users, err := server.Users([]string{username})
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, multildap.ErrDidNotFindUser
	}
	return users[0], nil
}

func (d *recordingDirectory) server() *ldap.Server {
	h := d.harness
	connection := &ldap.MockConnection{}
	connection.BindProvider = func(username, password string) error {
		h.binds = append(h.binds, username)
		if password != directoryPasswordPlaceholder {
			return &ldaplib.Error{ResultCode: ldaplib.LDAPResultInvalidCredentials}
		}
		if username == directoryBindDN || username == attackerDN {
			return nil
		}
		return &ldaplib.Error{ResultCode: ldaplib.LDAPResultInvalidCredentials}
	}
	connection.SearchFunc = func(request *ldaplib.SearchRequest) (*ldaplib.SearchResult, error) {
		h.searches = append(h.searches, request.Filter)
		loginFilter := "(cn=" + ldaplib.EscapeFilter(h.directoryLogin) + ")"
		if !strings.Contains(request.Filter, loginFilter) {
			return &ldaplib.SearchResult{}, nil
		}
		return &ldaplib.SearchResult{Entries: []*ldaplib.Entry{d.entry()}}, nil
	}

	raw := ldap.New(&ldap.ServerConfig{
		Host:          "127.0.0.1",
		Port:          389,
		BindDN:        directoryBindDN,
		BindPassword:  directoryPasswordPlaceholder,
		SearchFilter:  "(cn=%s)",
		SearchBaseDNs: []string{"dc=grafana,dc=org"},
		Attr: ldap.AttributeMap{
			Username: "cn",
			Name:     "givenName",
			Surname:  "sn",
			Email:    h.emailAttribute,
			MemberOf: "memberOf",
		},
		Groups: h.groups,
	}, &ldap.Config{
		Enabled:         true,
		AllowSignUp:     true,
		SkipOrgRoleSync: d.skipOrgRoleSync,
	})
	server := raw.(*ldap.Server)
	server.Connection = connection
	return server
}

func (d *recordingDirectory) entry() *ldaplib.Entry {
	h := d.harness
	attributes := []*ldaplib.EntryAttribute{
		{Name: "cn", Values: []string{h.directoryLogin}},
		{Name: "givenName", Values: []string{attackerGivenName}},
		{Name: "sn", Values: []string{attackerSurname}},
		{Name: h.emailAttribute, Values: []string{h.directoryEmail}},
	}
	if len(h.memberOf) > 0 {
		attributes = append(attributes, &ldaplib.EntryAttribute{Name: "memberOf", Values: h.memberOf})
	}
	return &ldaplib.Entry{DN: attackerDN, Attributes: attributes}
}

func shippedLDAPGroupMappings(orgID int64) []*ldap.GroupToOrgRole {
	// conf/ldap.toml leaves org_id unset. service.Reload assigns org 1 when it is 0.
	// The test passes the account's org so the mapping hits the membership under test
	// when that org is the default org.
	return []*ldap.GroupToOrgRole{
		{GroupDN: "cn=admins,ou=groups,dc=grafana,dc=org", OrgRole: org.RoleAdmin, OrgId: orgID},
		{GroupDN: "cn=editors,ou=groups,dc=grafana,dc=org", OrgRole: org.RoleEditor, OrgId: orgID},
		{GroupDN: "*", OrgRole: org.RoleViewer, OrgId: orgID},
	}
}

type allowLoginAttempts struct{}

func (allowLoginAttempts) Add(context.Context, string, string) error { return nil }
func (allowLoginAttempts) Validate(context.Context, string) (bool, error) {
	return true, nil
}
func (allowLoginAttempts) ValidateIPAddress(context.Context, string) (bool, error) {
	return true, nil
}
func (allowLoginAttempts) Reset(context.Context, string) error { return nil }

var _ loginattempt.Service = allowLoginAttempts{}

type noopUsageStats struct{}

func (noopUsageStats) RegisterMetricsFunc(func(context.Context) (map[string]any, error)) {}
func (noopUsageStats) GetUsageReport(context.Context) (any, error)                       { return nil, nil }
func (noopUsageStats) RegisterSendReportCallback(func())                                 {}
func (noopUsageStats) SetReadyToReport(context.Context)                                  {}

func httptestRequest(method, target string, body []byte) *http.Request {
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		panic(err)
	}
	return req
}
