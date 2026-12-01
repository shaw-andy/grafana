package clients_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	gldap "github.com/grafana/grafana/pkg/services/ldap"
	"github.com/grafana/grafana/pkg/services/ldap/multildap"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/supportbundles/bundleregistry"
	"github.com/grafana/grafana/pkg/services/team/teamtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testsuite"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// sampleSearchFilter is the username filter from conf/ldap.toml.
const sampleSearchFilter = "(cn=%s)"

const (
	sampleBaseDN        = "dc=grafana,dc=org"
	sampleBindDN        = "cn=admin,dc=grafana,dc=org"
	placeholderPassword = "placeholder-password"
	placeholderBind     = "placeholder-bind"
	sessionCookieName   = "grafana_session"
	sessionCookieValue  = "placeholder-session"
	proxyHeaderName     = "X-WEBAUTH-USER"
)

// TestLDAPAccountLockout is the spec for directory-miss account disable.
// A login identifier that is not the stored LDAP login must not disable the
// account. A miss for the stored login still disables a non-admin account.
// The configured server admin stays enabled. These assertions fail while the
// login form, basic auth, and auth proxy treat an email miss as removal.
func TestLDAPAccountLockout(t *testing.T) {
	h := newLockoutHarness(t)
	ctx := context.Background()

	t.Run("form email does not disable and the existing session still authenticates", func(t *testing.T) {
		account := h.createLDAPUser(t, "ada", "ada@example.com", false)
		dir := newDirectory(t, account.entry)
		dir.requireMiss(t, "ada@example.com")
		dir.requireHit(t, "ada")

		err := h.formLogin(t, dir, "ada@example.com")
		require.Error(t, err)
		h.requireEnabled(t, account.id)
		h.requireSessionAccepted(t, account.id)
	})

	t.Run("basic auth email does not disable", func(t *testing.T) {
		account := h.createLDAPUser(t, "bea", "bea@example.com", false)
		dir := newDirectory(t, account.entry)
		dir.requireMiss(t, "bea@example.com")
		dir.requireHit(t, "bea")

		err := h.basicLogin(t, dir, "bea@example.com")
		require.Error(t, err)
		h.requireEnabled(t, account.id)
		h.requireSessionAccepted(t, account.id)
	})

	t.Run("auth proxy email does not disable", func(t *testing.T) {
		account := h.createLDAPUser(t, "cy", "cy@example.com", false)
		dir := newDirectory(t, account.entry)
		dir.requireMiss(t, "cy@example.com")
		dir.requireHit(t, "cy")

		_, err := h.proxyLogin(t, dir, "cy@example.com")
		// The proxy may still fall through to another client. The account must stay enabled.
		_ = err
		h.requireEnabled(t, account.id)
		h.requireSessionAccepted(t, account.id)
	})

	t.Run("wrong password for the directory username does not disable", func(t *testing.T) {
		account := h.createLDAPUser(t, "dora", "dora@example.com", false)
		dir := newDirectory(t, account.entry)
		dir.requireHit(t, "dora")

		err := h.formLogin(t, dir, "dora")
		require.Error(t, err)
		require.NotEmpty(t, dir.userBinds(), "directory username must resolve to the entry before the password check")
		h.requireEnabled(t, account.id)
		h.requireSessionAccepted(t, account.id)
	})

	t.Run("directory miss for the stored login disables a non-admin", func(t *testing.T) {
		account := h.createLDAPUser(t, "ed", "ed@example.com", false)
		dir := newDirectory(t) // entry removed
		dir.requireMiss(t, "ed")

		err := h.formLogin(t, dir, "ed")
		require.Error(t, err)
		h.requireDisabled(t, account.id)
		_, sessionErr := h.session(t, account.id)
		require.Error(t, sessionErr)
	})

	t.Run("directory miss does not disable the configured server admin", func(t *testing.T) {
		account := h.createLDAPUser(t, h.cfg.AdminUser, "server-admin@example.com", true)
		dir := newDirectory(t)
		dir.requireMiss(t, h.cfg.AdminUser)

		err := h.formLogin(t, dir, h.cfg.AdminUser)
		require.Error(t, err)
		h.requireEnabled(t, account.id)
		h.requireSessionAccepted(t, account.id)
	})

	t.Run("email of a local account with no ldap auth record does not disable it", func(t *testing.T) {
		created, err := h.users.Create(ctx, &user.CreateUserCommand{
			Login:        "local-user",
			Email:        "local-user@example.com",
			SkipOrgSetup: true,
		})
		require.NoError(t, err)
		dir := newDirectory(t)

		err = h.formLogin(t, dir, "local-user@example.com")
		require.Error(t, err)
		h.requireEnabled(t, created.ID)
	})
}

type lockoutAccount struct {
	id    int64
	entry *goldap.Entry
}

type lockoutHarness struct {
	t        *testing.T
	cfg      *setting.Cfg
	users    user.Service
	authInfo login.AuthInfoService
	tracer   tracing.Tracer
	quota    *quotatest.FakeQuotaService
}

func newLockoutHarness(t *testing.T) *lockoutHarness {
	t.Helper()
	sqlStore := db.InitTestDB(t)
	cfg := setting.NewCfg()
	cfg.AdminUser = "admin"
	cfg.LoginCookieName = sessionCookieName
	cfg.TokenRotationIntervalMinutes = 10
	cfg.DisableLogin = false
	cfg.DisableLoginForm = false
	cfg.BasicAuthEnabled = true
	cfg.AuthProxy.Enabled = true
	cfg.AuthProxy.HeaderName = proxyHeaderName
	cfg.AuthProxy.HeaderProperty = "username"
	cfg.AuthProxy.AutoSignUp = true
	cfg.AuthProxy.Whitelist = ""
	cfg.AuthProxy.SyncTTL = 0
	cfg.AuthProxy.Headers = map[string]string{}

	sql := legacysql.NewDatabaseProvider(sqlStore)
	users, err := userimpl.NewLegacyService(
		sql,
		orgtest.NewOrgServiceFake(),
		cfg,
		teamtest.NewFakeService(),
		nil,
		tracing.InitializeTracerForTest(),
		quotatest.New(false, nil),
		bundleregistry.ProvideService(),
	)
	require.NoError(t, err)

	secrets := fakes.NewFakeSecretsService()
	store, err := authinfoimpl.ProvideStore(context.Background(), sql, secrets)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(store, remotecache.NewFakeCacheStorage(), secrets)

	return &lockoutHarness{
		t:        t,
		cfg:      cfg,
		users:    users,
		authInfo: authInfo,
		tracer:   tracing.InitializeTracerForTest(),
		quota:    quotatest.New(false, nil),
	}
}

func (h *lockoutHarness) createLDAPUser(t *testing.T, loginName, email string, serverAdmin bool) lockoutAccount {
	t.Helper()
	created, err := h.users.Create(context.Background(), &user.CreateUserCommand{
		Login:        loginName,
		Email:        email,
		IsAdmin:      serverAdmin,
		SkipOrgSetup: true,
	})
	require.NoError(t, err)
	entry := goldap.NewEntry("cn="+loginName+","+sampleBaseDN, map[string][]string{
		"cn":        {loginName},
		"mail":      {email},
		"email":     {email},
		"givenName": {loginName},
		"sn":        {"user"},
	})
	require.NoError(t, h.authInfo.SetAuthInfo(context.Background(), &login.SetAuthInfoCommand{
		UserId:     created.ID,
		UserUID:    created.UID,
		AuthModule: login.LDAPAuthModule,
		AuthId:     entry.DN,
	}))
	return lockoutAccount{id: created.ID, entry: entry}
}

func (h *lockoutHarness) formLogin(t *testing.T, dir *directory, username string) error {
	t.Helper()
	body := []byte(`{"user":"` + username + `","password":"` + placeholderPassword + `"}`)
	req := httptest.NewRequest(http.MethodPost, "http://example.test/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.8:40000"
	svc := h.authService(t, dir)
	_, err := svc.Login(context.Background(), authn.ClientForm, &authn.Request{HTTPRequest: req})
	return err
}

func (h *lockoutHarness) basicLogin(t *testing.T, dir *directory, username string) error {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/user", nil)
	req.RemoteAddr = "192.0.2.8:40000"
	req.SetBasicAuth(username, placeholderPassword)
	svc := h.authService(t, dir)
	_, err := svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	return err
}

func (h *lockoutHarness) proxyLogin(t *testing.T, dir *directory, username string) (*authn.Identity, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/user", nil)
	req.RemoteAddr = "192.0.2.8:40000"
	req.Header.Set(proxyHeaderName, username)
	svc := h.authService(t, dir)
	return svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func (h *lockoutHarness) authService(t *testing.T, dir *directory) *authnimpl.Service {
	t.Helper()
	ldapClient := clients.ProvideLDAP(h.cfg, &searchingLDAP{server: dir.server}, h.users, h.authInfo, h.tracer)
	password := clients.ProvidePassword(
		loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
		h.tracer,
		ldapClient,
		clients.ProvideGrafana(h.cfg, h.users, h.tracer),
	)
	proxy, err := clients.ProvideProxy(h.cfg, nil, h.tracer, ldapClient, clients.ProvideGrafana(h.cfg, h.users, h.tracer))
	require.NoError(t, err)

	svc := authnimpl.ProvideService(h.cfg, h.tracer, &authtest.FakeUserAuthTokenService{}, nopUsage{}, nil, h.authInfo)
	svc.RegisterClient(clients.ProvideForm(password))
	if h.cfg.BasicAuthEnabled {
		svc.RegisterClient(clients.ProvideBasic(password))
	}
	if h.cfg.AuthProxy.Enabled {
		svc.RegisterClient(proxy)
	}
	return svc
}

func (h *lockoutHarness) requireEnabled(t *testing.T, userID int64) {
	t.Helper()
	got, err := h.users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: userID})
	require.NoError(t, err)
	require.False(t, got.IsDisabled, "user %d was disabled", userID)
}

func (h *lockoutHarness) requireDisabled(t *testing.T, userID int64) {
	t.Helper()
	got, err := h.users.GetByID(context.Background(), &user.GetUserByIDQuery{ID: userID})
	require.NoError(t, err)
	require.True(t, got.IsDisabled, "user %d was not disabled", userID)
}

func (h *lockoutHarness) requireSessionAccepted(t *testing.T, userID int64) {
	t.Helper()
	id, err := h.session(t, userID)
	require.NoError(t, err)
	require.NotNil(t, id)
	require.False(t, id.IsDisabled)
}

func (h *lockoutHarness) session(t *testing.T, userID int64) (*authn.Identity, error) {
	t.Helper()
	cfgProvider, err := configprovider.ProvideService(h.cfg)
	require.NoError(t, err)
	tokens := &authtest.FakeUserAuthTokenService{
		LookupTokenProvider: func(context.Context, string) (*auth.UserToken, error) {
			return &auth.UserToken{
				UserId:        userID,
				AuthTokenSeen: true,
				RotatedAt:     time.Now().Unix(),
			}, nil
		},
	}
	sessionClient := clients.ProvideSession(cfgProvider, tokens, h.authInfo, h.tracer)
	svc := authnimpl.ProvideService(h.cfg, h.tracer, tokens, nopUsage{}, nil, h.authInfo)
	svc.RegisterClient(sessionClient)
	userSync := sync.ProvideUserSync(
		h.users,
		authinfoimpl.ProvideOSSUserProtectionService(),
		h.authInfo,
		h.quota,
		h.tracer,
		featuremgmt.WithFeatures(),
		h.cfg,
		nil,
	)
	svc.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)

	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/user", nil)
	req.RemoteAddr = "192.0.2.8:40000"
	req.AddCookie(&http.Cookie{Name: h.cfg.LoginCookieName, Value: sessionCookieValue})
	return svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

// searchingLDAP runs the product LDAP login and user search against an already
// connected server. MultiLDAP dials before it can use that connection, so this
// wrapper performs the single-server steps from MultiLDAP.Login and MultiLDAP.User:
// the username is passed through unchanged and the search filter is built by ldap.Server.
type searchingLDAP struct {
	server *gldap.Server
}

func (s *searchingLDAP) Enabled() bool { return true }

func (s *searchingLDAP) Login(query *login.LoginUserQuery) (*login.ExternalUserInfo, error) {
	return s.server.Login(query)
}

func (s *searchingLDAP) User(username string) (*login.ExternalUserInfo, error) {
	if err := s.server.Bind(); err != nil {
		return nil, err
	}
	users, err := s.server.Users([]string{username})
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, multildap.ErrDidNotFindUser
	}
	return users[0], nil
}

type directory struct {
	server *gldap.Server
	conn   *directoryConn
}

func newDirectory(t *testing.T, entries ...*goldap.Entry) *directory {
	t.Helper()
	conn := &directoryConn{entries: entries}
	serverCfg := &gldap.ServerConfig{
		Host:          "127.0.0.1",
		Port:          389,
		BindDN:        sampleBindDN,
		BindPassword:  placeholderBind,
		SearchFilter:  sampleSearchFilter,
		SearchBaseDNs: []string{sampleBaseDN},
		Attr: gldap.AttributeMap{
			Username: "cn",
			Name:     "givenName",
			Surname:  "sn",
			Email:    "email",
			MemberOf: "memberOf",
		},
	}
	server := gldap.New(serverCfg, &gldap.Config{}).(*gldap.Server)
	server.Connection = conn
	return &directory{server: server, conn: conn}
}

func (d *directory) requireHit(t *testing.T, username string) {
	t.Helper()
	result := d.searchUsername(t, username)
	require.NotEmpty(t, result.Entries, "directory should contain cn=%s", username)
}

func (d *directory) requireMiss(t *testing.T, username string) {
	t.Helper()
	result := d.searchUsername(t, username)
	require.Empty(t, result.Entries, "directory should not contain cn=%s", username)
}

func (d *directory) searchUsername(t *testing.T, username string) *goldap.SearchResult {
	t.Helper()
	filter := "(|" + strings.ReplaceAll(sampleSearchFilter, "%s", goldap.EscapeFilter(username)) + ")"
	result, err := d.conn.Search(&goldap.SearchRequest{BaseDN: sampleBaseDN, Filter: filter})
	require.NoError(t, err)
	return result
}

// directoryConn answers the search requests ldap.Server builds.
// Filters are compiled with go-ldap and matched as equality, presence, and, or, and not.
type directoryConn struct {
	entries []*goldap.Entry
	binds   []string
}

func (c *directoryConn) Bind(username, password string) error {
	c.binds = append(c.binds, username)
	if username == sampleBindDN {
		return nil
	}
	return goldap.NewError(goldap.LDAPResultInvalidCredentials, fmt.Errorf("bind rejected for %s", username))
}

func (c *directoryConn) UnauthenticatedBind(string) error { return nil }

func (c *directoryConn) Search(sr *goldap.SearchRequest) (*goldap.SearchResult, error) {
	packet, err := goldap.CompileFilter(sr.Filter)
	if err != nil {
		return nil, err
	}
	text, err := goldap.DecompileFilter(packet)
	if err != nil {
		return nil, err
	}
	matched := make([]*goldap.Entry, 0)
	for _, entry := range c.entries {
		if !dnInScope(entry.DN, sr.BaseDN) {
			continue
		}
		ok, err := matchDecompiled(text, entry)
		if err != nil {
			return nil, err
		}
		if ok {
			matched = append(matched, entry)
		}
	}
	return &goldap.SearchResult{Entries: matched}, nil
}

func (c *directoryConn) Add(*goldap.AddRequest) error { return nil }
func (c *directoryConn) Del(*goldap.DelRequest) error { return nil }
func (c *directoryConn) Close()                       {}
func (c *directoryConn) StartTLS(*tls.Config) error   { return nil }

func (d *directory) userBinds() []string {
	var binds []string
	for _, dn := range d.conn.binds {
		if dn != sampleBindDN {
			binds = append(binds, dn)
		}
	}
	return binds
}

func dnInScope(dn, base string) bool {
	if base == "" {
		return true
	}
	dn = strings.ToLower(dn)
	base = strings.ToLower(base)
	return dn == base || strings.HasSuffix(dn, ","+base)
}

func matchDecompiled(filter string, entry *goldap.Entry) (bool, error) {
	if len(filter) < 2 || filter[0] != '(' || filter[len(filter)-1] != ')' {
		return false, fmt.Errorf("ldap filter %q is not wrapped", filter)
	}
	body := filter[1 : len(filter)-1]
	switch {
	case strings.HasPrefix(body, "&"):
		parts, err := splitFilters(body[1:])
		if err != nil {
			return false, err
		}
		for _, part := range parts {
			ok, err := matchDecompiled(part, entry)
			if err != nil || !ok {
				return ok, err
			}
		}
		return true, nil
	case strings.HasPrefix(body, "|"):
		parts, err := splitFilters(body[1:])
		if err != nil {
			return false, err
		}
		for _, part := range parts {
			ok, err := matchDecompiled(part, entry)
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	case strings.HasPrefix(body, "!"):
		ok, err := matchDecompiled(body[1:], entry)
		if err != nil {
			return false, err
		}
		return !ok, nil
	case strings.HasSuffix(body, "=*"):
		attr := strings.TrimSuffix(body, "=*")
		return len(entry.GetEqualFoldAttributeValues(attr)) > 0, nil
	default:
		attr, raw, ok := strings.Cut(body, "=")
		if !ok || strings.ContainsAny(attr, "<>~:") {
			return false, fmt.Errorf("unsupported ldap filter %q", filter)
		}
		value, err := unescapeFilter(raw)
		if err != nil {
			return false, err
		}
		for _, got := range entry.GetEqualFoldAttributeValues(attr) {
			if strings.EqualFold(got, value) {
				return true, nil
			}
		}
		return false, nil
	}
}

func splitFilters(s string) ([]string, error) {
	var parts []string
	for i := 0; i < len(s); {
		if s[i] != '(' {
			return nil, fmt.Errorf("expected '(' in %q", s[i:])
		}
		depth := 0
		for j := i; j < len(s); j++ {
			switch s[j] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					parts = append(parts, s[i:j+1])
					i = j + 1
					goto next
				}
			}
		}
		return nil, fmt.Errorf("unbalanced filter %q", s)
	next:
	}
	return parts, nil
}

// unescapeFilter reverses go-ldap EscapeFilter: '\' and two hex digits become one byte.
func unescapeFilter(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", fmt.Errorf("truncated filter escape in %q", s)
		}
		hi, okHi := fromHex(s[i+1])
		lo, okLo := fromHex(s[i+2])
		if !okHi || !okLo {
			return "", fmt.Errorf("bad filter escape in %q", s)
		}
		b.WriteByte(hi<<4 | lo)
		i += 2
	}
	return b.String(), nil
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

type nopUsage struct{}

func (nopUsage) GetUsageReport(context.Context) (usagestats.Report, error) {
	return usagestats.Report{}, nil
}
func (nopUsage) RegisterMetricsFunc(usagestats.MetricsFunc) {}
func (nopUsage) RegisterSendReportCallback(usagestats.SendReportCallbackFunc) {
}
func (nopUsage) SetReadyToReport(context.Context) {}
