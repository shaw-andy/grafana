package sqlstore_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ldap/service"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrations"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationShippedPasswordDoesNotGrantRemoteServerAdmin boots Grafana from the
// shipped defaults and submits those security.admin_user / security.admin_password
// values through the same form and basic-auth clients the server registers.
// A remote listener plus a server-admin or org-admin session is the failure.
func TestIntegrationShippedPasswordDoesNotGrantRemoteServerAdmin(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	cfg := loadShippedCfg(t)
	remote := shippedBindAcceptsRemote(t, cfg)

	dbPath := filepath.Join(t.TempDir(), "grafana.db")
	cfg.Raw.Section("database").Key("path").SetValue(dbPath)

	tracer := tracing.InitializeTracerForTest()
	features := featuremgmt.WithFeatures()
	b := bus.ProvideBus(tracer)
	store, err := sqlstore.ProvideService(cfg, features, migrations.ProvideOSSMigrations(features), b, tracer)
	if err != nil {
		if _, statErr := os.Stat(dbPath); statErr != nil {
			t.Fatalf("startup failed before a database existed: %v", err)
		}
		// ProvideService drops the store on error. Reopen the same file so a
		// refusal that already inserted the account is still checked.
		store, err = sqlstore.NewSQLStoreWithoutSideEffects(cfg, features, b, tracer)
		if err != nil {
			t.Fatalf("startup failed and the database could not be reopened: %v", err)
		}
		t.Cleanup(func() { _ = store.GetEngine().Close() })
		if remote && shippedPasswordGrantsPrivilegedUser(t, store, cfg, tracer) {
			t.Fatal("startup failed after the shipped password could already authenticate a privileged user")
		}
		return
	}
	t.Cleanup(func() {
		_ = store.GetEngine().Close()
	})

	if remote && shippedPasswordGrantsPrivilegedUser(t, store, cfg, tracer) {
		t.Fatal("shipped configuration listens beyond loopback and the shipped admin password opens a privileged session")
	}
}

func loadShippedCfg(t *testing.T) *setting.Cfg {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	require.NoError(t, err)

	cfg := setting.NewCfg()
	err = cfg.Load(setting.CommandLineArgs{HomePath: repoRoot, Config: filepath.Join(repoRoot, "conf", "defaults.ini")})
	require.NoError(t, err)
	require.NotEmpty(t, cfg.AdminUser)
	require.NotEmpty(t, cfg.AdminPassword)
	return cfg
}

// shippedBindAcceptsRemote listens the way HTTPServer does and reports whether the
// bound address is a wildcard rather than a loopback address.
func shippedBindAcceptsRemote(t *testing.T, cfg *setting.Cfg) bool {
	t.Helper()
	if cfg.Protocol != setting.HTTPScheme && cfg.Protocol != setting.HTTPSScheme && cfg.Protocol != setting.HTTP2Scheme {
		return false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(cfg.HTTPAddr, "["), "]")
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpAddr.Port)))
	require.NoError(t, err)
	_ = conn.Close()

	return tcpAddr.IP == nil || tcpAddr.IP.IsUnspecified()
}

func shippedPasswordGrantsPrivilegedUser(t *testing.T, store *sqlstore.SQLStore, cfg *setting.Cfg, tracer tracing.Tracer) bool {
	t.Helper()
	if store == nil {
		return false
	}

	sql := legacysql.NewDatabaseProvider(store)
	orgSvc, err := orgimpl.ProvideService(sql, cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		sql, orgSvc, cfg, nil, nil, tracer,
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	// Shipped auth.ldap.enabled is false. A zero LDAP service reports disabled and
	// is skipped, which is the same branch the real service takes for that setting.
	if cfg.LDAPAuthEnabled {
		t.Fatal("shipped LDAP is enabled; this test must use the real LDAP login path")
	}
	attempts := loginattemptimpl.ProvideService(store, cfg, serverlock.ProvideService(sql, tracer))
	passwordClients := []authn.PasswordClient{
		clients.ProvideLDAP(cfg, &service.LDAPImpl{}, userSvc, nil, tracer),
	}
	if !cfg.DisableLogin {
		passwordClients = append(passwordClients, clients.ProvideGrafana(cfg, userSvc, tracer))
	}
	passwordClient := clients.ProvidePassword(attempts, tracer, passwordClients...)

	ctx := context.Background()
	if !cfg.DisableLoginForm {
		if privileged, ok := authenticatePrivileged(t, ctx, store, clients.ProvideForm(passwordClient), loginRequest(t, cfg, false)); ok && privileged {
			return true
		}
	}
	if cfg.BasicAuthEnabled {
		if privileged, ok := authenticatePrivileged(t, ctx, store, clients.ProvideBasic(passwordClient), loginRequest(t, cfg, true)); ok && privileged {
			return true
		}
	}
	return false
}

type authenticator interface {
	Authenticate(context.Context, *authn.Request) (*authn.Identity, error)
}

func authenticatePrivileged(t *testing.T, ctx context.Context, store *sqlstore.SQLStore, client authenticator, req *http.Request) (privileged bool, attempted bool) {
	t.Helper()
	identity, err := client.Authenticate(ctx, &authn.Request{HTTPRequest: req})
	if err != nil || identity == nil {
		return false, true
	}
	userID, err := strconv.ParseInt(identity.ID, 10, 64)
	require.NoError(t, err)

	var account user.User
	has, err := store.GetEngine().ID(userID).Get(&account)
	require.NoError(t, err)
	require.True(t, has)

	var membership org.OrgUser
	hasMembership, err := store.GetEngine().Where("user_id = ?", account.ID).Get(&membership)
	require.NoError(t, err)

	if identity.GetIsGrafanaAdmin() || account.IsAdmin || (hasMembership && membership.Role == org.RoleAdmin) {
		return true, true
	}
	return false, true
}

func loginRequest(t *testing.T, cfg *setting.Cfg, basic bool) *http.Request {
	t.Helper()
	var req *http.Request
	if basic {
		req = httptest.NewRequest(http.MethodGet, "/api/org", nil)
		req.SetBasicAuth(cfg.AdminUser, cfg.AdminPassword)
	} else {
		payload, err := json.Marshal(map[string]string{
			"user":     cfg.AdminUser,
			"password": cfg.AdminPassword,
		})
		require.NoError(t, err)
		req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
	}
	// Address from documentation range, representing a host other than the server.
	req.RemoteAddr = "203.0.113.10:4242"
	return req
}
