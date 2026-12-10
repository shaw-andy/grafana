package clients

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// maxLoginAttemptUsernameLen is the width declared for login_attempt.username.
// Failed logins must not persist a longer value.
const maxLoginAttemptUsernameLen = 190

// disabledLDAP matches the shipped default: LDAP authentication is off, so the
// password client returns without an identity and the next client runs.
type disabledLDAP struct{}

func (disabledLDAP) Login(*login.LoginUserQuery) (*login.ExternalUserInfo, error) {
	return nil, nil
}

func (disabledLDAP) User(string) (*login.ExternalUserInfo, error) { return nil, nil }

func (disabledLDAP) Enabled() bool { return false }

func TestIntegrationPasswordClientsDoNotStoreOversizedUsername(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.NewTestStore(t)
	cfg := shippedLoginProtectionCfg()
	attempts := loginattemptimpl.ProvideService(sqlStore, cfg, nil)
	tracer := tracing.InitializeTracerForTest()
	// Unknown login, which is what an unauthenticated caller supplies.
	users := &usertest.FakeUserService{ExpectedError: user.ErrUserNotFound}
	password := ProvidePassword(
		attempts,
		tracer,
		ProvideLDAP(cfg, disabledLDAP{}, users, nil, tracer),
		ProvideGrafana(cfg, users, tracer),
	)
	basic := ProvideBasic(password)
	form := ProvideForm(password)
	ctx := context.Background()

	t.Run("column width is stored", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("a", maxLoginAttemptUsernameLen)
		req := httptest.NewRequest(http.MethodGet, "http://grafana.example/login", nil)
		req.SetBasicAuth(username, "placeholder-password")
		_, err := basic.Authenticate(ctx, &authn.Request{HTTPRequest: req})
		require.Error(t, err)
		require.Equal(t, []string{username}, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("basic auth over the column width is not stored", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("b", maxLoginAttemptUsernameLen+1)
		req := httptest.NewRequest(http.MethodGet, "http://grafana.example/api/org", nil)
		req.SetBasicAuth(username, "placeholder-password")
		_, err := basic.Authenticate(ctx, &authn.Request{HTTPRequest: req})
		require.Error(t, err)
		requireNoOversizedLoginUsernames(t, sqlStore)
	})

	t.Run("password client chain does not store an oversized username", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("c", maxLoginAttemptUsernameLen+1)
		req := httptest.NewRequest(http.MethodGet, "http://grafana.example/login", nil)
		req.RemoteAddr = "198.51.100.10:1234"
		_, err := password.AuthenticatePassword(ctx, &authn.Request{HTTPRequest: req}, username, "placeholder-password")
		require.Error(t, err)
		requireNoOversizedLoginUsernames(t, sqlStore)
	})

	t.Run("login form does not store an oversized username", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("d", maxLoginAttemptUsernameLen+1)
		body := []byte(`{"user":"` + username + `","password":"placeholder-password"}`)
		req := httptest.NewRequest(http.MethodPost, "http://grafana.example/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.10:1234"
		_, err := form.Authenticate(ctx, &authn.Request{HTTPRequest: req})
		require.Error(t, err)
		requireNoOversizedLoginUsernames(t, sqlStore)
	})

	t.Run("rotating oversized usernames does not accumulate rows", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		// IP lockout is off in the shipped config, and the per-username cap is
		// five. A new name must not start another set of failure rows when the
		// name itself is past the column width.
		for i := 0; i < 6; i++ {
			username := strings.Repeat(string(rune('e'+i)), 4096)
			req := httptest.NewRequest(http.MethodGet, "http://grafana.example/login", nil)
			req.RemoteAddr = "198.51.100.10:1234"
			_, err := password.AuthenticatePassword(ctx, &authn.Request{HTTPRequest: req}, username, "placeholder-password")
			require.Error(t, err)
		}
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))
	})
}

func shippedLoginProtectionCfg() *setting.Cfg {
	cfg := setting.NewCfg()
	cfg.DisableBruteForceLoginProtection = false
	cfg.BruteForceLoginProtectionMaxAttempts = 5
	cfg.DisableUsernameLoginProtection = false
	cfg.DisableIPAddressLoginProtection = true
	cfg.BasicAuthEnabled = true
	cfg.DisableLoginForm = false
	cfg.DisableLogin = false
	return cfg
}

func clearLoginAttempts(t *testing.T, database db.DB) {
	t.Helper()
	require.NoError(t, database.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Exec("DELETE FROM login_attempt")
		return err
	}))
}

func loginAttemptUsernames(t *testing.T, database db.DB) []string {
	t.Helper()
	var rows []struct {
		Username string `xorm:"username"`
	}
	require.NoError(t, database.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL("SELECT username FROM login_attempt ORDER BY id").Find(&rows)
	}))
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		names = append(names, row.Username)
	}
	return names
}

func requireNoOversizedLoginUsernames(t *testing.T, database db.DB) {
	t.Helper()
	for _, name := range loginAttemptUsernames(t, database) {
		if len(name) > maxLoginAttemptUsernameLen {
			t.Fatalf("login_attempt stored a username of %d characters; the limit is %d", len(name), maxLoginAttemptUsernameLen)
		}
	}
}
