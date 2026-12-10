package authnimpl

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// maxLoginAttemptUsernameLen is the width declared for login_attempt.username.
const maxLoginAttemptUsernameLen = 190

// maxPreAuthFormBodySize matches the cap LoginPost applies before the form
// client reads the body (pkg/api/signup.go).
const maxPreAuthFormBodySize = 100 * 1024

func TestIntegrationUnboundedLoginUsername(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.NewTestStore(t)
	logLoginAttemptSchema(t, sqlStore)

	authSvc := setupTests(t)
	cfg := authSvc.cfg
	cfg.DisableBruteForceLoginProtection = false
	cfg.BruteForceLoginProtectionMaxAttempts = 5
	cfg.DisableUsernameLoginProtection = false
	cfg.DisableIPAddressLoginProtection = true
	cfg.BasicAuthEnabled = true
	cfg.DisableLoginForm = false
	cfg.DisableLogin = false
	cfg.ReadTimeout = 0

	attempts := loginattemptimpl.ProvideService(sqlStore, cfg, nil)
	tracer := tracing.InitializeTracerForTest()
	users := &usertest.FakeUserService{ExpectedError: user.ErrUserNotFound}
	password := clients.ProvidePassword(attempts, tracer, clients.ProvideGrafana(cfg, users, tracer))
	authSvc.RegisterClient(clients.ProvideBasic(password))
	authSvc.RegisterClient(clients.ProvideForm(password))

	m := web.New()
	m.Use(contexthandler.ProvideService(cfg, authSvc, featuremgmt.WithFeatures()).Middleware)
	m.Get("/api/org", func(c *contextmodel.ReqContext) {
		c.Resp.WriteHeader(http.StatusUnauthorized)
	})
	m.Post("/login", func(c *contextmodel.ReqContext) {
		// LoginPost caps the body, then asks the form client to authenticate.
		c.Req.Body = http.MaxBytesReader(c.Resp, c.Req.Body, maxPreAuthFormBodySize)
		_, err := authSvc.Login(c.Req.Context(), authn.ClientForm, &authn.Request{HTTPRequest: c.Req})
		if err != nil {
			c.Resp.WriteHeader(http.StatusUnauthorized)
			return
		}
		c.Resp.WriteHeader(http.StatusOK)
	})

	// Same header budget as pkg/api/http_server.go: MaxHeaderBytes is left at
	// zero, so net/http applies DefaultMaxHeaderBytes (1 MiB).
	srv := httptest.NewUnstartedServer(m)
	srv.Config.MaxHeaderBytes = 0
	srv.Config.ReadTimeout = cfg.ReadTimeout
	srv.Start()
	t.Cleanup(srv.Close)

	t.Run("service add stores a username at the column width", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("a", maxLoginAttemptUsernameLen)
		require.NoError(t, attempts.Add(context.Background(), username, "203.0.113.10"))
		require.Equal(t, []string{username}, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("service add does not store a username past the column width", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("b", maxLoginAttemptUsernameLen+1)
		err := attempts.Add(context.Background(), username, "203.0.113.10")
		require.Error(t, err)
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("basic auth on an ordinary route stores a username at the column width", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("c", maxLoginAttemptUsernameLen)
		resp := sendBasicAuth(t, srv.URL+"/api/org", username)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		require.Equal(t, []string{username}, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("basic auth on an ordinary route does not store a username past the column width", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("d", maxLoginAttemptUsernameLen+1)
		resp := sendBasicAuth(t, srv.URL+"/api/org", username)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("default header limit still reaches authentication with a large username", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("e", 512*1024)
		resp := sendBasicAuth(t, srv.URL+"/api/org", username)
		// 431 means the listener dropped the request before authentication.
		require.Equalf(t, http.StatusUnauthorized, resp.StatusCode, "listener status %d", resp.StatusCode)
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("rotating basic-auth usernames does not accumulate rows", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		for i := 0; i < 6; i++ {
			username := strings.Repeat(string(rune('f'+i)), maxLoginAttemptUsernameLen+1)
			resp := sendBasicAuth(t, srv.URL+"/api/org", username)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		}
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("login form stores a username at the column width", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("m", maxLoginAttemptUsernameLen)
		resp := sendLoginForm(t, srv.URL+"/login", username)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		require.Equal(t, []string{username}, loginAttemptUsernames(t, sqlStore))
	})

	t.Run("login form does not store a username past the column width", func(t *testing.T) {
		clearLoginAttempts(t, sqlStore)
		username := strings.Repeat("n", maxLoginAttemptUsernameLen+1)
		resp := sendLoginForm(t, srv.URL+"/login", username)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))

		clearLoginAttempts(t, sqlStore)
		// Still inside the pre-auth body cap, and far past the column width.
		large := strings.Repeat("o", 80_000)
		resp = sendLoginForm(t, srv.URL+"/login", large)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		requireNoOversizedLoginUsernames(t, sqlStore)
		require.Empty(t, loginAttemptUsernames(t, sqlStore))
	})
}

func sendBasicAuth(t *testing.T, url, username string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	req.SetBasicAuth(username, "placeholder-password")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = io.Copy(io.Discard, resp.Body); resp.Body.Close() })
	return resp
}

func sendLoginForm(t *testing.T, url, username string) *http.Response {
	t.Helper()
	body := []byte(`{"user":"` + username + `","password":"placeholder-password"}`)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = io.Copy(io.Discard, resp.Body); resp.Body.Close() })
	return resp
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

func logLoginAttemptSchema(t *testing.T, database db.DB) {
	t.Helper()
	require.NoError(t, database.WithDbSession(context.Background(), func(sess *db.Session) error {
		rows, err := sess.QueryString("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'login_attempt'")
		if err != nil {
			return err
		}
		for _, row := range rows {
			t.Logf("login_attempt ddl: %s", row["sql"])
		}
		return nil
	}))
}
