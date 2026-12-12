package clients

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	lockoutMaxAttempts = 5
	// Obvious non-secret used only as a failed-login placeholder.
	lockoutPlaceholderSecret = "placeholder"
)

// rewritingPasswordClient fails every password check. When enabled, it
// replaces the forwarding headers after the lockout check has run and before
// the failed attempt is stored, so a second header lookup cannot record the
// attempt against a different address than the one that was checked.
type rewritingPasswordClient struct {
	rewrite bool
	seq     int
}

func (c *rewritingPasswordClient) AuthenticatePassword(_ context.Context, r *authn.Request, _, _ string) (*authn.Identity, error) {
	if c.rewrite && r != nil && r.HTTPRequest != nil {
		c.seq++
		r.HTTPRequest.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", c.seq))
		r.HTTPRequest.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", c.seq))
	}
	return nil, errIdentityNotFound
}

func newIPLockoutService(t *testing.T) *loginattemptimpl.Service {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.DisableBruteForceLoginProtection = false
	cfg.DisableUsernameLoginProtection = false
	cfg.DisableIPAddressLoginProtection = false
	cfg.BruteForceLoginProtectionMaxAttempts = lockoutMaxAttempts
	return loginattemptimpl.ProvideService(db.NewTestStore(t), cfg, nil)
}

func newLockoutClients(t *testing.T, attempts *loginattemptimpl.Service, rewrite bool) (*Form, *Basic, *rewritingPasswordClient) {
	t.Helper()
	inner := &rewritingPasswordClient{rewrite: rewrite}
	password := ProvidePassword(attempts, tracing.InitializeTracerForTest(), inner)
	return ProvideForm(password), ProvideBasic(password), inner
}

func postLogin(t *testing.T, client *http.Client, url, username, forwardedFor, realIP string, basic bool) *http.Response {
	t.Helper()
	var body io.Reader
	if !basic {
		body = strings.NewReader(fmt.Sprintf(`{"user":%q,"password":%q}`, username, lockoutPlaceholderSecret))
	}
	req, err := http.NewRequest(http.MethodPost, url, body)
	require.NoError(t, err)
	if basic {
		req.SetBasicAuth(username, lockoutPlaceholderSecret)
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	if realIP != "" {
		req.Header.Set("X-Real-IP", realIP)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

func authStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, errPasswordClientTooManyLoginAttempts):
		return http.StatusTooManyRequests
	default:
		return http.StatusUnauthorized
	}
}

// serveLockout exposes the form and basic password clients on a real listener.
// The TCP peer address is assigned by net/http; the test client only supplies headers.
func serveLockout(t *testing.T, form *Form, basic *Basic) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authReq := &authn.Request{HTTPRequest: r}
		var err error
		switch r.URL.Path {
		case "/login":
			_, err = form.Authenticate(r.Context(), authReq)
		case "/basic":
			_, err = basic.Authenticate(r.Context(), authReq)
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(authStatus(err))
	}))
}

func TestLoginIPLockoutUsesConnectionPeer(t *testing.T) {
	t.Run("peer address is locked when the client sends no forwarding headers", func(t *testing.T) {
		attempts := newIPLockoutService(t)
		form, _, _ := newLockoutClients(t, attempts, false)
		srv := serveLockout(t, form, nil)
		defer srv.Close()

		for i := 0; i < lockoutMaxAttempts; i++ {
			resp := postLogin(t, srv.Client(), srv.URL+"/login", fmt.Sprintf("peer-user-%d", i), "", "", false)
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "attempt %d", i+1)
		}
		resp := postLogin(t, srv.Client(), srv.URL+"/login", "peer-user-next", "", "", false)
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)

		// A different TCP peer is still under its own cap. Same failure store,
		// so this fails if the cap was applied globally instead of per address.
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"user":"other-peer","password":"placeholder"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.50:54421"
		_, err := form.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
		require.ErrorIs(t, err, errPasswordAuthFailed)
		require.NotErrorIs(t, err, errPasswordClientTooManyLoginAttempts)
	})

	cases := []struct {
		name       string
		path       string
		basic      bool
		realIP     func(i int) string
		forwarded  func(i int) string
		userPrefix string
	}{
		{
			name:       "form login rotates X-Real-IP",
			path:       "/login",
			realIP:     func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) },
			userPrefix: "form-real",
		},
		{
			name:       "form login rotates X-Forwarded-For",
			path:       "/login",
			forwarded:  func(i int) string { return fmt.Sprintf("198.51.100.%d, 203.0.113.9", i+1) },
			userPrefix: "form-xff",
		},
		{
			name:       "form login X-Real-IP overrides X-Forwarded-For",
			path:       "/login",
			realIP:     func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) },
			forwarded:  func(i int) string { return "203.0.113.9" },
			userPrefix: "form-both",
		},
		{
			name:       "basic auth rotates X-Real-IP",
			path:       "/basic",
			basic:      true,
			realIP:     func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) },
			userPrefix: "basic-real",
		},
		{
			name:       "basic auth rotates X-Forwarded-For",
			path:       "/basic",
			basic:      true,
			forwarded:  func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) },
			userPrefix: "basic-xff",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attempts := newIPLockoutService(t)
			form, basic, _ := newLockoutClients(t, attempts, true)
			srv := serveLockout(t, form, basic)
			defer srv.Close()

			for i := 0; i < lockoutMaxAttempts; i++ {
				realIP, forwarded := "", ""
				if tc.realIP != nil {
					realIP = tc.realIP(i)
				}
				if tc.forwarded != nil {
					forwarded = tc.forwarded(i)
				}
				resp := postLogin(t, srv.Client(), srv.URL+tc.path, fmt.Sprintf("%s-%d", tc.userPrefix, i), forwarded, realIP, tc.basic)
				require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "attempt %d from one TCP peer", i+1)
			}

			realIP, forwarded := "", ""
			if tc.realIP != nil {
				realIP = tc.realIP(lockoutMaxAttempts)
			}
			if tc.forwarded != nil {
				forwarded = tc.forwarded(lockoutMaxAttempts)
			}
			resp := postLogin(t, srv.Client(), srv.URL+tc.path, tc.userPrefix+"-next", forwarded, realIP, tc.basic)
			require.Equalf(t, http.StatusTooManyRequests, resp.StatusCode,
				"rotating client-supplied addresses from one connection must still trip the IP failure cap")
		})
	}
}
