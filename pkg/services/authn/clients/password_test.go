package clients

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/ldap/service"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

func TestPassword_AuthenticatePassword(t *testing.T) {
	type TestCase struct {
		desc             string
		username         string
		password         string
		blockLogin       bool
		clients          []authn.PasswordClient
		expectedErr      error
		expectedIdentity *authn.Identity
	}

	tests := []TestCase{
		{
			desc:             "should success when password client return identity",
			username:         "test",
			password:         "test",
			clients:          []authn.PasswordClient{authntest.FakePasswordClient{ExpectedIdentity: &authn.Identity{ID: "1", Type: claims.TypeUser}}},
			expectedIdentity: &authn.Identity{ID: "1", Type: claims.TypeUser},
		},
		{
			desc:             "should success when found in second client",
			username:         "test",
			password:         "test",
			clients:          []authn.PasswordClient{authntest.FakePasswordClient{ExpectedErr: errIdentityNotFound}, authntest.FakePasswordClient{ExpectedIdentity: &authn.Identity{ID: "2", Type: claims.TypeUser}}},
			expectedIdentity: &authn.Identity{ID: "2", Type: claims.TypeUser},
		},
		{
			desc:        "should fail for empty password",
			username:    "test",
			password:    "",
			expectedErr: errPasswordAuthFailed,
		},
		{
			desc:        "should if login is blocked by to many attempts",
			username:    "test",
			password:    "test",
			blockLogin:  true,
			expectedErr: errPasswordAuthFailed,
		},
		{
			desc:        "should fail when not found in any clients",
			username:    "test",
			password:    "test",
			clients:     []authn.PasswordClient{authntest.FakePasswordClient{ExpectedErr: errIdentityNotFound}, authntest.FakePasswordClient{ExpectedErr: errIdentityNotFound}},
			expectedErr: errPasswordAuthFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			c := ProvidePassword(loginattempttest.FakeLoginAttemptService{ExpectedValid: !tt.blockLogin}, tracing.InitializeTracerForTest(), tt.clients...)
			r := &authn.Request{
				OrgID: 12345,
				HTTPRequest: &http.Request{
					Method: "GET",
					URL: &url.URL{
						Scheme: "https",
						Host:   "example.com",
						Path:   "/api/v1/resource",
					},
					Header: http.Header{
						"Content-Type": []string{"application/json"},
						"User-Agent":   []string{"MyApp/1.0"},
					},
				},
			}
			identity, err := c.AuthenticatePassword(context.Background(), r, tt.username, tt.password)
			if tt.expectedErr != nil {
				assert.ErrorIs(t, err, tt.expectedErr)
				assert.Nil(t, identity)
			} else {
				assert.NoError(t, err)
				assert.EqualValues(t, *tt.expectedIdentity, *identity)
			}
		})
	}
}

func TestPassword_FailedLoginDoesNotRevealExistingAccount(t *testing.T) {
	const (
		login    = "local-user"
		email    = "local-user@example.com"
		password = "placeholder-password"
		salt     = "placeholder-salt"
	)

	hashed, err := util.EncodePassword(password, salt)
	require.NoError(t, err)
	usr := &user.User{ID: 1, Login: login, Email: email, Password: user.Password(hashed), Salt: salt}
	users := &usertest.FakeUserService{
		GetByLoginFn: func(_ context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
			key := strings.ToLower(query.LoginOrEmail)
			if key == usr.Login || key == usr.Email {
				return usr, nil
			}
			return nil, user.ErrUserNotFound
		},
	}

	cfg := setting.NewCfg()
	tracer := tracing.InitializeTracerForTest()
	passwordClient := ProvidePassword(
		loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
		tracer,
		ProvideLDAP(cfg, &service.LDAPFakeService{ExpectedEnabled: false}, users, &authinfotest.FakeService{}, tracer),
		ProvideGrafana(cfg, users, tracer),
	)

	formRequest := func(username, password string) *authn.Request {
		body := `{"user":"` + username + `","password":"` + password + `"}`
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		return &authn.Request{HTTPRequest: req, OrgID: 1}
	}
	basicRequest := func(username, password string) *authn.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/org", nil)
		req.SetBasicAuth(username, password)
		return &authn.Request{HTTPRequest: req, OrgID: 1}
	}

	clients := []struct {
		name    string
		client  authn.Client
		request func(username, password string) *authn.Request
	}{
		{name: "form", client: ProvideForm(passwordClient), request: formRequest},
		{name: "basic", client: ProvideBasic(passwordClient), request: basicRequest},
	}

	identity, err := clients[0].client.Authenticate(context.Background(), formRequest(login, password))
	require.NoError(t, err)
	require.NotNil(t, identity)

	failedLogin := func(t *testing.T, client authn.Client, r *authn.Request) (errutil.PublicError, time.Duration) {
		t.Helper()
		start := time.Now()
		identity, err := client.Authenticate(context.Background(), r)
		elapsed := time.Since(start)
		require.Nil(t, identity)
		var gfErr errutil.Error
		require.ErrorAs(t, err, &gfErr)
		return gfErr.Public(), elapsed
	}

	median := func(durations []time.Duration) time.Duration {
		slices.Sort(durations)
		return durations[len(durations)/2]
	}

	const samples = 5
	for _, c := range clients {
		for _, username := range []string{"Local-User", "Local-User@Example.com"} {
			t.Run(c.name+"/"+username, func(t *testing.T) {
				missingUsername := "missing-" + username
				existing := make([]time.Duration, 0, samples)
				missing := make([]time.Duration, 0, samples)
				for range samples {
					existingErr, existingElapsed := failedLogin(t, c.client, c.request(username, "wrong-password"))
					missingErr, missingElapsed := failedLogin(t, c.client, c.request(missingUsername, "wrong-password"))
					assert.Equal(t, existingErr, missingErr)
					existing = append(existing, existingElapsed)
					missing = append(missing, missingElapsed)
				}

				// Both paths must pay for the password hash; a missing account that
				// returns much faster reveals which usernames exist.
				lo, hi := median(existing), median(missing)
				if lo > hi {
					lo, hi = hi, lo
				}
				assert.LessOrEqual(t, hi, 3*lo, "existing=%v missing=%v", existing, missing)
			})
		}
	}
}
