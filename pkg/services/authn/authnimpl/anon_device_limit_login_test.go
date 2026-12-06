package authnimpl

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/anonymous/anonimpl"
	"github.com/grafana/grafana/pkg/services/anonymous/anonimpl/anonstore"
	"github.com/grafana/grafana/pkg/services/anonymous/validator"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/util/testutil"

	claims "github.com/grafana/authlib/types"
)

const (
	anonDeviceHeader = "X-Grafana-Device-Id"
	keptDeviceID     = "anon-device-kept"
	keptDeviceIP     = "203.0.113.10"
	keptDeviceUA     = "anon-agent"
	// Signed-in user id is unrelated to the anonymous device id. Login must not
	// treat a client header as a reason to delete that device.
	signedInUserID = "42"
)

// TestIntegrationAnonymousDeviceLimitIgnoresClientDeviceIDOnLogin is the spec for
// the anonymous device-limit bypass. A successful username or OAuth login must not
// delete an anonymous device, or its stored client IP and user agent, because the
// request carried that device id. The device must keep counting toward
// auth.anonymous device_limit, and its allow-cache entry must not keep it
// authenticated once the row is gone while a new device id is also accepted.
func TestIntegrationAnonymousDeviceLimitIgnoresClientDeviceIDOnLogin(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	t.Run("form", func(t *testing.T) {
		passwordClient := &scriptedPasswordClient{
			failCall: 1,
			identity: &authn.Identity{ID: signedInUserID, Type: claims.TypeUser},
		}
		exerciseDeviceLimitOnLogin(t, func(svc *Service) authn.Client {
			return clients.ProvideForm(passwordClient)
		}, func(t *testing.T, svc *Service, deviceID string) error {
			t.Helper()
			return loginWithDeviceID(t, svc, authn.ClientForm, formLoginRequest(deviceID))
		}, true)
	})

	t.Run("oauth", func(t *testing.T) {
		exerciseDeviceLimitOnLogin(t, func(svc *Service) authn.Client {
			return headerPreservingLoginClient{
				name:     authn.ClientWithPrefix("github"),
				identity: &authn.Identity{ID: signedInUserID, Type: claims.TypeUser},
			}
		}, func(t *testing.T, svc *Service, deviceID string) error {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, "/login/github?code=placeholder-code", nil)
			req.Header.Set(anonDeviceHeader, deviceID)
			req.Header.Set("X-Forwarded-For", keptDeviceIP)
			req.Header.Set("User-Agent", keptDeviceUA)
			return loginWithDeviceID(t, svc, authn.ClientWithPrefix("github"), req)
		}, false)
	})
}

func exerciseDeviceLimitOnLogin(
	t *testing.T,
	register func(*Service) authn.Client,
	login func(t *testing.T, svc *Service, deviceID string) error,
	checkFailedLogin bool,
) {
	t.Helper()

	store := db.NewTestStore(t)
	anonSvc, authSvc := newAnonAndAuthn(t, store, register)

	// Fill the configured cap and prove a second device is refused before login.
	requireAnonymousDevice(t, authSvc, keptDeviceID, false)
	requireAnonymousDevice(t, authSvc, "anon-device-over-limit", true)
	requireKeptDeviceRecord(t, anonSvc)

	if checkFailedLogin {
		err := login(t, authSvc, keptDeviceID)
		require.Error(t, err)
		requireAnonymousDevice(t, authSvc, "anon-device-over-limit", true)
		requireKeptDeviceRecord(t, anonSvc)
	}

	// Successful login of an unrelated user, carrying the already-allowed device id.
	require.NoError(t, login(t, authSvc, keptDeviceID))
	assertKeptDeviceRecord(t, anonSvc)
	// The previously allowed id must still authenticate, and a new id must not.
	// Re-reading the allow cache is not enough: a cache hit has to agree with the
	// device row. Deleting the row and leaving the cache entry accepts both.
	assertAnonymousDevice(t, authSvc, keptDeviceID, false)
	assertAnonymousDevice(t, authSvc, "anon-device-after-login", true)
	assertKeptDeviceRecord(t, anonSvc)

	// Repeat: sign in with the fresh id, then present another id. The cap stays one.
	require.NoError(t, login(t, authSvc, "anon-device-after-login"))
	assertAnonymousDevice(t, authSvc, "anon-device-second-wave", true)
	assertAnonymousDevice(t, authSvc, keptDeviceID, false)
	assertKeptDeviceRecord(t, anonSvc)

	from := time.Now().Add(-time.Hour)
	to := time.Now().Add(time.Minute)
	count, err := anonSvc.CountDevices(context.Background(), from, to)
	require.NoError(t, err)
	require.Equal(t, int64(1), count)
}

func newAnonAndAuthn(t *testing.T, store db.DB, register func(*Service) authn.Client) (*anonimpl.AnonDeviceService, *Service) {
	t.Helper()

	authSvc := setupTests(t, func(svc *Service) {
		svc.sessionService = &authtest.FakeUserAuthTokenService{
			CreateTokenProvider: func(ctx context.Context, cmd *auth.CreateTokenCommand) (*auth.UserToken, error) {
				require.NotNil(t, cmd.User)
				require.Equal(t, int64(42), cmd.User.ID)
				return &auth.UserToken{UserId: cmd.User.ID}, nil
			},
		}
	})
	authSvc.cfg.Anonymous.Enabled = true
	authSvc.cfg.Anonymous.DeviceLimit = 1
	authSvc.cfg.Anonymous.OrgName = "Main Org."
	authSvc.cfg.Anonymous.OrgRole = "Viewer"

	client := register(authSvc)
	authSvc.RegisterClient(client)

	anonSvc := anonimpl.ProvideAnonymousDeviceService(
		&usagestats.UsageStatsMock{},
		authSvc,
		store,
		authSvc.cfg,
		&orgtest.FakeOrgService{ExpectedOrg: &org.Org{ID: 1, Name: "Main Org."}},
		nil,
		actest.FakeAccessControl{},
		&routing.RouteRegisterImpl{},
		validator.FakeAnonUserLimitValidator{},
	)
	return anonSvc, authSvc
}

func authenticateDevice(authSvc *Service, deviceID string) (*authn.Identity, error) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(anonDeviceHeader, deviceID)
	req.Header.Set("X-Forwarded-For", keptDeviceIP)
	req.Header.Set("User-Agent", keptDeviceUA)
	return authSvc.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func requireAnonymousDevice(t *testing.T, authSvc *Service, deviceID string, wantLimit bool) {
	t.Helper()
	checkAnonymousDevice(t, authSvc, deviceID, wantLimit, true)
}

func assertAnonymousDevice(t *testing.T, authSvc *Service, deviceID string, wantLimit bool) {
	t.Helper()
	checkAnonymousDevice(t, authSvc, deviceID, wantLimit, false)
}

func checkAnonymousDevice(t *testing.T, authSvc *Service, deviceID string, wantLimit bool, fatal bool) {
	t.Helper()

	identity, err := authenticateDevice(authSvc, deviceID)
	if wantLimit {
		if fatal {
			require.Error(t, err)
			require.ErrorIs(t, err, anonstore.ErrDeviceLimitReached)
			require.Nil(t, identity)
			return
		}
		assert.Error(t, err)
		assert.ErrorIs(t, err, anonstore.ErrDeviceLimitReached)
		assert.Nil(t, identity)
		return
	}
	if fatal {
		require.NoError(t, err)
		require.NotNil(t, identity)
		require.True(t, identity.IsIdentityType(claims.TypeAnonymous))
		return
	}
	assert.NoError(t, err)
	if assert.NotNil(t, identity) {
		assert.True(t, identity.IsIdentityType(claims.TypeAnonymous))
	}
}

func requireKeptDeviceRecord(t *testing.T, anonSvc *anonimpl.AnonDeviceService) {
	t.Helper()
	checkKeptDeviceRecord(t, anonSvc, true)
}

func assertKeptDeviceRecord(t *testing.T, anonSvc *anonimpl.AnonDeviceService) {
	t.Helper()
	checkKeptDeviceRecord(t, anonSvc, false)
}

func checkKeptDeviceRecord(t *testing.T, anonSvc *anonimpl.AnonDeviceService, fatal bool) {
	t.Helper()

	devices, err := anonSvc.ListDevices(context.Background(), nil, nil)
	if fatal {
		require.NoError(t, err)
		require.Len(t, devices, 1)
		require.Equal(t, keptDeviceID, devices[0].DeviceID)
		require.Equal(t, keptDeviceIP, devices[0].ClientIP)
		require.Equal(t, keptDeviceUA, devices[0].UserAgent)
		return
	}
	if !assert.NoError(t, err) || !assert.Len(t, devices, 1) {
		return
	}
	assert.Equal(t, keptDeviceID, devices[0].DeviceID)
	assert.Equal(t, keptDeviceIP, devices[0].ClientIP)
	assert.Equal(t, keptDeviceUA, devices[0].UserAgent)
}

func loginWithDeviceID(t *testing.T, svc *Service, client string, req *http.Request) error {
	t.Helper()
	_, err := svc.Login(context.Background(), client, &authn.Request{HTTPRequest: req})
	return err
}

func formLoginRequest(deviceID string) *http.Request {
	body := strings.NewReader(`{"user":"placeholder-user","password":"placeholder-password"}`)
	req := httptest.NewRequest(http.MethodPost, "/login", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(anonDeviceHeader, deviceID)
	req.Header.Set("X-Forwarded-For", keptDeviceIP)
	req.Header.Set("User-Agent", keptDeviceUA)
	return req
}

// scriptedPasswordClient is the password checker behind the real form client.
// The first call fails so a rejected login is shown not to delete a device.
type scriptedPasswordClient struct {
	calls    int
	failCall int
	identity *authn.Identity
}

func (s *scriptedPasswordClient) AuthenticatePassword(ctx context.Context, r *authn.Request, username, password string) (*authn.Identity, error) {
	s.calls++
	if s.failCall == s.calls {
		return nil, errors.New("invalid credentials")
	}
	copied := *s.identity
	return &copied, nil
}

// headerPreservingLoginClient stands in for an OAuth client after the token
// exchange. It returns a user identity and does not read or remove
// X-Grafana-Device-Id. OAuthLogin passes the original request into Login, and
// the OAuth client does not strip that header before the post-login hook.
type headerPreservingLoginClient struct {
	name     string
	identity *authn.Identity
}

func (c headerPreservingLoginClient) Name() string { return c.name }

func (c headerPreservingLoginClient) IsEnabled(context.Context) bool { return true }

func (c headerPreservingLoginClient) Authenticate(ctx context.Context, r *authn.Request) (*authn.Identity, error) {
	if r == nil || r.HTTPRequest == nil || r.HTTPRequest.Header.Get(anonDeviceHeader) == "" {
		return nil, errors.New("login request is missing a device id header")
	}
	copied := *c.identity
	return &copied, nil
}
