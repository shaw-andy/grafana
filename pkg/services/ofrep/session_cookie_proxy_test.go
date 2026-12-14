package ofrep

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// sessionUserID is the user the placeholder session token belongs to.
const sessionUserID int64 = 4242

// placeholderSessionToken is an obvious stand-in for a login session token.
// It is not a real credential.
const placeholderSessionToken = "placeholder+session"

// TestFeatureFlagProxyDoesNotForwardReplayableSessionCookie checks that a
// signed-in evaluation request does not give the configured feature-flag
// server a cookie the session client will accept as that user.
//
// The OpenFeature web client posts to this server on the same origin, so the
// browser attaches the login cookie. Both evaluation handlers proxy that
// request when the provider is remote.
func TestFeatureFlagProxyDoesNotForwardReplayableSessionCookie(t *testing.T) {
	loginCookieName := "tenant_session"
	cfg := setting.NewCfg()
	cfg.LoginCookieName = loginCookieName
	cfg.TokenRotationIntervalMinutes = 10

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	tokens := authtest.NewFakeUserAuthTokenService()
	tokens.LookupTokenProvider = func(_ context.Context, unhashedToken string) (*auth.UserToken, error) {
		if unhashedToken != placeholderSessionToken {
			return nil, auth.ErrUserTokenNotFound
		}
		return &auth.UserToken{
			UserId:        sessionUserID,
			AuthTokenSeen: true,
			RotatedAt:     time.Now().Unix(),
		}, nil
	}
	sessionClient := clients.ProvideSession(
		cfgProvider,
		tokens,
		&authinfotest.FakeService{ExpectedError: user.ErrUserNotFound},
		tracing.InitializeTracerForTest(),
	)

	sessionCookie := loginCookieName + "=" + url.QueryEscape(placeholderSessionToken)
	direct := httptest.NewRequest(http.MethodGet, "http://grafana.example/", nil)
	direct.Header.Set("Cookie", sessionCookie)
	requireSessionAuthenticates(t, sessionClient, direct)

	cases := []struct {
		name         string
		providerType setting.OpenFeatureProviderType
		bulk         bool
		bypass       bool
	}{
		{name: "ofrep bulk evaluation", providerType: setting.OFREPProviderType, bulk: true},
		{name: "ofrep single flag evaluation", providerType: setting.OFREPProviderType, bulk: false},
		{name: "features-service bulk evaluation", providerType: setting.FeaturesServiceProviderType, bulk: true},
		{name: "features-service single flag evaluation", providerType: setting.FeaturesServiceProviderType, bulk: false},
		{name: "legacy override bypass bulk evaluation", providerType: setting.FeaturesServiceProviderType, bulk: true, bypass: true},
		{name: "legacy override bypass single flag evaluation", providerType: setting.FeaturesServiceProviderType, bulk: false, bypass: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.bypass {
				setupOpenFeatureFlag(t, featuremgmt.FlagFeaturesLegacyOverrideLookupBypass, true)
			}

			var mu sync.Mutex
			type hop struct {
				name   string
				cookie string
				hits   int
			}
			hops := map[string]*hop{}
			newUpstream := func(name string) *httptest.Server {
				recorded := &hop{name: name}
				hops[name] = recorded
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					recorded.hits++
					recorded.cookie = r.Header.Get("Cookie")
					mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					if tc.bulk {
						_, _ = w.Write([]byte(`{"flags":[]}`))
						return
					}
					_, _ = w.Write([]byte(`{"key":"myflag","value":true,"reason":"STATIC"}`))
				}))
				t.Cleanup(srv.Close)
				return srv
			}

			primary := newUpstream("configured provider")
			b := newTestBuilder(t, primary.URL)
			b.providerType = tc.providerType
			if tc.bypass {
				goff := newUpstream("legacy bypass provider")
				goffURL, err := url.Parse(goff.URL)
				require.NoError(t, err)
				b.EnableLegacyOverrideLookupBypass(goffURL, nil)
			}

			namespace := "stacks-1"
			if tc.bypass {
				namespace = "*"
			}
			body := `{"context":{"namespace":"` + namespace + `"}}`
			target := "/ofrep/v1/evaluate/flags"
			if !tc.bulk {
				target += "/myflag"
			}
			req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Cookie", sessionCookie+"; other_cookie=placeholder")
			req.Header.Set("Authorization", "Bearer placeholder-auth")
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.RemoteAddr = "203.0.113.5:51515"

			ctx := types.WithAuthInfo(req.Context(), &identity.StaticRequester{
				Type:      types.TypeUser,
				UserID:    sessionUserID,
				Namespace: namespace,
			})
			ctx = contexthandler.WithAuthHTTPHeaders(ctx, cfg)
			req = req.WithContext(ctx)
			if !tc.bulk {
				req = mux.SetURLVars(req, map[string]string{"flagKey": "myflag"})
			}

			rec := httptest.NewRecorder()
			if tc.bulk {
				b.allFlagsHandler(rec, req)
			} else {
				b.oneFlagHandler(rec, req)
			}

			mu.Lock()
			defer mu.Unlock()

			var received *hop
			for _, recorded := range hops {
				if recorded.hits == 0 {
					continue
				}
				require.Nil(t, received, "evaluation was proxied to more than one upstream")
				received = recorded
			}
			require.NotNil(t, received, "evaluation handler did not proxy the request")
			if tc.bypass {
				require.Equal(t, "legacy bypass provider", received.name)
			}

			replay := httptest.NewRequest(http.MethodGet, "http://grafana.example/", nil)
			if received.cookie != "" {
				replay.Header.Set("Cookie", received.cookie)
			}
			ident, authErr := sessionClient.Authenticate(context.Background(), &authn.Request{HTTPRequest: replay})
			replayedUser, _ := int64(0), error(nil)
			if ident != nil {
				replayedUser, _ = ident.GetInternalID()
			}
			replayed := authErr == nil && ident != nil && replayedUser == sessionUserID
			require.Falsef(t, replayed, "upstream %s received a session cookie that signs in as user %d", received.name, sessionUserID)
		})
	}
}

func requireSessionAuthenticates(t *testing.T, sessionClient *clients.Session, req *http.Request) {
	t.Helper()
	ident, err := sessionClient.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	require.NoError(t, err)
	require.NotNil(t, ident)
	id, err := ident.GetInternalID()
	require.NoError(t, err)
	require.Equal(t, sessionUserID, id)
	require.Equal(t, types.TypeUser, ident.Type)
}
