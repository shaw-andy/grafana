package sync

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/oauthtoken/oauthtokentest"
)

func TestOAuthTokenSync_SyncOAuthTokenHook(t *testing.T) {
	type testCase struct {
		desc      string
		identity  *authn.Identity
		oauthInfo *social.OAuthInfo

		expectToken *login.UserAuth

		expectedTryRefreshErr       error
		expectTryRefreshTokenCalled bool

		expectRevokeTokenCalled bool

		expectedErr error
	}

	tests := []testCase{
		{
			desc:                        "should skip sync when identity is not a user",
			identity:                    &authn.Identity{ID: "1", Type: claims.TypeServiceAccount},
			expectTryRefreshTokenCalled: false,
		},
		{
			desc:                        "should skip sync when identity is a user but is not authenticated with session token",
			identity:                    &authn.Identity{ID: "1", Type: claims.TypeUser},
			expectTryRefreshTokenCalled: false,
		},
		{
			desc:                        "should invalidate access token and session token if token refresh fails",
			identity:                    &authn.Identity{ID: "1", Type: claims.TypeUser, SessionToken: &auth.UserToken{}, AuthenticatedBy: login.AzureADAuthModule},
			expectedTryRefreshErr:       errors.New("some err"),
			expectTryRefreshTokenCalled: true,
			expectRevokeTokenCalled:     true,
			expectToken:                 &login.UserAuth{OAuthExpiry: time.Now().Add(-10 * time.Minute)},
			expectedErr:                 authn.ErrExpiredAccessToken,
		},
		{
			desc:                        "should refresh the token successfully",
			identity:                    &authn.Identity{ID: "1", Type: claims.TypeUser, SessionToken: &auth.UserToken{}, AuthenticatedBy: login.AzureADAuthModule},
			expectTryRefreshTokenCalled: true,
			expectRevokeTokenCalled:     false,
		},
		{
			desc:                        "should not invalidate the token if the token has already been refreshed by another request (singleflight)",
			identity:                    &authn.Identity{ID: "1", Type: claims.TypeUser, SessionToken: &auth.UserToken{}, AuthenticatedBy: login.AzureADAuthModule},
			expectTryRefreshTokenCalled: true,
			expectRevokeTokenCalled:     false,
			expectToken:                 &login.UserAuth{OAuthExpiry: time.Now().Add(10 * time.Minute)},
		},
		{
			desc:                        "should not invalidate session if token refresh fails with no refresh token",
			identity:                    &authn.Identity{ID: "1", Type: claims.TypeUser, SessionToken: &auth.UserToken{}, AuthenticatedBy: login.AzureADAuthModule},
			expectedTryRefreshErr:       oauthtoken.ErrNoRefreshTokenFound,
			expectTryRefreshTokenCalled: true,
			expectRevokeTokenCalled:     true,
			expectedErr:                 oauthtoken.ErrNoRefreshTokenFound,
		},

		// TODO: address coverage of oauthtoken sync
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			var (
				tryRefreshCalled  bool
				revokeTokenCalled bool
			)

			service := &oauthtokentest.MockOauthTokenService{
				TryTokenRefreshFunc: func(ctx context.Context, usr identity.Requester, _ *oauthtoken.TokenRefreshMetadata) (*oauth2.Token, error) {
					tryRefreshCalled = true
					return nil, tt.expectedTryRefreshErr
				},
			}

			sessionService := &authtest.FakeUserAuthTokenService{
				RevokeTokenProvider: func(ctx context.Context, token *auth.UserToken, soft bool) error {
					revokeTokenCalled = true
					return nil
				},
			}

			if tt.oauthInfo == nil {
				tt.oauthInfo = &social.OAuthInfo{
					UseRefreshToken: true,
				}
			}

			socialService := &socialtest.FakeSocialService{
				ExpectedAuthInfoProvider: tt.oauthInfo,
			}

			sync := &OAuthTokenSync{
				log:               log.NewNopLogger(),
				service:           service,
				sessionService:    sessionService,
				socialService:     socialService,
				singleflightGroup: new(singleflight.Group),
				tracer:            tracing.InitializeTracerForTest(),
				cache:             localcache.New(maxOAuthTokenCacheTTL, 15*time.Minute),
				features:          featuremgmt.WithFeatures(),
			}

			ctx := context.Background()
			reqCtx := context.WithValue(ctx, ctxkey.Key{}, &contextmodel.ReqContext{UserToken: nil})

			err := sync.SyncOauthTokenHook(reqCtx, tt.identity, nil)
			assert.ErrorIs(t, err, tt.expectedErr)
			assert.Equal(t, tt.expectTryRefreshTokenCalled, tryRefreshCalled)
			assert.Equal(t, tt.expectRevokeTokenCalled, revokeTokenCalled)
		})
	}
}

func TestOAuthTokenSync_SyncOAuthTokenHook_TokenLifetimeCaching(t *testing.T) {
	longLived := time.Now().Add(time.Hour)
	insideSkew := time.Now().Add(time.Second)

	newToken := func(expiry time.Time, idTokenPayload string) *oauth2.Token {
		token := &oauth2.Token{AccessToken: "access-token", RefreshToken: "refresh-token", TokenType: "Bearer", Expiry: expiry}
		if idTokenPayload != "" {
			token = token.WithExtra(map[string]any{"id_token": unsignedIDToken(t, idTokenPayload)})
		}
		return token
	}

	tests := []struct {
		desc        string
		token       *oauth2.Token
		expectCache bool
	}{
		{
			desc:        "should cache the check when access and id tokens are long-lived",
			token:       newToken(longLived, fmt.Sprintf(`{"sub":"user","exp":%d}`, longLived.Unix())),
			expectCache: true,
		},
		{
			desc:  "should not cache the check when the id token has no exp claim",
			token: newToken(longLived, `{"sub":"user","iat":1600000000}`),
		},
		{
			desc:  "should not cache the check when the id token expires inside the skew",
			token: newToken(longLived, fmt.Sprintf(`{"sub":"user","exp":%d}`, insideSkew.Unix())),
		},
		{
			desc:  "should not cache the check when the access token expires inside the skew",
			token: newToken(insideSkew, ""),
		},
		{
			desc:  "should not cache the check when the access token expires inside the skew and the id token is long-lived",
			token: newToken(insideSkew, fmt.Sprintf(`{"sub":"user","exp":%d}`, longLived.Unix())),
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			var refreshCalls, revokeCalls int
			var refreshErr error

			service := &oauthtokentest.MockOauthTokenService{
				TryTokenRefreshFunc: func(ctx context.Context, usr identity.Requester, _ *oauthtoken.TokenRefreshMetadata) (*oauth2.Token, error) {
					refreshCalls++
					if refreshErr != nil {
						return nil, refreshErr
					}
					return tt.token, nil
				},
			}
			sessionService := &authtest.FakeUserAuthTokenService{
				RevokeTokenProvider: func(ctx context.Context, token *auth.UserToken, soft bool) error {
					revokeCalls++
					return nil
				},
			}

			sync := &OAuthTokenSync{
				log:               log.NewNopLogger(),
				service:           service,
				sessionService:    sessionService,
				socialService:     &socialtest.FakeSocialService{ExpectedAuthInfoProvider: &social.OAuthInfo{UseRefreshToken: true}},
				singleflightGroup: new(singleflight.Group),
				tracer:            tracing.InitializeTracerForTest(),
				cache:             localcache.New(maxOAuthTokenCacheTTL, 15*time.Minute),
				features:          featuremgmt.WithFeatures(),
			}

			ident := &authn.Identity{
				ID:              "1",
				Type:            claims.TypeUser,
				AuthenticatedBy: login.GoogleAuthModule,
				SessionToken:    &auth.UserToken{Id: 42, ExternalSessionId: 7},
			}

			ctx := context.Background()
			require.NoError(t, sync.SyncOauthTokenHook(ctx, ident, nil))
			require.Equal(t, 1, refreshCalls)

			// The provider now rejects the refresh token.
			refreshErr = errors.New("refresh token rejected")
			err := sync.SyncOauthTokenHook(ctx, ident, nil)

			if tt.expectCache {
				require.NoError(t, err)
				assert.Equal(t, 1, refreshCalls)
				assert.Zero(t, revokeCalls)
				return
			}

			require.ErrorIs(t, err, authn.ErrExpiredAccessToken)
			assert.Equal(t, 2, refreshCalls)
			assert.Equal(t, 1, revokeCalls)
		})
	}
}

func TestGetOAuthTokenCacheTTL(t *testing.T) {
	now := time.Now()

	tests := []struct {
		desc   string
		token  *oauth2.Token
		assert func(t *testing.T, ttl time.Duration)
	}{
		{
			desc:   "nil token uses the max ttl",
			token:  nil,
			assert: func(t *testing.T, ttl time.Duration) { assert.Equal(t, maxOAuthTokenCacheTTL, ttl) },
		},
		{
			desc:   "long-lived access token is capped at the max ttl",
			token:  &oauth2.Token{AccessToken: "access-token", Expiry: now.Add(time.Hour)},
			assert: func(t *testing.T, ttl time.Duration) { assert.Equal(t, maxOAuthTokenCacheTTL, ttl) },
		},
		{
			desc:  "short-lived access token limits the ttl",
			token: &oauth2.Token{AccessToken: "access-token", Expiry: now.Add(time.Minute)},
			assert: func(t *testing.T, ttl time.Duration) {
				assert.Positive(t, ttl)
				assert.LessOrEqual(t, ttl, time.Minute-oauthtoken.ExpiryDelta)
			},
		},
		{
			desc:   "access token inside the skew is not cached",
			token:  &oauth2.Token{AccessToken: "access-token", Expiry: now.Add(time.Second)},
			assert: func(t *testing.T, ttl time.Duration) { assert.Zero(t, ttl) },
		},
		{
			desc:   "expired access token is not cached",
			token:  &oauth2.Token{AccessToken: "access-token", Expiry: now.Add(-time.Hour)},
			assert: func(t *testing.T, ttl time.Duration) { assert.Zero(t, ttl) },
		},
		{
			desc: "id token without exp is not cached",
			token: (&oauth2.Token{AccessToken: "access-token", Expiry: now.Add(time.Hour)}).
				WithExtra(map[string]any{"id_token": unsignedIDToken(t, `{"sub":"user"}`)}),
			assert: func(t *testing.T, ttl time.Duration) { assert.Zero(t, ttl) },
		},
		{
			desc: "id token inside the skew is not cached",
			token: (&oauth2.Token{AccessToken: "access-token", Expiry: now.Add(time.Hour)}).
				WithExtra(map[string]any{"id_token": unsignedIDToken(t, fmt.Sprintf(`{"sub":"user","exp":%d}`, now.Add(time.Second).Unix()))}),
			assert: func(t *testing.T, ttl time.Duration) { assert.Zero(t, ttl) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			tt.assert(t, getOAuthTokenCacheTTL(tt.token))
		})
	}
}

func unsignedIDToken(t *testing.T, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	// The signature is not verified when reading the exp claim.
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(payload)) + "." + enc([]byte("signature"))
}
