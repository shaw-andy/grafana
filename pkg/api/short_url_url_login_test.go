package api

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/shorturl/pkg/apis/shorturl/v1beta1"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/auth/jwt"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/setting"
)

// TestShortLinkRedirectDoesNotAcceptURLLogin follows a short link whose stored
// path is a dashboard address that still carries the page login query.
// The redirect must not be accepted as that login. Other query parameters that
// identify the dashboard view must still be present.
func TestShortLinkRedirectDoesNotAcceptURLLogin(t *testing.T) {
	t.Parallel()

	const appURL = "http://localhost:3000/"
	const subject = "placeholder-subject"
	token := signPlaceholderToken(t)

	query := url.Values{}
	query.Set("orgId", "1")
	query.Set("from", "1577836800000")
	query.Set("to", "1577840400000")
	query.Set("auth_token", token)
	// The goto subresource returns the configured app URL joined with the stored path.
	storedPath := "d/abc/logs?" + query.Encode()
	gotoURL := "http://localhost:3000/" + storedPath

	cfg := setting.NewCfg()
	cfg.AppURL = appURL
	handler := &shortURLK8sHandler{
		gvr:        v1beta1.ShortURLKind().GroupVersionResource(),
		namespacer: request.GetNamespaceMapper(cfg),
		clientConfigProvider: &mockDirectRestConfigProvider{
			host: "http://localhost",
			transport: &mockRoundTripper{
				statusCode:   http.StatusOK,
				responseBody: mustMarshal(t, v1beta1.GetGotoResponse{Url: gotoURL}),
			},
		},
		cfg: cfg,
	}

	ctx, recorder := newTestContext(t, http.MethodGet, "/goto/abcdef1234", map[string]string{":uid": "abcdef1234"})
	handler.getKubernetesRedirectFromShortURL(ctx)

	require.Equal(t, http.StatusFound, recorder.Code)
	location := recorder.Header().Get("Location")
	parsed, err := url.Parse(location)
	require.NoError(t, err)
	require.Equal(t, "/d/abc/logs", parsed.Path)
	require.Equal(t, "1", parsed.Query().Get("orgId"))
	require.Equal(t, "1577836800000", parsed.Query().Get("from"))
	require.Equal(t, "1577840400000", parsed.Query().Get("to"))

	follow := httptest.NewRequest(http.MethodGet, location, nil)
	jwtClient := urlLoginClient(t, token, subject)
	accepted := jwtClient.Test(context.Background(), &authn.Request{
		OrgID:       1,
		HTTPRequest: follow.Clone(context.Background()),
	})
	require.False(t, accepted, "following the short link must not select URL login")

	identity, authErr := jwtClient.Authenticate(context.Background(), &authn.Request{
		OrgID:       1,
		HTTPRequest: follow,
	})
	if authErr == nil && identity != nil {
		require.NotEqual(t, subject, identity.AuthID, "following the short link must not sign in as the page login")
	}
}

func urlLoginClient(t *testing.T, token string, subject string) *clients.JWT {
	t.Helper()
	cfg := &setting.Cfg{
		JWTAuth: setting.AuthJWTSettings{
			Enabled:         true,
			URLLogin:        true,
			HeaderName:      "X-JWT-Assertion",
			EmailClaim:      "email",
			UsernameClaim:   "preferred_username",
			SkipOrgRoleSync: true,
		},
	}
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	return clients.ProvideJWT(
		&jwt.FakeJWTService{
			VerifyProvider: func(_ context.Context, got string) (map[string]any, error) {
				if got != token {
					return nil, http.ErrNoCookie
				}
				return map[string]any{
					"sub":                subject,
					"email":              "person@example.com",
					"preferred_username": "person",
				}, nil
			},
		},
		connectors.ProvideOrgRoleMapper(provider, &orgtest.FakeOrgService{}),
		cfg,
		tracing.InitializeTracerForTest(),
	)
}

func signPlaceholderToken(t *testing.T) string {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, nil)
	require.NoError(t, err)
	raw, err := josejwt.Signed(signer).Claims(josejwt.Claims{Subject: "placeholder-subject"}).Serialize()
	require.NoError(t, err)
	return raw
}
