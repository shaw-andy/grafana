package idimpl

import (
	"context"
	"net/http"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	authnlib "github.com/grafana/authlib/authn"
	"github.com/grafana/authlib/authz"
	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/handlertest"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/services/signingkeys/signingkeystest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/proxyutil"
)

const (
	privilegedPolicyID = "privileged-policy"
	narrowPolicyID     = "narrow-policy"
)

func accessPolicyIdentity(id string, permissions []string) *authn.Identity {
	return &authn.Identity{
		ID:    id,
		UID:   id,
		Name:  id,
		Type:  claims.TypeAccessPolicy,
		OrgID: 1,
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Claims: jwt.Claims{Subject: claims.NewTypeID(claims.TypeAccessPolicy, id)},
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "default",
				Permissions: permissions,
			},
		},
		AuthenticatedBy: "extendedjwt",
		AuthID:          claims.NewTypeID(claims.TypeAccessPolicy, id),
		Namespace:       "default",
		ClientParams: authn.ClientParams{
			SyncPermissions: true,
			FetchSyncedUser: false,
		},
	}
}

func tokenSubject(t *testing.T, token string) string {
	t.Helper()
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)
	extracted := authnlib.Claims[authnlib.IDTokenClaims]{}
	require.NoError(t, parsed.UnsafeClaimsWithoutVerification(&extracted))
	return extracted.Subject
}

func TestAccessPolicyIdentityTokenCache(t *testing.T) {
	signer, err := ProvideLocalSigner(&signingkeystest.FakeSigningKeysService{
		ExpectedKeyID:  "test-key",
		ExpectedSigner: testKey,
	})
	require.NoError(t, err)
	s := ProvideService(
		setting.NewCfg(), signer, remotecache.NewFakeCacheStorage(),
		&authntest.FakeService{}, nil, tracing.InitializeTracerForTest(),
	)

	privileged := accessPolicyIdentity(privilegedPolicyID, []string{"dashboards.grafana.app/dashboards:*"})
	narrow := accessPolicyIdentity(narrowPolicyID, []string{"dashboards.grafana.app/dashboards:get"})

	require.NoError(t, s.SyncIDToken(context.Background(), privileged, &authn.Request{}))
	require.NoError(t, s.SyncIDToken(context.Background(), narrow, &authn.Request{}))

	privilegedSubject := claims.NewTypeID(claims.TypeAccessPolicy, privilegedPolicyID)
	narrowSubject := claims.NewTypeID(claims.TypeAccessPolicy, narrowPolicyID)

	t.Run("request identity stays the caller", func(t *testing.T) {
		require.Equal(t, privilegedSubject, privileged.GetSubject())
		require.Equal(t, narrowSubject, narrow.GetSubject())
		require.Equal(t, []string{"dashboards.grafana.app/dashboards:get"}, narrow.GetTokenPermissions())
		require.NotEqual(t, privileged.GetTokenPermissions(), narrow.GetTokenPermissions())
	})

	t.Run("signed token subject is the caller", func(t *testing.T) {
		require.NotEmpty(t, narrow.GetIDToken())
		require.Equal(t, narrowSubject, tokenSubject(t, narrow.GetIDToken()))
		require.Equal(t, privilegedSubject, tokenSubject(t, privileged.GetIDToken()))
		require.NotEqual(t, privileged.GetIDToken(), narrow.GetIDToken())
	})

	t.Run("authz uses the caller access token when the id token is attached", func(t *testing.T) {
		require.NotNil(t, narrow.IDTokenClaims)
		info := authnlib.NewIDTokenAuthInfo(*narrow.AccessTokenClaims, narrow.IDTokenClaims)
		deleteCheck := authz.CheckServicePermissions(info, "dashboards.grafana.app", "dashboards", "delete")
		getCheck := authz.CheckServicePermissions(info, "dashboards.grafana.app", "dashboards", "get")
		require.True(t, deleteCheck.ServiceCall)
		require.False(t, deleteCheck.Allowed)
		require.True(t, getCheck.Allowed)
		require.Equal(t, narrowSubject, info.GetSubject())
	})

	t.Run("plugin and proxy identity headers name the caller", func(t *testing.T) {
		ctx := identity.WithRequester(context.Background(), narrow)
		cdt := handlertest.NewHandlerMiddlewareTest(t, handlertest.WithMiddlewares(clientmiddleware.NewForwardIDMiddleware()))
		_, err := cdt.MiddlewareHandler.QueryData(ctx, &backend.QueryDataRequest{
			PluginContext: backend.PluginContext{DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{}},
		})
		require.NoError(t, err)
		forwarded := cdt.QueryDataReq.GetHTTPHeader("X-Grafana-Id")
		require.NotEmpty(t, forwarded)
		require.Equal(t, narrowSubject, tokenSubject(t, forwarded))

		req, err := http.NewRequest(http.MethodGet, "http://datasource.internal/api", nil)
		require.NoError(t, err)
		proxyutil.ApplyForwardIDHeader(req, narrow.SignedInUser())
		require.Equal(t, narrowSubject, tokenSubject(t, req.Header.Get(proxyutil.IDHeaderName)))
	})

	t.Run("distinct users do not share a token", func(t *testing.T) {
		first := &authn.Identity{ID: "1", Type: claims.TypeUser, OrgID: 1}
		second := &authn.Identity{ID: "2", Type: claims.TypeUser, OrgID: 1}
		require.NoError(t, s.SyncIDToken(context.Background(), first, &authn.Request{}))
		require.NoError(t, s.SyncIDToken(context.Background(), second, &authn.Request{}))
		require.NotEqual(t, first.GetIDToken(), second.GetIDToken())
		require.Equal(t, claims.NewTypeID(claims.TypeUser, "1"), tokenSubject(t, first.GetIDToken()))
		require.Equal(t, claims.NewTypeID(claims.TypeUser, "2"), tokenSubject(t, second.GetIDToken()))
	})
}
