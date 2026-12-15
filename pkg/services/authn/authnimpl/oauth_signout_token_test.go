package authnimpl

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken/oauthtokentest"
	"github.com/grafana/grafana/pkg/setting"
)

func TestServiceLogoutDoesNotDiscloseIDToken(t *testing.T) {
	t.Parallel()

	const idpAuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
	const placeholderIDToken = "placeholder-id-token"
	idpHost := mustParseURL(idpAuthURL).Hostname()
	postLogout := "https://grafana.example/login"
	attacker := "https://attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout)

	t.Run("foreign sign-out url", func(t *testing.T) {
		t.Parallel()
		redirect := logoutThroughService(t, attacker, placeholderIDToken)
		if redirect == nil || redirect.URL == "" {
			return
		}
		parsed, err := url.Parse(redirect.URL)
		require.NoError(t, err)
		if parsed.Hostname() != idpHost {
			require.Empty(t, parsed.Query().Get("id_token_hint"))
			require.NotContains(t, redirect.URL, placeholderIDToken)
		}
	})

	t.Run("provider host is still forwarded", func(t *testing.T) {
		t.Parallel()
		signOutURL := "https://accounts.google.com/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout)
		redirect := logoutThroughService(t, signOutURL, placeholderIDToken)
		require.NotNil(t, redirect)
		parsed, err := url.Parse(redirect.URL)
		require.NoError(t, err)
		require.Equal(t, idpHost, parsed.Hostname())
		require.Equal(t, placeholderIDToken, parsed.Query().Get("id_token_hint"))
	})
}

func logoutThroughService(t *testing.T, providerSignOutURL, placeholderIDToken string) *authn.Redirect {
	t.Helper()

	info, err := connectors.CreateOAuthInfoFromKeyValues(map[string]any{
		"enabled":              true,
		"client_id":            "client-id",
		"auth_url":             "https://accounts.google.com/o/oauth2/v2/auth",
		"token_url":            "https://oauth2.googleapis.com/token",
		"api_url":              "https://openidconnect.googleapis.com/v1/userinfo",
		"signout_redirect_url": providerSignOutURL,
	})
	require.NoError(t, err)

	cfg := setting.NewCfg()
	oauthClient := clients.ProvideOAuth(
		authn.ClientWithPrefix(social.GoogleProviderName),
		mustConfigProvider(t, cfg),
		&oauthtokentest.MockOauthTokenService{
			GetCurrentOauthTokenFunc: func(context.Context, identity.Requester, *auth.UserToken) *oauth2.Token {
				token := &oauth2.Token{
					AccessToken: "placeholder-access-token",
					Expiry:      time.Now().Add(time.Hour),
				}
				return token.WithExtra(map[string]any{"id_token": placeholderIDToken})
			},
		},
		&socialtest.FakeSocialService{ExpectedAuthInfoProvider: info},
		nil,
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)

	svc := setupTests(t, func(svc *Service) {
		svc.RegisterClient(oauthClient)
		svc.sessionService = &authtest.FakeUserAuthTokenService{
			RevokeTokenProvider: func(context.Context, *auth.UserToken, bool) error { return nil },
		}
	})

	redirect, err := svc.Logout(context.Background(), &authn.Identity{
		ID:              "1",
		Type:            claims.TypeUser,
		AuthenticatedBy: "oauth_" + social.GoogleProviderName,
	}, &auth.UserToken{})
	require.NoError(t, err)
	return redirect
}

func mustConfigProvider(t *testing.T, cfg *setting.Cfg) configprovider.ConfigProvider {
	t.Helper()
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	return provider
}
