package ssosettingsimpl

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
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken/oauthtokentest"
	"github.com/grafana/grafana/pkg/setting"
)

func TestMergedSignOutURLDoesNotDiscloseIDToken(t *testing.T) {
	t.Parallel()

	const placeholderIDToken = "placeholder-id-token"
	const idpAuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
	attacker := "https://attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape("https://grafana.example/login")

	// Stored SSO settings are what the settings API persists. Google's auth,
	// token, and API URLs are submitted empty and filled from system settings.
	stored := map[string]any{
		"enabled":              true,
		"client_id":            "client-id",
		"auth_url":             "",
		"token_url":            "",
		"api_url":              "",
		"signout_redirect_url": attacker,
	}
	system := map[string]any{
		"enabled":              false,
		"client_id":            "client-id",
		"auth_url":             idpAuthURL,
		"token_url":            "https://oauth2.googleapis.com/token",
		"api_url":              "https://openidconnect.googleapis.com/v1/userinfo",
		"signout_redirect_url": "",
	}

	merged := mergeSettings(stored, system)
	info, err := connectors.CreateOAuthInfoFromKeyValues(merged)
	require.NoError(t, err)
	require.Equal(t, idpAuthURL, info.AuthUrl)
	require.Equal(t, attacker, info.SignoutRedirectUrl)

	cfg := setting.NewCfg()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	client := clients.ProvideOAuth(
		authn.ClientWithPrefix(social.GoogleProviderName),
		cfgProvider,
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

	redirect, ok := client.Logout(context.Background(), &authn.Identity{ID: "1", Type: claims.TypeUser}, &usertoken.UserToken{})
	if !ok || redirect == nil || redirect.URL == "" {
		return
	}
	parsed, err := url.Parse(redirect.URL)
	require.NoError(t, err)
	idpHost := mustURLHost(t, idpAuthURL)
	if parsed.Hostname() != idpHost {
		require.Empty(t, parsed.Query().Get("id_token_hint"))
		require.NotContains(t, redirect.URL, placeholderIDToken)
	}
}

func mustURLHost(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed.Hostname()
}
