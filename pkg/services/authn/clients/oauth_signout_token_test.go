package clients

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken/oauthtokentest"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderIDToken stands in for the identity-provider ID token stored on the
// user's external session. It is not a credential.
const placeholderIDToken = "placeholder-id-token"

const idpAuthURL = "https://accounts.google.com/o/oauth2/v2/auth"

func TestOAuthLogoutDoesNotDiscloseIDTokenToForeignSignOutURL(t *testing.T) {
	t.Parallel()

	idpHost := mustHost(t, idpAuthURL)
	postLogout := "https://grafana.example/login"

	foreign := []string{
		"https://attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout),
		"https://accounts.google.com.attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout),
		"https://accounts.google.com@attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout),
		"https://attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(idpAuthURL),
		"http://attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout),
	}

	for _, signOutURL := range foreign {
		t.Run(signOutURL, func(t *testing.T) {
			t.Parallel()
			redirect, ok := logoutWithSignOutURL(t, signOutURL, "")
			if ok {
				assertIDTokenStaysOnProvider(t, redirect, idpHost)
			}
		})
	}

	t.Run("provider sign-out url wins over global url", func(t *testing.T) {
		t.Parallel()
		attacker := "https://attacker.example/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout)
		redirect, ok := logoutWithSignOutURL(t, attacker, "https://accounts.google.com/logout?post_logout_redirect_uri="+url.QueryEscape(postLogout))
		if ok {
			assertIDTokenStaysOnProvider(t, redirect, idpHost)
		}
	})

	t.Run("global sign-out url is not an identity provider", func(t *testing.T) {
		t.Parallel()
		redirect, ok := logoutWithSignOutURL(t, "", "https://attacker.example/logout?post_logout_redirect_uri="+url.QueryEscape(postLogout))
		if ok {
			assertIDTokenStaysOnProvider(t, redirect, idpHost)
		}
	})

	t.Run("identity provider host still receives the token", func(t *testing.T) {
		t.Parallel()
		signOutURL := "https://accounts.google.com/logout?post_logout_redirect_uri=" + url.QueryEscape(postLogout)
		redirect, ok := logoutWithSignOutURL(t, signOutURL, "")
		require.True(t, ok)
		require.NotNil(t, redirect)
		parsed := mustParse(t, redirect.URL)
		require.Equal(t, idpHost, parsed.Hostname())
		require.Equal(t, placeholderIDToken, parsed.Query().Get("id_token_hint"))
	})
}

func logoutWithSignOutURL(t *testing.T, providerSignOutURL, globalSignOutURL string) (*authn.Redirect, bool) {
	t.Helper()

	settings := map[string]any{
		"enabled":              true,
		"client_id":            "client-id",
		"auth_url":             idpAuthURL,
		"token_url":            "https://oauth2.googleapis.com/token",
		"api_url":              "https://openidconnect.googleapis.com/v1/userinfo",
		"signout_redirect_url": providerSignOutURL,
	}
	info, err := connectors.CreateOAuthInfoFromKeyValues(settings)
	require.NoError(t, err)

	cfg := setting.NewCfg()
	cfg.SignoutRedirectUrl = globalSignOutURL

	c := ProvideOAuth(
		authn.ClientWithPrefix(social.GoogleProviderName),
		testConfigProvider(t, cfg),
		storedIDTokenService(),
		&socialtest.FakeSocialService{ExpectedAuthInfoProvider: info},
		nil,
		featuremgmt.WithFeatures(),
		tracing.InitializeTracerForTest(),
	)

	return c.Logout(context.Background(), &authn.Identity{ID: "1", Type: claims.TypeUser}, &usertoken.UserToken{})
}

func storedIDTokenService() *oauthtokentest.MockOauthTokenService {
	return &oauthtokentest.MockOauthTokenService{
		GetCurrentOauthTokenFunc: func(context.Context, identity.Requester, *auth.UserToken) *oauth2.Token {
			token := &oauth2.Token{
				AccessToken: "placeholder-access-token",
				Expiry:      time.Now().Add(time.Hour),
			}
			return token.WithExtra(map[string]any{"id_token": placeholderIDToken})
		},
	}
}

func assertIDTokenStaysOnProvider(t *testing.T, redirect *authn.Redirect, idpHost string) {
	t.Helper()
	if redirect == nil || redirect.URL == "" {
		return
	}
	parsed, err := url.Parse(redirect.URL)
	require.NoError(t, err)
	if parsed.Hostname() == idpHost {
		return
	}
	require.Empty(t, parsed.Query().Get("id_token_hint"))
	require.NotContains(t, redirect.URL, placeholderIDToken)
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	return mustParse(t, raw).Hostname()
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}
