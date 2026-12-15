package connectors

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ssoModels "github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/ssosettingstests"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// Sign-out URLs are saved by the SSO settings API for every configurable OAuth
// provider. The URL must be an https URL on the identity provider host. A
// delegated authentication-config writer is not a Grafana server admin.
func TestSignOutRedirectURLStaysOnIdentityProvider(t *testing.T) {
	t.Parallel()

	requester := &user.SignedInUser{IsGrafanaAdmin: false}
	postLogout := "https://grafana.example/login"

	cfg := setting.NewCfg()
	cfg.GrafanaComURL = "https://grafana.example"
	features := featuremgmt.WithFeatures()
	sso := ssosettingstests.NewFakeService()

	providers := []struct {
		name    string
		idpHost string
		old     map[string]any
		base    map[string]any
		check   func(t *testing.T, settings, old ssoModels.SSOSettings) error
	}{
		{
			name:    social.GoogleProviderName,
			idpHost: "accounts.google.com",
			old: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://accounts.google.com/o/oauth2/v2/auth",
				"token_url": "https://oauth2.googleapis.com/token",
				"api_url":   "https://openidconnect.googleapis.com/v1/userinfo",
			},
			base: map[string]any{
				"client_id": "client-id",
				"auth_url":  "",
				"token_url": "",
				"api_url":   "",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewGoogleProvider(t, &social.OAuthInfo{}, &setting.Cfg{}, nil, sso, features, nil)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
		{
			name:    social.GitHubProviderName,
			idpHost: "github.com",
			old: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://github.com/login/oauth/authorize",
				"token_url": "https://github.com/login/oauth/access_token",
				"api_url":   "https://api.github.com/user",
			},
			base: map[string]any{
				"client_id": "client-id",
				"auth_url":  "",
				"token_url": "",
				"api_url":   "",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewGitHubProvider(t, &social.OAuthInfo{}, &setting.Cfg{}, nil, sso, features)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
		{
			name:    social.GitlabProviderName,
			idpHost: "gitlab.com",
			old: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://gitlab.com/oauth/authorize",
				"token_url": "https://gitlab.com/oauth/token",
				"api_url":   "https://gitlab.com/api/v4",
			},
			base: map[string]any{
				"client_id": "client-id",
				"auth_url":  "",
				"token_url": "",
				"api_url":   "",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewGitLabProvider(t, &social.OAuthInfo{}, &setting.Cfg{}, nil, sso, features, nil)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
		{
			name:    social.GenericOAuthProviderName,
			idpHost: "idp.example",
			old: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://idp.example/authorize",
				"token_url": "https://idp.example/token",
			},
			base: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://idp.example/authorize",
				"token_url": "https://idp.example/token",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewGenericOAuthProvider(t, &social.OAuthInfo{}, &setting.Cfg{}, nil, sso, features, nil)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
		{
			name:    social.OktaProviderName,
			idpHost: "idp.example",
			old: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://idp.example/oauth2/v1/authorize",
				"token_url": "https://idp.example/oauth2/v1/token",
				"api_url":   "https://idp.example/oauth2/v1/userinfo",
			},
			base: map[string]any{
				"client_id": "client-id",
				"auth_url":  "https://idp.example/oauth2/v1/authorize",
				"token_url": "https://idp.example/oauth2/v1/token",
				"api_url":   "https://idp.example/oauth2/v1/userinfo",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewOktaProvider(t, &social.OAuthInfo{}, &setting.Cfg{}, nil, sso, features, nil)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
		{
			name:    social.AzureADProviderName,
			idpHost: "login.microsoftonline.com",
			old: map[string]any{
				"client_id":             "client-id",
				"client_authentication": social.None,
				"auth_url":              "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
				"token_url":             "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
				"api_url":               "",
			},
			base: map[string]any{
				"client_id":             "client-id",
				"client_authentication": social.None,
				"auth_url":              "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
				"token_url":             "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
				"api_url":               "",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewAzureADProvider(t, &social.OAuthInfo{}, &setting.Cfg{}, nil, sso, features, nil)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
		{
			name:    social.GrafanaComProviderName,
			idpHost: "grafana.example",
			old: map[string]any{
				"client_id": "client-id",
				"auth_url":  "",
				"token_url": "",
				"teams_url": "",
			},
			base: map[string]any{
				"client_id": "client-id",
				"auth_url":  "",
				"token_url": "",
				"teams_url": "",
			},
			check: func(t *testing.T, settings, old ssoModels.SSOSettings) error {
				t.Helper()
				provider := mustNewGrafanaComProvider(t, &social.OAuthInfo{}, cfg, nil, sso, features)
				return provider.Validate(context.Background(), settings, old, requester)
			},
		},
	}

	for _, provider := range providers {
		t.Run(provider.name, func(t *testing.T) {
			t.Parallel()
			old := ssoModels.SSOSettings{Provider: provider.name, Settings: provider.old}

			t.Run("rejects foreign host", func(t *testing.T) {
				t.Parallel()
				settings := withSignOut(provider.base, "https://attacker.example/logout?post_logout_redirect_uri="+postLogout)
				require.Error(t, provider.check(t, settings, old))
			})

			t.Run("rejects lookalike host", func(t *testing.T) {
				t.Parallel()
				settings := withSignOut(provider.base, "https://"+provider.idpHost+".attacker.example/logout?post_logout_redirect_uri="+postLogout)
				require.Error(t, provider.check(t, settings, old))
			})

			t.Run("rejects userinfo host confusion", func(t *testing.T) {
				t.Parallel()
				settings := withSignOut(provider.base, "https://"+provider.idpHost+"@attacker.example/logout?post_logout_redirect_uri="+postLogout)
				require.Error(t, provider.check(t, settings, old))
			})

			t.Run("rejects non-https provider host", func(t *testing.T) {
				t.Parallel()
				settings := withSignOut(provider.base, "http://"+provider.idpHost+"/logout?post_logout_redirect_uri="+postLogout)
				require.Error(t, provider.check(t, settings, old))
			})

			t.Run("accepts https provider host", func(t *testing.T) {
				t.Parallel()
				settings := withSignOut(provider.base, "https://"+provider.idpHost+"/logout?post_logout_redirect_uri="+postLogout)
				require.NoError(t, provider.check(t, settings, old))
			})

			t.Run("accepts empty sign-out url", func(t *testing.T) {
				t.Parallel()
				settings := withSignOut(provider.base, "")
				require.NoError(t, provider.check(t, settings, old))
			})
		})
	}
}

func withSignOut(base map[string]any, signOutURL string) ssoModels.SSOSettings {
	settings := make(map[string]any, len(base)+1)
	for key, value := range base {
		settings[key] = value
	}
	settings["signout_redirect_url"] = signOutURL
	return ssoModels.SSOSettings{Settings: settings}
}
