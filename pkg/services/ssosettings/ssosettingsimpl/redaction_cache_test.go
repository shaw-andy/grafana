package ssosettingsimpl

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-azure-sdk-go/v2/azsettings"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsso"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	ssoapi "github.com/grafana/grafana/pkg/services/ssosettings/api"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// defaultAzureForwardPlugins is the default [azure] forward_settings_to_plugins list.
var defaultAzureForwardPlugins = []string{
	"grafana-azure-monitor-datasource",
	"prometheus",
	"grafana-azure-data-explorer-datasource",
	"mssql",
	"grafana-azureprometheus-datasource",
	"grafana-databricks-datasource",
}

// clientSecretPlaceholder is an obvious stand-in for the Azure AD client secret.
const clientSecretPlaceholder = "placeholder-client-secret"

func TestListWithRedactedSecretsKeepsCachedAzureClientSecret(t *testing.T) {
	t.Parallel()

	t.Run("system settings", func(t *testing.T) {
		t.Parallel()
		env := setupAzureADSystemSecret(t)
		assertRedactedListLeavesCacheAndPlugins(t, env)
	})

	t.Run("database settings", func(t *testing.T) {
		t.Parallel()
		env := setupAzureADDatabaseSecret(t)
		assertRedactedListLeavesCacheAndPlugins(t, env)
	})
}

func TestGetForProviderWithRedactedSecretsDoesNotReplaceCachedSecret(t *testing.T) {
	t.Parallel()

	env := setupAzureADSystemSecret(t)
	ctx := t.Context()

	_, err := env.service.List(ctx)
	require.NoError(t, err)
	requireCachedClientSecret(t, env, clientSecretPlaceholder)

	redacted, err := env.service.GetForProviderWithRedactedSecrets(ctx, social.AzureADProviderName)
	require.NoError(t, err)
	require.Equal(t, setting.RedactedPassword, redacted.Settings["client_secret"])
	requireCachedClientSecret(t, env, clientSecretPlaceholder)
}

func TestSSOSettingsListReaderKeepsCachedSecretOutOfPluginRequests(t *testing.T) {
	t.Parallel()

	t.Run("settings reader", func(t *testing.T) {
		t.Parallel()
		env := setupAzureADSystemSecret(t)
		body := getSSOSettings(t, env, accesscontrol.ActionSettingsRead, accesscontrol.ScopeSettingsAll, http.StatusOK)

		var listed []*models.SSOSettings
		require.NoError(t, json.Unmarshal(body, &listed))
		secret, ok := providerSecret(listed, social.AzureADProviderName)
		require.True(t, ok)
		require.Equal(t, setting.RedactedPassword, secret)
		require.NotContains(t, string(body), clientSecretPlaceholder)

		assertPluginsReceiveClientSecret(t, env, clientSecretPlaceholder)
		requireCachedClientSecret(t, env, clientSecretPlaceholder)
	})

	t.Run("read scope that does not cover azuread", func(t *testing.T) {
		t.Parallel()
		env := setupAzureADSystemSecret(t)
		body := getSSOSettings(t, env, accesscontrol.ActionSettingsRead, accesscontrol.ScopeSettingsSMTP, http.StatusOK)

		var listed []*models.SSOSettings
		require.NoError(t, json.Unmarshal(body, &listed))
		_, ok := providerSecret(listed, social.AzureADProviderName)
		require.False(t, ok, "a caller who cannot read Azure AD settings still reaches list redaction")

		assertPluginsReceiveClientSecret(t, env, clientSecretPlaceholder)
		requireCachedClientSecret(t, env, clientSecretPlaceholder)
	})
}

func TestSSOSettingsListWithoutReadPermissionDoesNotRedactCache(t *testing.T) {
	t.Parallel()

	env := setupAzureADSystemSecret(t)
	ctx := t.Context()
	_, err := env.service.List(ctx)
	require.NoError(t, err)

	getSSOSettings(t, env, "datasources:read", "datasources:*", http.StatusForbidden)
	requireCachedClientSecret(t, env, clientSecretPlaceholder)
}

func assertRedactedListLeavesCacheAndPlugins(t *testing.T, env testEnv) {
	t.Helper()
	ctx := t.Context()

	listed, err := env.service.ListWithRedactedSecrets(ctx)
	require.NoError(t, err)
	secret, ok := providerSecret(listed, social.AzureADProviderName)
	require.True(t, ok)
	require.Equal(t, setting.RedactedPassword, secret)

	assertPluginsReceiveClientSecret(t, env, clientSecretPlaceholder)
	requireCachedClientSecret(t, env, clientSecretPlaceholder)
}

func requireCachedClientSecret(t *testing.T, env testEnv, want string) {
	t.Helper()
	cached, err := env.service.GetForProviderFromCache(t.Context(), social.AzureADProviderName)
	require.NoError(t, err)
	require.NotNil(t, cached)
	require.Equal(t, want, cached.Settings["client_secret"])
}

func assertPluginsReceiveClientSecret(t *testing.T, env testEnv, want string) {
	t.Helper()
	ctx := t.Context()
	provider := pluginsso.ProvideDefaultSettingsProvider(env.service)
	cfg := &pluginconfig.PluginInstanceCfg{
		Features: featuremgmt.WithFeatures(),
		Azure: &azsettings.AzureSettings{
			UserIdentityEnabled: true,
			UserIdentityTokenEndpoint: &azsettings.TokenEndpointSettings{
				TokenUrl: "https://example.invalid/token",
				ClientId: "client-id",
			},
			ForwardSettingsPlugins: append([]string{}, defaultAzureForwardPlugins...),
		},
	}
	requests := pluginconfig.NewRequestConfigProvider(cfg, provider)
	base := plugincontext.ProvideBaseService(env.cfg, requests)

	for _, pluginID := range defaultAzureForwardPlugins {
		t.Run(pluginID, func(t *testing.T) {
			pluginCtx := base.GetBasePluginContext(ctx, pluginstore.Plugin{
				JSONData: plugins.JSONData{ID: pluginID},
			}, nil)
			require.Equal(t, want, pluginCtx.GrafanaConfig.Get(azsettings.UserIdentityClientSecret))
			require.Equal(t, "true", pluginCtx.GrafanaConfig.Get(azsettings.UserIdentityEnabled))
		})
	}

	t.Run("plugin outside the forward list", func(t *testing.T) {
		outside := requests.PluginRequestConfig(ctx, "grafana-testdata-datasource", nil)
		_, forwarded := outside[azsettings.UserIdentityClientSecret]
		require.False(t, forwarded)
	})

	t.Run("plugin process environment", func(t *testing.T) {
		envVars := pluginconfig.NewEnvVarsProvider(cfg, nil, provider, nil).PluginEnvVars(ctx, &plugins.Plugin{
			JSONData: plugins.JSONData{ID: "grafana-azure-monitor-datasource"},
		})
		require.Contains(t, envVars, fmt.Sprintf("%s=%s", azsettings.UserIdentityClientSecret, want))
	})
}

func setupAzureADSystemSecret(t *testing.T) testEnv {
	t.Helper()
	env := setupTestEnv(t, false, false, false)
	env.store.ExpectedSSOSettings = []*models.SSOSettings{}
	env.fallbackStrategy.ExpectedIsMatch = true
	env.fallbackStrategy.ExpectedConfigs = map[string]map[string]any{
		social.AzureADProviderName: {
			"enabled":       true,
			"client_id":     "client-id",
			"client_secret": clientSecretPlaceholder,
			"token_url":     "https://example.invalid/token",
		},
	}
	return env
}

func setupAzureADDatabaseSecret(t *testing.T) testEnv {
	t.Helper()
	env := setupTestEnv(t, false, false, false)
	env.store.ExpectedSSOSettings = []*models.SSOSettings{
		{
			Provider: social.AzureADProviderName,
			Source:   models.DB,
			Settings: map[string]any{
				"enabled":       true,
				"client_id":     "client-id",
				"client_secret": base64.RawStdEncoding.EncodeToString([]byte("stored-secret-field")),
				"token_url":     "https://example.invalid/token",
			},
		},
	}
	env.fallbackStrategy.ExpectedIsMatch = true
	env.fallbackStrategy.ExpectedConfigs = map[string]map[string]any{
		social.AzureADProviderName: {
			"enabled":   true,
			"client_id": "client-id",
			"token_url": "https://example.invalid/token",
		},
	}
	env.secrets.On("Decrypt", mock.Anything, []byte("stored-secret-field"), mock.Anything).
		Return([]byte(clientSecretPlaceholder), nil).Once()
	return env
}

func providerSecret(settings []*models.SSOSettings, provider string) (string, bool) {
	for _, item := range settings {
		if item != nil && item.Provider == provider {
			secret, _ := item.Settings["client_secret"].(string)
			return secret, true
		}
	}
	return "", false
}

func getSSOSettings(t *testing.T, env testEnv, action, scope string, wantStatus int) []byte {
	t.Helper()
	api := &ssoapi.Api{
		Log:                log.NewNopLogger(),
		RouteRegister:      routing.NewRouteRegister(),
		AccessControl:      env.ac,
		SSOSettingsService: env.service,
	}
	api.RegisterAPIEndpoints()
	server := webtest.NewServer(t, api.RouteRegister)

	req := server.NewRequest(http.MethodGet, "/api/v1/sso-settings", nil)
	webtest.RequestWithSignedInUser(req, &user.SignedInUser{
		OrgID:   1,
		OrgRole: org.RoleEditor,
		Permissions: map[int64]map[string][]string{
			1: {action: {scope}},
		},
	})
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	require.Equal(t, wantStatus, res.StatusCode)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return body
}
