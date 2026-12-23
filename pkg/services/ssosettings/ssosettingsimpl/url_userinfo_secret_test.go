package ssosettingsimpl

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/secrets"
	"github.com/grafana/grafana/pkg/services/ssosettings"
	ssoapi "github.com/grafana/grafana/pkg/services/ssosettings/api"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	// Obvious placeholders. These stand in for an OAuth client credential embedded in a URL.
	urlClientID      = "placeholder-client-id"
	urlClientSecret  = "placeholder-client-secret"
	urlAuthSecret    = "placeholder-auth-secret"
	urlTokenSecret   = "placeholder-token-secret"
	urlAPISecret     = "placeholder-api-secret"
	urlTeamsSecret   = "placeholder-teams-secret"
	urlSignoutSecret = "placeholder-signout-secret"
	urlJWKSecret     = "placeholder-jwk-secret"
	urlNestedSecret  = "placeholder-nested-secret"
	urlOktaAPISecret = "placeholder-okta-api-secret"
)

func urlWithUserinfo(secret string) string {
	return "https://placeholder-user:" + secret + "@idp.example/oauth"
}

func userinfoURLFields() map[string]string {
	return map[string]string{
		"auth_url":             urlWithUserinfo(urlAuthSecret),
		"token_url":            urlWithUserinfo(urlTokenSecret),
		"api_url":              urlWithUserinfo(urlAPISecret),
		"teams_url":            urlWithUserinfo(urlTeamsSecret),
		"signout_redirect_url": urlWithUserinfo(urlSignoutSecret),
		"jwk_set_url":          urlWithUserinfo(urlJWKSecret),
	}
}

func disclosedURLSecrets() []string {
	return []string{
		urlAuthSecret,
		urlTokenSecret,
		urlAPISecret,
		urlTeamsSecret,
		urlSignoutSecret,
		urlJWKSecret,
		urlNestedSecret,
		urlOktaAPISecret,
		urlClientSecret,
	}
}

// requireURLUserinfoHidden asserts that a settings reader cannot learn a credential
// carried in URL userinfo. The admin settings helper is the reference for which
// values count as disclosed; the assertion does not require a particular redaction spelling.
func requireURLUserinfoHidden(t *testing.T, body string) {
	t.Helper()

	for _, secret := range disclosedURLSecrets() {
		redacted, err := setting.RedactedURL(urlWithUserinfo(secret))
		require.NoError(t, err)
		require.NotContains(t, redacted, secret)

		require.NotContains(t, body, secret)
	}
}

func oauthEndpointSettings() map[string]any {
	settings := map[string]any{
		"client_id":         urlClientID,
		"client_secret":     urlClientSecret,
		"enabled":           true,
		"validate_id_token": true,
	}
	for field, value := range userinfoURLFields() {
		settings[field] = value
	}
	return settings
}

func storedEndpointSettings() map[string]any {
	settings := oauthEndpointSettings()
	// LDAP servers are the nested map removeSecrets scans in addition to the top-level settings.
	settings["config"] = map[string]any{
		"servers": []any{
			map[string]any{
				"host": "ldap.example",
				"url":  urlWithUserinfo(urlNestedSecret),
			},
		},
	}
	return settings
}

func oktaEndpointSettings() map[string]any {
	settings := oauthEndpointSettings()
	settings["api_url"] = urlWithUserinfo(urlOktaAPISecret)
	return settings
}

// validateOnlyReloadable runs the real provider validator and skips connector reload,
// which needs a fully built OAuth client and does not transform stored settings.
type validateOnlyReloadable struct {
	validate ssosettings.Reloadable
}

func (v validateOnlyReloadable) Validate(ctx context.Context, settings models.SSOSettings, oldSettings models.SSOSettings, requester identity.Requester) error {
	return v.validate.Validate(ctx, settings, oldSettings, requester)
}

func (v validateOnlyReloadable) Reload(context.Context, models.SSOSettings) error {
	return nil
}

func passthroughSecrets(svc interface {
	On(methodName string, arguments ...any) *mock.Call
}) {
	svc.On("Encrypt", mock.Anything, mock.Anything, mock.Anything).Return(
		func(_ context.Context, payload []byte, _ secrets.EncryptionOptions) ([]byte, error) {
			return append([]byte(nil), payload...), nil
		},
	).Maybe()
	svc.On("Decrypt", mock.Anything, mock.Anything).Return(
		func(_ context.Context, payload []byte) ([]byte, error) {
			return append([]byte(nil), payload...), nil
		},
	).Maybe()
}

type memSSOStore struct {
	mu   sync.Mutex
	rows map[string]*models.SSOSettings
}

func newMemSSOStore() *memSSOStore {
	return &memSSOStore{rows: map[string]*models.SSOSettings{}}
}

func cloneSSOSettings(in *models.SSOSettings) (*models.SSOSettings, error) {
	if in == nil {
		return nil, nil
	}
	raw, err := json.Marshal(in.Settings)
	if err != nil {
		return nil, err
	}
	var settings map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &settings); err != nil {
			return nil, err
		}
	}
	if settings == nil {
		settings = map[string]any{}
	}
	copied := *in
	copied.Settings = settings
	return &copied, nil
}

func (s *memSSOStore) Get(_ context.Context, provider string) (*models.SSOSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row, ok := s.rows[provider]
	if !ok {
		return nil, ssosettings.ErrNotFound
	}
	return cloneSSOSettings(row)
}

func (s *memSSOStore) List(_ context.Context) ([]*models.SSOSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]*models.SSOSettings, 0, len(s.rows))
	for _, row := range s.rows {
		copied, err := cloneSSOSettings(row)
		if err != nil {
			return nil, err
		}
		out = append(out, copied)
	}
	return out, nil
}

func (s *memSSOStore) Upsert(_ context.Context, settings *models.SSOSettings) error {
	copied, err := cloneSSOSettings(settings)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[settings.Provider] = copied
	return nil
}

func (s *memSSOStore) Delete(_ context.Context, provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, provider)
	return nil
}

func settingsReader() *user.SignedInUser {
	return &user.SignedInUser{
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Permissions: map[int64]map[string][]string{
			1: accesscontrol.GroupScopesByActionContext(context.Background(), accesscontrol.SettingsReaderRole.Permissions),
		},
	}
}

func settingsWriter() *user.SignedInUser {
	return &user.SignedInUser{
		OrgID:          1,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: true,
		Permissions: map[int64]map[string][]string{
			1: {
				accesscontrol.ActionSettingsWrite: {accesscontrol.ScopeSettingsAll},
			},
		},
	}
}

func newSSOServer(t *testing.T, svc ssosettings.Service, ac accesscontrol.AccessControl) *webtest.Server {
	t.Helper()

	endpoints := &ssoapi.Api{
		Log:                log.NewNopLogger(),
		RouteRegister:      routing.NewRouteRegister(),
		AccessControl:      ac,
		SSOSettingsService: svc,
	}
	endpoints.RegisterAPIEndpoints()
	return webtest.NewServer(t, endpoints.RouteRegister)
}

func doJSON(t *testing.T, server *webtest.Server, method, path string, body []byte, usr *user.SignedInUser) (int, string) {
	t.Helper()

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := server.NewRequest(method, path, reader)
	webtest.RequestWithSignedInUser(req, usr)
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, res.Body.Close())
	}()

	payload, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(payload)
}

func marshalSettings(t *testing.T, provider string, settings map[string]any) []byte {
	t.Helper()
	body, err := json.Marshal(models.SSOSettings{Provider: provider, Settings: settings})
	require.NoError(t, err)
	return body
}

func TestSSOSettingsReaderDoesNotLearnURLUserinfoSecret(t *testing.T) {
	env := setupTestEnv(t, false, false, false)
	env.fallbackStrategy.ExpectedIsMatch = true
	env.service.store = newMemSSOStore()
	passthroughSecrets(env.secrets)

	// Real OAuth validators decide whether an address with userinfo can be saved.
	env.service.RegisterReloadable(social.GenericOAuthProviderName, validateOnlyReloadable{validate: &connectors.SocialGenericOAuth{}})
	env.service.RegisterReloadable(social.OktaProviderName, validateOnlyReloadable{validate: &connectors.SocialOkta{}})

	server := newSSOServer(t, env.service, env.ac)
	writer := settingsWriter()
	reader := settingsReader()

	// A settings reader is not granted write. Sending the credential on this call would only
	// echo it in the request, so the forbidden update carries no URL userinfo.
	status, body := doJSON(t, server, http.MethodPut, "/api/v1/sso-settings/"+social.GenericOAuthProviderName, []byte(`{"settings":{"enabled":false}}`), reader)
	require.Equal(t, http.StatusForbidden, status)
	requireURLUserinfoHidden(t, body)

	accepted := 0
	for provider, settings := range map[string]map[string]any{
		social.GenericOAuthProviderName: oauthEndpointSettings(),
		social.OktaProviderName:         oktaEndpointSettings(),
	} {
		status, body := doJSON(t, server, http.MethodPut, "/api/v1/sso-settings/"+provider, marshalSettings(t, provider, settings), writer)
		switch status {
		case http.StatusNoContent:
			accepted++
		case http.StatusBadRequest:
			// Rejecting userinfo at validation closes the save step. The reads below must still be empty of it.
		default:
			t.Fatalf("PUT %s returned %d: %s", provider, status, body)
		}
	}

	status, body = doJSON(t, server, http.MethodGet, "/api/v1/sso-settings", nil, reader)
	require.Equal(t, http.StatusOK, status)
	if accepted > 0 {
		require.Contains(t, body, urlClientID)
	}
	requireURLUserinfoHidden(t, body)

	for _, provider := range []string{social.GenericOAuthProviderName, social.OktaProviderName} {
		status, body := doJSON(t, server, http.MethodGet, "/api/v1/sso-settings/"+provider, nil, reader)
		require.Equal(t, http.StatusOK, status)
		requireURLUserinfoHidden(t, body)
	}

	// List authorization is applied per provider after the settings are loaded.
	// A reader scoped to a different provider must not receive this provider's settings.
	githubReader := &user.SignedInUser{
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Permissions: map[int64]map[string][]string{
			1: {accesscontrol.ActionSettingsRead: {accesscontrol.ScopeSettingsOAuth(social.GitHubProviderName)}},
		},
	}
	status, body = doJSON(t, server, http.MethodGet, "/api/v1/sso-settings", nil, githubReader)
	require.Equal(t, http.StatusOK, status)
	require.NotContains(t, body, social.GenericOAuthProviderName)
	require.NotContains(t, body, social.OktaProviderName)
	requireURLUserinfoHidden(t, body)

	status, body = doJSON(t, server, http.MethodGet, "/api/v1/sso-settings/"+social.GenericOAuthProviderName, nil, githubReader)
	require.Equal(t, http.StatusForbidden, status)
	requireURLUserinfoHidden(t, body)
}

func TestStoredAndSystemSSOSettingsHideURLUserinfoFromReaders(t *testing.T) {
	stored := storedEndpointSettings()
	// Stored named secrets are encrypted; URL fields are not. Identity decrypt restores the named secret
	// so redaction, not the cipher, is what must hide it.
	stored["client_secret"] = base64.RawStdEncoding.EncodeToString([]byte(urlClientSecret))
	stored["api_url"] = urlWithUserinfo(urlOktaAPISecret)

	t.Run("service read of a stored provider", func(t *testing.T) {
		env := setupTestEnv(t, false, false, false)
		env.fallbackStrategy.ExpectedIsMatch = true
		store := newMemSSOStore()
		require.NoError(t, store.Upsert(context.Background(), &models.SSOSettings{
			Provider: social.GenericOAuthProviderName,
			Settings: stored,
			Source:   models.DB,
		}))
		env.service.store = store
		passthroughSecrets(env.secrets)

		got, err := env.service.GetForProviderWithRedactedSecrets(context.Background(), social.GenericOAuthProviderName)
		require.NoError(t, err)
		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		require.Contains(t, string(encoded), urlClientID)
		requireURLUserinfoHidden(t, string(encoded))

		listed, err := env.service.ListWithRedactedSecrets(context.Background())
		require.NoError(t, err)
		encoded, err = json.Marshal(listed)
		require.NoError(t, err)
		requireURLUserinfoHidden(t, string(encoded))

		server := newSSOServer(t, env.service, env.ac)
		status, body := doJSON(t, server, http.MethodGet, "/api/v1/sso-settings/"+social.GenericOAuthProviderName, nil, settingsReader())
		require.Equal(t, http.StatusOK, status)
		requireURLUserinfoHidden(t, body)

		status, body = doJSON(t, server, http.MethodGet, "/api/v1/sso-settings", nil, settingsReader())
		require.Equal(t, http.StatusOK, status)
		requireURLUserinfoHidden(t, body)
	})

	t.Run("read-only service", func(t *testing.T) {
		store := newMemSSOStore()
		require.NoError(t, store.Upsert(context.Background(), &models.SSOSettings{
			Provider: social.GenericOAuthProviderName,
			Settings: storedEndpointSettings(),
		}))
		svc := &readOnlyDBService{store: store}

		got, err := svc.GetForProviderWithRedactedSecrets(context.Background(), social.GenericOAuthProviderName)
		require.NoError(t, err)
		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		require.Contains(t, string(encoded), urlClientID)
		requireURLUserinfoHidden(t, string(encoded))

		listed, err := svc.List(context.Background())
		require.NoError(t, err)
		encoded, err = json.Marshal(listed)
		require.NoError(t, err)
		requireURLUserinfoHidden(t, string(encoded))

		listed, err = svc.ListWithRedactedSecrets(context.Background())
		require.NoError(t, err)
		encoded, err = json.Marshal(listed)
		require.NoError(t, err)
		requireURLUserinfoHidden(t, string(encoded))
	})

	t.Run("system settings loaded by the oauth strategy", func(t *testing.T) {
		env := setupTestEnv(t, false, true, false)
		passthroughSecrets(env.secrets)

		file := ini.Empty()
		section, err := file.NewSection("auth." + social.GenericOAuthProviderName)
		require.NoError(t, err)
		keys := userinfoURLFields()
		keys["client_id"] = urlClientID
		keys["client_secret"] = urlClientSecret
		keys["enabled"] = "true"
		keys["validate_id_token"] = "true"
		for key, value := range keys {
			_, err := section.NewKey(key, value)
			require.NoError(t, err)
		}
		env.cfg.Raw = file

		got, err := env.service.GetForProviderWithRedactedSecrets(context.Background(), social.GenericOAuthProviderName)
		require.NoError(t, err)
		encoded, err := json.Marshal(got)
		require.NoError(t, err)
		require.Contains(t, string(encoded), urlClientID)
		requireURLUserinfoHidden(t, string(encoded))

		listed, err := env.service.ListWithRedactedSecrets(context.Background())
		require.NoError(t, err)
		encoded, err = json.Marshal(listed)
		require.NoError(t, err)
		requireURLUserinfoHidden(t, string(encoded))

		server := newSSOServer(t, env.service, env.ac)
		status, body := doJSON(t, server, http.MethodGet, "/api/v1/sso-settings/"+social.GenericOAuthProviderName, nil, settingsReader())
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, body, urlClientID)
		requireURLUserinfoHidden(t, body)
	})
}
