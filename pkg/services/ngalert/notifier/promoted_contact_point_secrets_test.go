package notifier

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/ngalert/models"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/user"
)

// placeholderContactPointSecret is an obvious stand-in for a webhook credential.
// The tests assert this value is never persisted or returned in clear text.
const placeholderContactPointSecret = "PLACEHOLDER_CONTACT_POINT_SECRET"

const promotedWebhookAlertmanagerConfig = `
route:
  receiver: imported-webhook
receivers:
  - name: imported-webhook
    webhook_configs:
      - url: https://alerts.example.test/hook
        http_config:
          basic_auth:
            username: alert-bot
            password: PLACEHOLDER_CONTACT_POINT_SECRET
`

// TestPromotedContactPointSecretsAreEnvelopeProtected drives import promotion
// through SaveAndApplyExtraConfiguration. Nested contact-point secrets must not
// be written to the alert configuration or its history, and configuration reads
// must not return them. The credential stays available through the secrets
// service, the same protection used when a contact point is created directly.
func TestPromotedContactPointSecretsAreEnvelopeProtected(t *testing.T) {
	orgID := int64(1)
	ctx := context.Background()
	mam := setupMam(t, nil)
	require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(ctx))

	_, err := mam.SaveAndApplyExtraConfiguration(ctx, orgID, &user.SignedInUser{OrgID: orgID}, noopExtraConfigAuthz{}, v1.ExtraConfiguration{
		Identifier:         "import-with-secret",
		AlertmanagerConfig: promotedWebhookAlertmanagerConfig,
	}, false, false, true)
	require.NoError(t, err)

	stored, err := mam.configStore.GetLatestAlertmanagerConfiguration(ctx, orgID)
	require.NoError(t, err)
	require.NotContains(t, stored.AlertmanagerConfiguration, placeholderContactPointSecret,
		"promoted contact point secret was stored in clear text")
	assertSecretRecoverableFromSecureSettings(t, mam.Crypto, stored.AlertmanagerConfiguration)

	history, err := mam.configStore.GetAppliedConfigurations(ctx, orgID, 10)
	require.NoError(t, err)
	require.NotEmpty(t, history)
	for _, row := range history {
		require.NotContains(t, row.AlertmanagerConfiguration, placeholderContactPointSecret,
			"promoted contact point secret was stored in configuration history in clear text")
	}

	current, err := mam.GetAlertmanagerConfiguration(ctx, orgID, false)
	require.NoError(t, err)
	assertConfigResponseOmitsSecret(t, current)

	historic, err := mam.GetAppliedAlertmanagerConfigurations(ctx, orgID, 10)
	require.NoError(t, err)
	require.NotEmpty(t, historic)
	for _, row := range historic {
		encoded, err := json.Marshal(row)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), placeholderContactPointSecret,
			"configuration history response included the contact point secret")
	}
}

// TestStoredNestedContactPointSecretIsOmittedFromConfigurationReads seeds the
// configuration state promotion persists today: the nested credential is in
// settings and secure settings are empty. Reads of the current configuration
// and of history must not return that credential.
func TestStoredNestedContactPointSecretIsOmittedFromConfigurationReads(t *testing.T) {
	orgID := int64(1)
	ctx := context.Background()
	mam := setupMam(t, nil)
	require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(ctx))

	cfg := `{
		"alertmanager_config": {
			"route": {"receiver": "imported-webhook"},
			"receivers": [{
				"name": "imported-webhook",
				"grafana_managed_receiver_configs": [{
					"uid": "webhookuid00000001",
					"name": "imported-webhook",
					"type": "webhook",
					"version": "v0mimir1",
					"disableResolveMessage": false,
					"settings": {
						"url": "https://alerts.example.test/hook",
						"http_config": {
							"basic_auth": {
								"username": "alert-bot",
								"password": "PLACEHOLDER_CONTACT_POINT_SECRET"
							}
						}
					},
					"secureSettings": {}
				}]
			}]
		}
	}`

	err := mam.configStore.SaveAlertmanagerConfiguration(ctx, &models.SaveAlertmanagerConfigurationCmd{
		AlertmanagerConfiguration: cfg,
		OrgID:                     orgID,
		ConfigurationVersion:      "v1",
		LastApplied:               1,
	})
	require.NoError(t, err)

	current, err := mam.GetAlertmanagerConfiguration(ctx, orgID, false)
	require.NoError(t, err)
	assertConfigResponseOmitsSecret(t, current)

	historic, err := mam.GetAppliedAlertmanagerConfigurations(ctx, orgID, 10)
	require.NoError(t, err)
	require.NotEmpty(t, historic)
	for _, row := range historic {
		encoded, err := json.Marshal(row)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), placeholderContactPointSecret,
			"configuration history response included a nested contact point secret")
	}
}

func assertConfigResponseOmitsSecret(t *testing.T, config any) {
	t.Helper()
	encoded, err := json.Marshal(config)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), placeholderContactPointSecret,
		"configuration response included the contact point secret")
}

func assertSecretRecoverableFromSecureSettings(t *testing.T, crypto Crypto, raw string) {
	t.Helper()
	cfg, err := Load([]byte(raw))
	require.NoError(t, err)

	var recovered []string
	for _, receiver := range cfg.GetReceivers() {
		for _, integration := range receiver.GrafanaManagedReceivers {
			for _, stored := range integration.SecureSettings {
				decoded, err := base64.StdEncoding.DecodeString(stored)
				if err != nil {
					continue
				}
				plain, err := crypto.Decrypt(context.Background(), decoded)
				if err != nil {
					continue
				}
				recovered = append(recovered, string(plain))
			}
		}
	}
	require.Contains(t, recovered, placeholderContactPointSecret,
		"promoted contact point secret was not retained as an envelope-encrypted secure setting")
}
