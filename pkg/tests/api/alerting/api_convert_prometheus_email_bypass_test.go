package alerting

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// These tests pin the organization-member email restriction for imported
// Alertmanager receivers. They fail while promotion and staged import persist
// an email integration whose recipient is not an organization member.
//
// The same restriction already rejects that address on the contact-point API
// when unified_alerting.limit_email_to_org_members is enabled. The import API
// is reachable only when alertingImportAlertmanagerAPI is enabled. The default
// admin user is an organization member; the outsider address is not.

const (
	orgMemberEmail = "admin@localhost"
	outsiderEmail  = "outsider-import-bypass@example.com"
	templateEmail  = "{{ .CommonLabels.outsider_import_bypass }}"
)

func TestIntegrationImportPromotionRejectsNonMemberEmail(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	testinfra.SQLiteIntegrationTest(t)

	dir, gpath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableLegacyAlerting:                 true,
		EnableUnifiedAlerting:                 true,
		DisableAnonymous:                      true,
		AppModeProduction:                     true,
		UnifiedAlertingEmailsToOrgOnly:        true,
		NGAlertAlertmanagerConfigPollInterval: time.Hour,
		EnableFeatureToggles: []string{
			featuremgmt.FlagAlertingImportAlertmanagerAPI,
		},
	})

	grafanaListedAddr, env := testinfra.StartGrafanaEnv(t, dir, gpath)
	apiClient := newAlertingApiClient(grafanaListedAddr, "admin", "admin")

	t.Run("contact point API rejects an address that is not an organization member", func(t *testing.T) {
		_, status, body := apiClient.CreateContactPointWithStatus(t, emailContactPoint(t, "direct-outsider", outsiderEmail))
		require.Equalf(t, http.StatusBadRequest, status, "contact-point API must enforce the org-member restriction, body: %s", body)
		require.Contains(t, body, "not members of this organization")
		requireOutsiderAbsent(t, apiClient)
	})

	t.Run("contact point API accepts an organization member", func(t *testing.T) {
		created, status, body := apiClient.CreateContactPointWithStatus(t, emailContactPoint(t, "direct-member", orgMemberEmail))
		require.Equalf(t, http.StatusAccepted, status, "member address must still be allowed, body: %s", body)
		require.NotEmpty(t, created.UID)
	})

	t.Run("promote header accepts an organization member", func(t *testing.T) {
		deleteImport(t, apiClient, "promote-member")
		status, body := postAlertmanagerEmailImport(t, apiClient, "promote-member", true, false, singleEmailConfig("member-mail", orgMemberEmail))
		require.Equalf(t, http.StatusAccepted, status, "member address must still be promotable, body: %s", body)
		requireReceiverPresent(t, apiClient, "member-mail")
	})

	t.Run("promote header rejects a receiver that mixes a member with an outsider", func(t *testing.T) {
		// The member address is first so a check of only the first recipient still fails.
		// A second email_configs entry carries only the outsider, so a check of only the first integration still fails.
		// A webhook is listed first so a check that skips non-email receivers and then stops still fails.
		deleteImport(t, apiClient, "promote-mixed")
		status, body := postAlertmanagerEmailImport(t, apiClient, "promote-mixed", true, false, mixedOutsiderEmailConfig())
		requireImportRejected(t, apiClient, status, body)
		requireOutsiderAbsent(t, apiClient)
		requireReceiverAbsent(t, apiClient, "external-mail")
		requireReceiverAbsent(t, apiClient, "hook-before-mail")
	})

	t.Run("promote header rejects a templated recipient", func(t *testing.T) {
		deleteImport(t, apiClient, "promote-template")
		status, body := postAlertmanagerEmailImport(t, apiClient, "promote-template", true, false, singleEmailConfig("templated-mail", templateEmail))
		require.NotEqualf(t, http.StatusAccepted, status, "templated recipient must be rejected, body: %s", body)
		require.NotEqualf(t, http.StatusOK, status, "templated recipient must be rejected, body: %s", body)
		require.Contains(t, body, "templates in email addresses are not allowed")
		require.NotContains(t, alertmanagerConfigAndStatus(t, apiClient), templateEmail)
		requireReceiverAbsent(t, apiClient, "templated-mail")
	})

	t.Run("dry-run promote does not report success for an outsider", func(t *testing.T) {
		deleteImport(t, apiClient, "dry-run-outsider")
		status, body := postAlertmanagerEmailImport(t, apiClient, "dry-run-outsider", true, true, mixedOutsiderEmailConfig())
		requireImportRejected(t, apiClient, status, body)
		requireOutsiderAbsent(t, apiClient)
	})

	t.Run("staged import is not applied when a recipient is not a member", func(t *testing.T) {
		const identifier = "staged-outsider"
		t.Cleanup(func() { deleteImport(t, apiClient, identifier) })
		status, body := postAlertmanagerEmailImport(t, apiClient, identifier, false, false, mixedOutsiderEmailConfig())
		requireImportRejected(t, apiClient, status, body)
		requireOutsiderAbsent(t, apiClient)
		requireReceiverAbsent(t, apiClient, "external-mail")

		// The dedicated promote route must not be able to merge a config this request stored.
		promoted, promoteStatus, promoteBody := apiClient.RawConvertPrometheusPromoteAlertmanagerConfig(t, identifier)
		require.NotEqualf(t, http.StatusAccepted, promoteStatus, "promote of a rejected import must not succeed: %+v %s", promoted, promoteBody)
		requireOutsiderAbsent(t, apiClient)
	})

	t.Run("dedicated promote route rejects a stored import", func(t *testing.T) {
		// Plant the import directly so this assertion still fails if only the
		// create path is fixed and the promote route keeps merging whatever is stored.
		const identifier = "planted-outsider"
		restore := plantExtraConfiguration(t, env.SQLStore, identifier, mixedOutsiderEmailConfig())
		t.Cleanup(restore)

		promoted, status, body := apiClient.RawConvertPrometheusPromoteAlertmanagerConfig(t, identifier)
		stored := alertmanagerConfigAndStatus(t, apiClient)
		require.NotEqualf(t, http.StatusAccepted, status, "stored import was promoted: %+v %s, stored contains outsider: %v", promoted, body, strings.Contains(stored, outsiderEmail))
		require.Contains(t, body, "not members of this organization")
		requireReceiverAbsent(t, apiClient, "external-mail")
		requireReceiverAbsent(t, apiClient, "hook-before-mail")
		_, statusBody := alertmanagerStatus(t, apiClient)
		require.NotContains(t, statusBody, outsiderEmail)
	})
}

func emailContactPoint(t *testing.T, name, address string) apimodels.EmbeddedContactPoint {
	t.Helper()
	settings, err := simplejson.NewJson([]byte(`{"addresses":"` + address + `"}`))
	require.NoError(t, err)
	return apimodels.EmbeddedContactPoint{
		Name:     name,
		Type:     "email",
		Settings: settings,
	}
}

func singleEmailConfig(receiverName, to string) string {
	return fmt.Sprintf(`
route:
  receiver: %s
receivers:
  - name: %s
    email_configs:
      - to: %q
        from: 'alerts@example.com'
        smarthost: '127.0.0.1:2525'
`, receiverName, receiverName, to)
}

func mixedOutsiderEmailConfig() string {
	return fmt.Sprintf(`
route:
  receiver: external-mail
receivers:
  - name: hook-before-mail
    webhook_configs:
      - url: 'http://127.0.0.1:9/hook'
  - name: external-mail
    email_configs:
      - to: %q
        from: 'alerts@example.com'
        smarthost: '127.0.0.1:2525'
      - to: 'Someone <%s>'
        from: 'alerts@example.com'
        smarthost: '127.0.0.1:2525'
`, orgMemberEmail+","+outsiderEmail, outsiderEmail)
}

func postAlertmanagerEmailImport(t *testing.T, client apiClient, identifier string, promote, dryRun bool, alertmanagerYAML string) (int, string) {
	t.Helper()
	headers := map[string]string{
		"Content-Type":                         "application/yaml",
		"X-Grafana-Alerting-Config-Identifier": identifier,
	}
	if promote {
		headers["X-Grafana-Alerting-Promote"] = "true"
	}
	if dryRun {
		headers["X-Grafana-Alerting-Dry-Run"] = "true"
	}
	_, status, body := client.RawConvertPrometheusPostAlertmanagerConfig(t, apimodels.AlertmanagerUserConfig{
		AlertmanagerConfig: alertmanagerYAML,
	}, headers)
	return status, body
}

func requireImportRejected(t *testing.T, client apiClient, status int, body string) {
	t.Helper()
	stored := ""
	if status == http.StatusAccepted || status == http.StatusOK {
		stored = alertmanagerConfigAndStatus(t, client)
	}
	require.NotEqualf(t, http.StatusAccepted, status, "import must be rejected, body: %s, stored contains outsider: %v", body, strings.Contains(stored, outsiderEmail))
	require.NotEqualf(t, http.StatusOK, status, "import must be rejected, body: %s, stored contains outsider: %v", body, strings.Contains(stored, outsiderEmail))
	require.Contains(t, body, "not members of this organization")
}

func deleteImport(t *testing.T, client apiClient, identifier string) {
	t.Helper()
	_, _, _ = client.RawConvertPrometheusDeleteAlertmanagerConfig(t, map[string]string{
		"X-Grafana-Alerting-Config-Identifier": identifier,
	})
}

func requireOutsiderAbsent(t *testing.T, client apiClient) {
	t.Helper()
	require.NotContains(t, alertmanagerConfigAndStatus(t, client), outsiderEmail)
}

func requireReceiverAbsent(t *testing.T, client apiClient, name string) {
	t.Helper()
	require.NotContains(t, receiverNames(t, client), name)
}

func requireReceiverPresent(t *testing.T, client apiClient, name string) {
	t.Helper()
	require.Contains(t, receiverNames(t, client), name)
}

func receiverNames(t *testing.T, client apiClient) []string {
	t.Helper()
	cfg, status, body := client.GetAlertmanagerConfigWithStatus(t)
	require.Equalf(t, http.StatusOK, status, body)
	names := make([]string, 0, len(cfg.AlertmanagerConfig.Receivers))
	for _, receiver := range cfg.AlertmanagerConfig.Receivers {
		names = append(names, receiver.Name)
	}
	return names
}

func alertmanagerConfigAndStatus(t *testing.T, client apiClient) string {
	t.Helper()
	cfg, status, body := client.GetAlertmanagerConfigWithStatus(t)
	require.Equalf(t, http.StatusOK, status, body)
	encoded, err := json.Marshal(cfg)
	require.NoError(t, err)
	_, statusBody := alertmanagerStatus(t, client)
	return string(encoded) + "\n" + statusBody
}

func alertmanagerStatus(t *testing.T, client apiClient) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/alertmanager/grafana/api/v2/status", client.url), nil)
	require.NoError(t, err)
	body, status, err := sendRequestRaw(t, req)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, status, string(body))
	return status, string(body)
}

// plantExtraConfiguration inserts an imported Alertmanager document into the
// stored configuration the promote route reads. The previous document is restored
// when the returned function runs.
func plantExtraConfiguration(t *testing.T, sqlStore db.DB, identifier, alertmanagerYAML string) func() {
	t.Helper()
	ctx := context.Background()
	var original string
	err := sqlStore.WithDbSession(ctx, func(sess *db.Session) error {
		row := &models.AlertConfiguration{}
		has, err := sess.Table("alert_configuration").Where("org_id = ?", int64(1)).Get(row)
		if err != nil {
			return err
		}
		if !has {
			return fmt.Errorf("alert configuration for org 1 was not found")
		}
		original = row.AlertmanagerConfiguration

		var doc map[string]any
		if err := json.Unmarshal([]byte(original), &doc); err != nil {
			return err
		}
		doc["extra_config"] = []map[string]any{
			{
				"identifier":          identifier,
				"alertmanager_config": alertmanagerYAML,
			},
		}
		updated, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		_, err = sess.Exec(
			"UPDATE alert_configuration SET alertmanager_configuration = ?, configuration_hash = ? WHERE org_id = ?",
			string(updated), fmt.Sprintf("%x", md5.Sum(updated)), int64(1),
		)
		return err
	})
	require.NoError(t, err)

	return func() {
		_ = sqlStore.WithDbSession(ctx, func(sess *db.Session) error {
			_, err := sess.Exec(
				"UPDATE alert_configuration SET alertmanager_configuration = ?, configuration_hash = ? WHERE org_id = ?",
				original, fmt.Sprintf("%x", md5.Sum([]byte(original))), int64(1),
			)
			return err
		})
	}
}
