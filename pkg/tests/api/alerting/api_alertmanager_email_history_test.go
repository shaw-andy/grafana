package alerting

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	amv2 "github.com/prometheus/alertmanager/api/v2/models"
	"github.com/stretchr/testify/require"

	"github.com/grafana/alerting/templates"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/merge"
	"github.com/grafana/grafana/pkg/services/notifications"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

const (
	memberEmail   = "member@example.com"
	disabledEmail = "disabled-member@example.com"
	generatorURL  = "http://localhost:3000/alerting/grafana/leak/view"
	queryValueKey = "A"
	queryValue    = 7.0
)

// TestIntegrationEmailOrgLimitOnHistoryRestore locks the behavior of
// limit_email_to_org_members for every way an org admin can put an email
// recipient into the live notification configuration.
//
// The contact-point API rejects addresses that are not organization members.
// Restoring a saved notification configuration, and importing or promoting an
// Alertmanager configuration, must reject those same addresses and must not
// apply them. These tests fail while that restore still applies the stored
// configuration.
func TestIntegrationEmailOrgLimitOnHistoryRestore(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	testinfra.SQLiteIntegrationTest(t)

	dir, path := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableLegacyAlerting:                 true,
		EnableUnifiedAlerting:                 true,
		UnifiedAlertingEmailsToOrgOnly:        true,
		DisableAnonymous:                      true,
		AppModeProduction:                     true,
		NGAlertAlertmanagerConfigPollInterval: time.Hour,
		EnableFeatureToggles: []string{
			featuremgmt.FlagAlertingImportAlertmanagerAPI,
		},
	})

	grafanaListedAddr, env := testinfra.StartGrafanaEnv(t, dir, path)
	admin := newAlertingApiClient(grafanaListedAddr, "admin", "admin")
	ctx := context.Background()

	createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: string(org.RoleViewer),
		Password:       "member",
		Login:          "member",
		Email:          memberEmail,
	})
	createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
		DefaultOrgRole: string(org.RoleViewer),
		Password:       "disabled",
		Login:          "disabled-member",
		Email:          disabledEmail,
		IsDisabled:     true,
	})

	emails := startEmailCapture(env.NotificationService)

	// The setting is on: the contact-point API rejects a non-member and accepts a member.
	_, status, body := admin.CreateContactPointWithStatus(t, apimodels.EmbeddedContactPoint{
		Name:     "rejected-outsider",
		Type:     "email",
		Settings: simplejson.NewFromAny(map[string]any{"addresses": "outsider@example.com"}),
	})
	require.Equalf(t, http.StatusBadRequest, status, "contact-point create of a non-member must be rejected, body: %s", body)
	require.Contains(t, body, "not members of this organization")

	_, status, body = admin.CreateContactPointWithStatus(t, apimodels.EmbeddedContactPoint{
		Name:     "accepted-member",
		Type:     "email",
		Settings: simplejson.NewFromAny(map[string]any{"addresses": "Member Person <" + memberEmail + ">"}),
	})
	require.Equalf(t, http.StatusAccepted, status, "contact-point create of an org member must succeed, body: %s", body)

	moa := env.Server.HTTPServer.AlertNG.MultiOrgAlertmanager
	adminUser := &user.SignedInUser{UserID: 1, OrgID: 1, OrgRole: org.RoleAdmin}

	t.Run("http activate of a stored non-member email is rejected and not applied", func(t *testing.T) {
		raw := emailNotificationConfig(t, "v1-outsider", emailIntegration("v1-outsider", "", map[string]string{
			"addresses": "Outsider <outsider@example.com>",
		}))
		id := insertHistory(t, env.SQLStore, 1, raw)
		requireHistoryListed(t, admin, id, "outsider@example.com")

		before := latestConfig(t, env.SQLStore, 1)
		rowsBefore := historyRowCount(t, env.SQLStore, 1)
		emails.drain()

		status, body := postActivate(t, admin, id)
		if status == http.StatusAccepted {
			sent := emails.fireAndWait(t, moa, "outsider@example.com", 8*time.Second)
			t.Fatalf("POST /api/alertmanager/grafana/config/history/%d/_activate applied a non-member recipient (body %s). Latest config %s. Alert email captured: %+v", id, body, latestConfig(t, env.SQLStore, 1), sent)
		}
		require.GreaterOrEqualf(t, status, 400, "rejected restore must be a client error, body: %s", body)
		require.Lessf(t, status, 500, "rejected restore must be a client error, body: %s", body)
		require.Contains(t, body, "not members of this organization")
		require.Equal(t, before, latestConfig(t, env.SQLStore, 1))
		require.Equal(t, rowsBefore, historyRowCount(t, env.SQLStore, 1), "rejected restore must not commit a new configuration version")
		requireNoEmailTo(t, emails, moa, "outsider@example.com")
	})

	t.Run("activating the same history id from another org does not change this org", func(t *testing.T) {
		raw := emailNotificationConfig(t, "other-org", emailIntegration("other-org", "", map[string]string{
			"addresses": "outsider-other-org@example.com",
		}))
		id := insertHistory(t, env.SQLStore, 2, raw)
		before := latestConfig(t, env.SQLStore, 1)

		err := moa.ActivateHistoricalConfiguration(ctx, 1, id)
		require.Error(t, err)
		require.Equal(t, before, latestConfig(t, env.SQLStore, 1))

		editor := newAlertingApiClient(grafanaListedAddr, "editor", "editor")
		createUser(t, env.SQLStore, env.Cfg, user.CreateUserCommand{
			DefaultOrgRole: string(org.RoleEditor),
			Password:       "editor",
			Login:          "editor",
			Email:          "editor@example.com",
		})
		status, _ := postActivate(t, editor, id)
		require.Equal(t, http.StatusForbidden, status)
		require.Equal(t, before, latestConfig(t, env.SQLStore, 1))
	})

	rejected := []struct {
		name    string
		raw     string
		message string
	}{
		{
			name: "semicolon separated member and non-member",
			raw: emailNotificationConfig(t, "mixed", emailIntegration("mixed", "", map[string]string{
				"addresses": memberEmail + ";outsider-mixed@example.com",
			})),
			message: "not members of this organization",
		},
		{
			name: "second receiver carries the non-member",
			raw: emailNotificationConfig(t, "member-route",
				emailIntegration("member-route", "", map[string]string{"addresses": memberEmail}),
				emailIntegration("hidden-outsider", "", map[string]string{"addresses": "outsider-hidden@example.com"}),
			),
			message: "not members of this organization",
		},
		{
			name: "template in an address",
			raw: emailNotificationConfig(t, "templated", emailIntegration("templated", "", map[string]string{
				"addresses": "{{ .CommonLabels.email }}",
			})),
			message: "templates in email addresses are not allowed",
		},
		{
			name: "v0 email to a non-member",
			raw: emailNotificationConfig(t, "v0-outsider", emailIntegration("v0-outsider", "v0mimir1", map[string]string{
				"to":        "outsider-v0@example.com",
				"from":      "grafana@example.com",
				"smarthost": "localhost:25",
			})),
			message: "not members of this organization",
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			id := insertHistory(t, env.SQLStore, 1, tc.raw)
			before := latestConfig(t, env.SQLStore, 1)
			rowsBefore := historyRowCount(t, env.SQLStore, 1)

			err := moa.ActivateHistoricalConfiguration(ctx, 1, id)
			require.ErrorContains(t, err, tc.message)
			require.Equal(t, before, latestConfig(t, env.SQLStore, 1))
			require.Equal(t, rowsBefore, historyRowCount(t, env.SQLStore, 1))
		})
	}

	t.Run("member address restores and the next alert is emailed to that member", func(t *testing.T) {
		raw := emailNotificationConfig(t, "member-only", emailIntegration("member-only", "", map[string]string{
			"addresses": "Member@Example.com",
		}))
		id := insertHistory(t, env.SQLStore, 1, raw)
		emails.drain()

		err := moa.ActivateHistoricalConfiguration(ctx, 1, id)
		require.NoError(t, err)
		require.Contains(t, strings.ToLower(latestConfig(t, env.SQLStore, 1)), memberEmail)

		sent := emails.fireAndWait(t, moa, memberEmail, 8*time.Second)
		require.NotEmpty(t, sent, "restoring a member address must leave that address on the live email integration")
		var matched *notifications.SendEmailCommandSync
		for i := range sent {
			for _, to := range sent[i].To {
				if strings.EqualFold(to, memberEmail) {
					matched = &sent[i]
				}
			}
		}
		require.NotNil(t, matched)
		alerts, ok := matched.Data["Alerts"].(templates.ExtendedAlerts)
		require.Truef(t, ok, "email data alerts had type %T", matched.Data["Alerts"])
		require.NotEmpty(t, alerts)
		require.Equal(t, generatorURL, alerts[0].GeneratorURL)
		require.Equal(t, queryValue, alerts[0].Values[queryValueKey])
		require.NotEmpty(t, matched.Data["AlertPageUrl"])
	})

	t.Run("disabled org member can still be restored", func(t *testing.T) {
		raw := emailNotificationConfig(t, "disabled-member", emailIntegration("disabled-member", "", map[string]string{
			"addresses": disabledEmail,
		}))
		id := insertHistory(t, env.SQLStore, 1, raw)
		err := moa.ActivateHistoricalConfiguration(ctx, 1, id)
		require.NoError(t, err)
		require.Contains(t, latestConfig(t, env.SQLStore, 1), disabledEmail)
	})

	t.Run("webhook history with no email address restores", func(t *testing.T) {
		raw := emailNotificationConfig(t, "hook-only", integrationSpec{
			name:     "hook-only",
			typ:      "webhook",
			settings: map[string]string{"url": "http://127.0.0.1:9/hook"},
		})
		id := insertHistory(t, env.SQLStore, 1, raw)
		err := moa.ActivateHistoricalConfiguration(ctx, 1, id)
		require.NoError(t, err)
		require.Contains(t, latestConfig(t, env.SQLStore, 1), "hook-only")
	})

	t.Run("imported alertmanager email to a non-member is rejected", func(t *testing.T) {
		before := latestConfig(t, env.SQLStore, 1)
		rowsBefore := historyRowCount(t, env.SQLStore, 1)
		_, status, body := admin.RawConvertPrometheusPostAlertmanagerConfig(t, apimodels.AlertmanagerUserConfig{
			AlertmanagerConfig: outsiderEmailYAML("outsider-import@example.com"),
		}, map[string]string{
			"Content-Type":                         "application/json",
			"X-Grafana-Alerting-Config-Identifier": "import-outsider",
		})
		if status == http.StatusAccepted {
			t.Fatalf("import applied a non-member email. Latest config %s. Body %s", latestConfig(t, env.SQLStore, 1), body)
		}
		require.GreaterOrEqualf(t, status, 400, "body: %s", body)
		require.Lessf(t, status, 500, "body: %s", body)
		require.Contains(t, body, "not members of this organization")
		require.Equal(t, before, latestConfig(t, env.SQLStore, 1))
		require.Equal(t, rowsBefore, historyRowCount(t, env.SQLStore, 1))

		_, err := moa.SaveAndApplyExtraConfiguration(ctx, 1, adminUser, allowExtraConfig{}, v1.ExtraConfiguration{
			Identifier:         "import-outsider-direct",
			AlertmanagerConfig: outsiderEmailYAML("outsider-direct@example.com"),
		}, false, false, true)
		require.ErrorContains(t, err, "not members of this organization")
		require.Equal(t, before, latestConfig(t, env.SQLStore, 1))
		require.NotContains(t, latestConfig(t, env.SQLStore, 1), "outsider-direct@example.com")
		requireNoEmailTo(t, emails, moa, "outsider-direct@example.com")
	})

	t.Run("promoting a previously stored import of a non-member is rejected", func(t *testing.T) {
		seedExtraConfig(t, env.SQLStore, 1, "staged-outsider", outsiderEmailYAML("outsider-staged@example.com"))
		before := latestConfig(t, env.SQLStore, 1)

		_, err := moa.PromoteExtraConfiguration(ctx, 1, adminUser, allowExtraConfig{}, "staged-outsider")
		require.ErrorContains(t, err, "not members of this organization")
		require.Equal(t, before, latestConfig(t, env.SQLStore, 1))
		requireNoEmailTo(t, emails, moa, "outsider-staged@example.com")
	})

	t.Run("imported email to an org member is applied", func(t *testing.T) {
		result, err := moa.SaveAndApplyExtraConfiguration(ctx, 1, adminUser, allowExtraConfig{}, v1.ExtraConfiguration{
			Identifier:         "import-member",
			AlertmanagerConfig: outsiderEmailYAML(memberEmail),
		}, true, false, true)
		require.NoError(t, err)
		require.NotEmpty(t, result.AddedReceivers)
		require.Contains(t, strings.ToLower(latestConfig(t, env.SQLStore, 1)), memberEmail)
	})
}

type integrationSpec struct {
	name     string
	typ      string
	version  string
	settings map[string]string
}

func emailIntegration(name, version string, settings map[string]string) integrationSpec {
	return integrationSpec{name: name, typ: "email", version: version, settings: settings}
}

func emailNotificationConfig(t *testing.T, routeReceiver string, integrations ...integrationSpec) string {
	t.Helper()
	type managed struct {
		UID                   string            `json:"uid"`
		Name                  string            `json:"name"`
		Type                  string            `json:"type"`
		Version               string            `json:"version,omitempty"`
		DisableResolveMessage bool              `json:"disableResolveMessage"`
		Settings              map[string]string `json:"settings"`
	}
	type receiver struct {
		Name    string    `json:"name"`
		Grafana []managed `json:"grafana_managed_receiver_configs"`
	}
	receivers := make([]receiver, 0, len(integrations))
	for i, integration := range integrations {
		receivers = append(receivers, receiver{
			Name: integration.name,
			Grafana: []managed{{
				UID:      fmt.Sprintf("uid-%s-%d", integration.name, i),
				Name:     integration.name,
				Type:     integration.typ,
				Version:  integration.version,
				Settings: integration.settings,
			}},
		})
	}
	// The first receiver is the route target. group_wait 0s makes a fired alert notify immediately.
	body := map[string]any{
		"alertmanager_config": map[string]any{
			"route": map[string]any{
				"receiver":        routeReceiver,
				"group_by":        []string{"alertname"},
				"group_wait":      "0s",
				"group_interval":  "1m",
				"repeat_interval": "1h",
			},
			"receivers": receivers,
		},
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return string(raw)
}

func outsiderEmailYAML(address string) string {
	return fmt.Sprintf(`global:
  smtp_smarthost: localhost:25
  smtp_from: grafana@example.com
route:
  receiver: imported-mail
  group_wait: 0s
receivers:
  - name: imported-mail
    email_configs:
      - to: %s
        from: grafana@example.com
        smarthost: localhost:25
`, address)
}

func insertHistory(t *testing.T, sqlStore db.DB, orgID int64, raw string) int64 {
	t.Helper()
	sum := md5.Sum([]byte(raw))
	row := ngmodels.HistoricAlertConfiguration{
		AlertConfiguration: ngmodels.AlertConfiguration{
			AlertmanagerConfiguration: raw,
			ConfigurationHash:         hex.EncodeToString(sum[:]),
			ConfigurationVersion:      "v1",
			OrgID:                     orgID,
			CreatedAt:                 time.Now().Unix(),
		},
		LastApplied: time.Now().Unix(),
	}
	err := sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Table("alert_configuration_history").Insert(&row)
		if err != nil {
			return err
		}
		if row.ID != 0 {
			return nil
		}
		_, err = sess.SQL("SELECT MAX(id) FROM alert_configuration_history WHERE org_id = ?", orgID).Get(&row.ID)
		return err
	})
	require.NoError(t, err)
	require.NotZero(t, row.ID)
	return row.ID
}

func latestConfig(t *testing.T, sqlStore db.DB, orgID int64) string {
	t.Helper()
	var row ngmodels.AlertConfiguration
	err := sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		ok, err := sess.Table("alert_configuration").Where("org_id = ?", orgID).Get(&row)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("no alert configuration for org %d", orgID)
		}
		return nil
	})
	require.NoError(t, err)
	return row.AlertmanagerConfiguration
}

func historyRowCount(t *testing.T, sqlStore db.DB, orgID int64) int64 {
	t.Helper()
	var n int64
	err := sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		count, err := sess.Table("alert_configuration_history").Where("org_id = ?", orgID).Count()
		n = count
		return err
	})
	require.NoError(t, err)
	return n
}

func seedExtraConfig(t *testing.T, sqlStore db.DB, orgID int64, identifier, yamlConfig string) {
	t.Helper()
	current := latestConfig(t, sqlStore, orgID)
	cfg, err := notifier.Load([]byte(current))
	require.NoError(t, err)
	cfg.ExtraConfigs = []v1.ExtraConfiguration{{
		Identifier:         identifier,
		AlertmanagerConfig: yamlConfig,
	}}
	// Plaintext is what DecryptExtraConfigs leaves untouched. Promote reads this row.
	raw, err := legacy_storage.SerializeAlertmanagerConfig(*cfg)
	require.NoError(t, err)
	sum := md5.Sum(raw)
	err = sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Table("alert_configuration").Where("org_id = ?", orgID).Update(map[string]any{
			"alertmanager_configuration": string(raw),
			"configuration_hash":         hex.EncodeToString(sum[:]),
		})
		return err
	})
	require.NoError(t, err)
}

func postActivate(t *testing.T, client apiClient, id int64) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/alertmanager/grafana/config/history/%d/_activate", client.url, id), nil)
	require.NoError(t, err)
	body, status, err := sendRequestRaw(t, req)
	require.NoError(t, err)
	return status, string(body)
}

func requireHistoryListed(t *testing.T, client apiClient, id int64, address string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/alertmanager/grafana/config/history", client.url), nil)
	require.NoError(t, err)
	body, status, err := sendRequestRaw(t, req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status, string(body))
	var history []apimodels.GettableHistoricUserConfig
	require.NoError(t, json.Unmarshal(body, &history))
	for _, entry := range history {
		if entry.ID != id {
			continue
		}
		encoded, err := json.Marshal(entry)
		require.NoError(t, err)
		require.Contains(t, string(encoded), address)
		return
	}
	t.Fatalf("history id %d was not listed for the org admin", id)
}

type emailCapture struct {
	mu  sync.Mutex
	got []notifications.SendEmailCommandSync
}

func startEmailCapture(ns *notifications.NotificationServiceMock) *emailCapture {
	cap := &emailCapture{}
	ns.EmailHandlerSync = func(_ context.Context, cmd *notifications.SendEmailCommandSync) error {
		cap.mu.Lock()
		cap.got = append(cap.got, *cmd)
		cap.mu.Unlock()
		return nil
	}
	return cap
}

func (c *emailCapture) drain() {
	c.mu.Lock()
	c.got = nil
	c.mu.Unlock()
}

func (c *emailCapture) snapshot() []notifications.SendEmailCommandSync {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]notifications.SendEmailCommandSync, len(c.got))
	copy(out, c.got)
	return out
}

func (c *emailCapture) waitForRecipient(t *testing.T, recipient string, timeout time.Duration) []notifications.SendEmailCommandSync {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		sent := c.snapshot()
		for _, cmd := range sent {
			for _, to := range cmd.To {
				if strings.EqualFold(to, recipient) || strings.Contains(strings.ToLower(to), strings.ToLower(recipient)) {
					return sent
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return c.snapshot()
}

func (c *emailCapture) fireAndWait(t *testing.T, moa *notifier.MultiOrgAlertmanager, recipient string, timeout time.Duration) []notifications.SendEmailCommandSync {
	t.Helper()
	fireAlert(t, moa)
	return c.waitForRecipient(t, recipient, timeout)
}

func requireNoEmailTo(t *testing.T, emails *emailCapture, moa *notifier.MultiOrgAlertmanager, recipient string) {
	t.Helper()
	emails.drain()
	sent := emails.fireAndWait(t, moa, recipient, 3*time.Second)
	for _, cmd := range sent {
		for _, to := range cmd.To {
			require.NotContainsf(t, strings.ToLower(to), strings.ToLower(recipient), "alert email was sent to %s after the restore was refused: %+v", recipient, cmd.Data)
		}
	}
}

func fireAlert(t *testing.T, moa *notifier.MultiOrgAlertmanager) {
	t.Helper()
	am, err := moa.AlertmanagerFor(1)
	require.NoError(t, err)
	alert := amv2.PostableAlert{
		Annotations: amv2.LabelSet{
			"__values__":       fmt.Sprintf(`{"%s":%g}`, queryValueKey, queryValue),
			"__value_string__": fmt.Sprintf("%s=%g", queryValueKey, queryValue),
			"summary":          "query matched",
		},
		StartsAt: strfmt.DateTime(time.Now()),
		EndsAt:   strfmt.DateTime(time.Now().Add(time.Hour)),
		Alert: amv2.Alert{
			GeneratorURL: strfmt.URI(generatorURL),
			Labels: amv2.LabelSet{
				"alertname": fmt.Sprintf("leak-%d", time.Now().UnixNano()),
			},
		},
	}
	require.NoError(t, am.PutAlerts(context.Background(), apimodels.PostableAlerts{
		PostableAlerts: []amv2.PostableAlert{alert},
	}))
}

type allowExtraConfig struct{}

func (allowExtraConfig) AuthorizeCreate(context.Context, identity.Requester) error { return nil }
func (allowExtraConfig) AuthorizeUpdate(context.Context, identity.Requester, string) error {
	return nil
}
func (allowExtraConfig) AuthorizeDelete(context.Context, identity.Requester, string) error {
	return nil
}
func (allowExtraConfig) AuthorizePromote(context.Context, identity.Requester, merge.MergeResult) error {
	return nil
}
