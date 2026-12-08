package models

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/setting"
)

// TestValidateAlertRule_RejectsLabelsThatSanitizeToPrometheusHistoryNames locks the save-time
// check for rule labels that become grafana_rule_uid, alertname, alertstate, or
// grafana_alertstate after Prometheus label sanitization. The same names are written as
// system labels on GRAFANA_ALERTS state-history samples.
func TestValidateAlertRule_RejectsLabelsThatSanitizeToPrometheusHistoryNames(t *testing.T) {
	cfg := setting.UnifiedAlertingSettings{BaseInterval: 10 * time.Second}
	// Names that sanitize to a label the Prometheus historian writes as a system label.
	// Characters other than [A-Za-z0-9_] become underscores, so only inputs that
	// differ in those positions collide. "alert-name" sanitizes to "alert_name".
	colliding := []string{
		"grafana_rule_uid",
		"grafana-rule-uid",
		"grafana.rule.uid",
		"grafana rule uid",
		"alertname",
		"alertstate",
		"grafana_alertstate",
		"grafana-alertstate",
		"grafana.alertstate",
		"grafana alertstate",
		"grafana_folder",
		"grafana-folder",
		"grafana.folder",
		"grafana folder",
	}

	clean := RuleGen.With(
		RuleMuts.WithIntervalSeconds(10),
		RuleMuts.WithNoNotificationSettings(),
		RuleMuts.WithLabels(data.Labels{"team": "ops"}),
	).GenerateRef()
	require.NoError(t, clean.ValidateAlertRule(cfg))

	for _, name := range colliding {
		t.Run(name, func(t *testing.T) {
			rule := RuleGen.With(
				RuleMuts.WithIntervalSeconds(10),
				RuleMuts.WithNoNotificationSettings(),
				RuleMuts.WithLabels(data.Labels{name: "spoofed"}),
			).GenerateRef()
			err := rule.ValidateAlertRule(cfg)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrAlertRuleFailedValidation)
		})
	}
}
