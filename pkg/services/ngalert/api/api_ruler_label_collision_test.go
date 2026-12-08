package api

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/util"

	. "github.com/grafana/grafana/pkg/services/ngalert/api/validation"
)

// TestValidateRuleNode_RejectsLabelsThatSanitizeToPrometheusHistoryNames is the API save path
// for the same collision: a ruler label whose sanitized name is a Prometheus state-history
// system label must be rejected before the rule is stored.
func TestValidateRuleNode_RejectsLabelsThatSanitizeToPrometheusHistoryNames(t *testing.T) {
	cfg := config(t)
	limits := makeLimits(cfg)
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

	accepted := validRule()
	_, err := ValidateRuleNode(&accepted, util.GenerateShortUID(), cfg.BaseInterval, 1, randFolder().UID, limits)
	require.NoError(t, err)

	for _, name := range colliding {
		t.Run(name, func(t *testing.T) {
			rule := validRule()
			rule.Labels = map[string]string{name: "spoofed"}
			_, err := ValidateRuleNode(&rule, util.GenerateShortUID(), cfg.BaseInterval*time.Duration(1), 1, randFolder().UID, limits)
			require.Error(t, err)
		})
	}
}
