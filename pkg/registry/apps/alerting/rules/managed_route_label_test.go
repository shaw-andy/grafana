package rules

import (
	"context"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"

	v0alpha1 "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/apps/alerting/rules/pkg/app/alertrule"
	rulesconfig "github.com/grafana/grafana/apps/alerting/rules/pkg/app/config"
	"github.com/grafana/grafana/apps/alerting/rules/pkg/app/recordingrule"
	"github.com/grafana/grafana/apps/alerting/rules/pkg/app/validation"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
)

// TestAdmissionRejectsManagedRouteLabel uses the reserved-label set the rules app
// installer passes to admission (ngmodels.LabelsUserCannotSpecify). A caller who can
// save a rule must not be able to set the managed-route label on an alert rule or a
// recording rule.
func TestAdmissionRejectsManagedRouteLabel(t *testing.T) {
	cfg := rulesconfig.RuntimeConfig{
		FolderValidator:        func(context.Context, string) (bool, error) { return true, nil },
		BaseEvaluationInterval: 60 * time.Second,
		ReservedLabelKeys:      ngmodels.LabelsUserCannotSpecify,
	}

	t.Run("alert rule", func(t *testing.T) {
		rule := &v0alpha1.AlertRule{}
		rule.SetGroupVersionKind(v0alpha1.AlertRuleKind().GroupVersionKind())
		rule.Name = "uid-1"
		rule.Namespace = "ns1"
		rule.Annotations = map[string]string{v0alpha1.FolderAnnotationKey: "f1"}
		rule.Spec = v0alpha1.AlertRuleSpec{
			Title:   "cpu",
			Trigger: v0alpha1.AlertRuleIntervalTrigger{Interval: v0alpha1.AlertRulePromDuration("60s")},
			Expressions: v0alpha1.AlertRuleExpressionMap{
				"A": v0alpha1.AlertRuleExpression{Model: map[string]any{"expr": "1"}, Source: new(true)},
			},
			NoDataState:  v0alpha1.DefaultNoDataState,
			ExecErrState: v0alpha1.DefaultExecErrState,
			Labels: map[string]v0alpha1.AlertRuleTemplateString{
				ngmodels.NamedRouteLabel: "restricted-policy",
			},
		}

		err := alertrule.ValidateWrite(cfg)(context.Background(), validation.Request[*v0alpha1.AlertRule]{
			Action: resource.AdmissionActionCreate,
			Object: rule,
		})
		require.Error(t, err)
		require.ErrorContains(t, err, ngmodels.NamedRouteLabel)
	})

	t.Run("recording rule", func(t *testing.T) {
		rule := &v0alpha1.RecordingRule{}
		rule.SetGroupVersionKind(v0alpha1.RecordingRuleKind().GroupVersionKind())
		rule.Name = "uid-2"
		rule.Namespace = "ns1"
		rule.Annotations = map[string]string{v0alpha1.FolderAnnotationKey: "f1"}
		rule.Spec = v0alpha1.RecordingRuleSpec{
			Title:   "cpu",
			Trigger: v0alpha1.RecordingRuleIntervalTrigger{Interval: v0alpha1.RecordingRulePromDuration("60s")},
			Expressions: v0alpha1.RecordingRuleExpressionMap{
				"A": v0alpha1.RecordingRuleExpression{Model: map[string]any{"expr": "1"}, Source: new(true)},
			},
			Metric:              v0alpha1.RecordingRuleMetricName("test_metric"),
			TargetDatasourceUID: "ds1",
			Labels: map[string]v0alpha1.RecordingRuleTemplateString{
				ngmodels.NamedRouteLabel: "restricted-policy",
			},
		}

		err := recordingrule.ValidateWrite(cfg)(context.Background(), validation.Request[*v0alpha1.RecordingRule]{
			Action: resource.AdmissionActionCreate,
			Object: rule,
		})
		require.Error(t, err)
		require.ErrorContains(t, err, ngmodels.NamedRouteLabel)
	})
}
