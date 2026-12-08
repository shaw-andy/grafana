package state_test

import (
	"context"
	"testing"
	"time"

	"github.com/benbjohnson/clock"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/state"
	"github.com/grafana/grafana/pkg/services/ngalert/state/historian"
)

const (
	collisionRealUID      = "realruleuid0001"
	collisionVictimUID    = "victimruleuid01"
	collisionRealTitle    = "real-rule-title"
	collisionSpoofedTitle = "spoofed-rule-title"
	collisionSpoofedState = "pending"
)

// capturingPrometheusWriter records frames handed to the state-history remote writer.
type capturingPrometheusWriter struct {
	frames chan data.Frames
}

func (w *capturingPrometheusWriter) WriteDatasource(_ context.Context, _ string, _ string, _ time.Time, frames data.Frames, _ int64, _ map[string]string) error {
	w.frames <- frames
	return nil
}

// TestPrometheusHistory_SystemLabelsSurviveSanitizedCollisions runs the scheduler path:
// rule labels and query-result labels are merged by the state manager, the rule transitions
// to Alerting, and RemotePrometheusBackend.Record builds the GRAFANA_ALERTS sample.
// grafana_rule_uid, alertname, alertstate, and grafana_alertstate must stay the rule identity
// and the evaluation state. A label whose name only matches one of those after Prometheus
// sanitization must not replace them on any evaluation.
func TestPrometheusHistory_SystemLabelsSurviveSanitizedCollisions(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name         string
		ruleLabels   data.Labels
		resultLabels data.Labels
	}{
		{
			name:       "rule label grafana-rule-uid",
			ruleLabels: data.Labels{"grafana-rule-uid": collisionVictimUID, "instance": "server1"},
		},
		{
			name:       "rule label grafana.rule.uid",
			ruleLabels: data.Labels{"grafana.rule.uid": collisionVictimUID, "instance": "server1"},
		},
		{
			name:       "rule label grafana rule uid",
			ruleLabels: data.Labels{"grafana rule uid": collisionVictimUID, "instance": "server1"},
		},
		{
			name:         "query result label grafana-rule-uid",
			resultLabels: data.Labels{"grafana-rule-uid": collisionVictimUID, "instance": "server1"},
		},
		{
			name:         "query result label grafana.rule.uid",
			resultLabels: data.Labels{"grafana.rule.uid": collisionVictimUID, "instance": "server1"},
		},
		{
			name:         "query result label grafana rule uid",
			resultLabels: data.Labels{"grafana rule uid": collisionVictimUID, "instance": "server1"},
		},
		{
			name: "rule and result labels that all sanitize to grafana_rule_uid",
			ruleLabels: data.Labels{
				"grafana-rule-uid": collisionVictimUID,
			},
			resultLabels: data.Labels{
				"grafana.rule.uid": collisionVictimUID,
				"grafana rule uid": collisionVictimUID,
			},
		},
		{
			name:       "rule label alert-name",
			ruleLabels: data.Labels{"alert-name": collisionSpoofedTitle, "instance": "server1"},
		},
		{
			name:       "rule label alert.name",
			ruleLabels: data.Labels{"alert.name": collisionSpoofedTitle, "instance": "server1"},
		},
		{
			name:       "rule label alert name",
			ruleLabels: data.Labels{"alert name": collisionSpoofedTitle, "instance": "server1"},
		},
		{
			name:         "query result label alert-name",
			resultLabels: data.Labels{"alert-name": collisionSpoofedTitle, "instance": "server1"},
		},
		{
			name:       "rule label grafana-folder",
			ruleLabels: data.Labels{"grafana-folder": "spoofed-folder", "instance": "server1"},
		},
		{
			name:         "query result label grafana.folder",
			resultLabels: data.Labels{"grafana.folder": "spoofed-folder", "instance": "server1"},
		},
		{
			name:         "query result label grafana folder",
			resultLabels: data.Labels{"grafana folder": "spoofed-folder", "instance": "server1"},
		},
		{
			name:       "rule label alert-state",
			ruleLabels: data.Labels{"alert-state": collisionSpoofedState, "instance": "server1"},
		},
		{
			name:       "rule label alert.state",
			ruleLabels: data.Labels{"alert.state": collisionSpoofedState, "instance": "server1"},
		},
		{
			name:         "query result label grafana-alertstate",
			resultLabels: data.Labels{"grafana-alertstate": collisionSpoofedState, "instance": "server1"},
		},
		{
			name:         "query result label grafana.alertstate",
			resultLabels: data.Labels{"grafana.alertstate": collisionSpoofedState, "instance": "server1"},
		},
		{
			name:         "query result label grafana alertstate",
			resultLabels: data.Labels{"grafana alertstate": collisionSpoofedState, "instance": "server1"},
		},
		{
			name: "exact reserved names from a rule and a result",
			ruleLabels: data.Labels{
				"grafana_rule_uid": collisionVictimUID,
				"alertname":        collisionSpoofedTitle,
				"alertstate":       collisionSpoofedState,
			},
			resultLabels: data.Labels{
				"grafana_alertstate": collisionSpoofedState,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := ngmodels.RuleGen.With(
				ngmodels.RuleMuts.WithUID(collisionRealUID),
				ngmodels.RuleMuts.WithTitle(collisionRealTitle),
				ngmodels.RuleMuts.WithFor(0),
				ngmodels.RuleMuts.WithNoNotificationSettings(),
				ngmodels.RuleMuts.WithLabels(tc.ruleLabels),
			).GenerateRef()

			resultLabels := tc.resultLabels
			if resultLabels == nil {
				resultLabels = data.Labels{}
			}
			extraLabels := state.GetRuleExtraLabels(log.NewNopLogger(), rule, "folder", true, featuremgmt.WithFeatures())

			writer := &capturingPrometheusWriter{frames: make(chan data.Frames, 1)}
			met := metrics.NewHistorianMetrics(prometheus.NewRegistry(), "test")
			backend := historian.NewRemotePrometheusBackend(historian.PrometheusConfig{
				DatasourceUID: "state-history-ds",
				MetricName:    "GRAFANA_ALERTS",
			}, writer, log.NewNopLogger(), met)
			manager := state.NewManager(state.ManagerCfg{
				Historian: backend,
				Clock:     clock.New(),
				Images:    &state.NoopImageService{},
				Tracer:    tracing.InitializeTracerForTest(),
				Log:       log.New("ngalert.state.manager"),
			}, state.NewNoopPersister())

			// Each evaluation rebuilds labels and sanitizes them in map iteration order.
			const attempts = 48
			var spoofed data.Labels
			for attempt := 0; attempt < attempts; attempt++ {
				evaluatedAt := now.Add(time.Duration(attempt) * time.Minute)
				transitions, err := manager.ProcessEvalResults(context.Background(), evaluatedAt, rule, eval.Results{{
					State:       eval.Alerting,
					Instance:    resultLabels,
					EvaluatedAt: evaluatedAt,
				}}, extraLabels, nil)
				require.NoError(t, err)
				require.NotEmpty(t, transitions)
				require.Equal(t, eval.Alerting, transitions[0].State.State)
				require.Equal(t, collisionRealUID, transitions[0].AlertRuleUID)

				for key, value := range tc.ruleLabels {
					if existing, reserved := extraLabels[key]; reserved {
						require.Equal(t, existing, transitions[0].Labels[key])
						continue
					}
					require.Contains(t, transitions[0].Labels, key, "rule label must reach alert state before history is written")
					require.Equal(t, value, transitions[0].Labels[key])
				}
				for key, value := range tc.resultLabels {
					if _, overridden := tc.ruleLabels[key]; overridden {
						continue
					}
					if _, reserved := extraLabels[key]; reserved {
						continue
					}
					require.Contains(t, transitions[0].Labels, key, "query result label must reach alert state before history is written")
					require.Equal(t, value, transitions[0].Labels[key])
				}

				select {
				case frames := <-writer.frames:
					require.NotEmpty(t, frames)
					for _, frame := range frames {
						require.NotEmpty(t, frame.Fields)
						labels := frame.Fields[0].Labels
						value, ok := frame.Fields[0].At(0).(float64)
						require.True(t, ok)
						if labels["grafana_rule_uid"] != collisionRealUID ||
							labels["alertname"] != collisionRealTitle ||
							labels["alertstate"] != "firing" ||
							labels["grafana_alertstate"] != "alerting" ||
							labels["grafana_folder"] != "folder" ||
							value != 1 {
							spoofed = labels.Copy()
						}
					}
				case <-time.After(5 * time.Second):
					t.Fatal("state history writer was not called")
				}
				if spoofed != nil {
					break
				}
			}

			require.Nilf(t, spoofed, "GRAFANA_ALERTS sample replaced system labels: %v", spoofed)
		})
	}
}
