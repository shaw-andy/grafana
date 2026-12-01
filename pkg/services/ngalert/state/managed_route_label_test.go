package state

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	amv2 "github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/alertmanager/dispatch"
	"github.com/stretchr/testify/require"

	alertingNotify "github.com/grafana/alerting/notify"

	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/expr/mathexp"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	testdatasource "github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource"
	"github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource/kinds"
)

const (
	restrictedPolicy   = "restricted-policy"
	restrictedReceiver = "restricted-contacts"
	defaultReceiver    = "default-contacts"
)

// TestQueryLabelDoesNotSelectNamedNotificationPolicy follows a series label from a
// query the rule evaluates through reduction, thresholding, state, and Alertmanager
// routing. The managed-route label must not select the named policy.
func TestQueryLabelDoesNotSelectNamedNotificationPolicy(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	appURL := &url.URL{Scheme: "http", Host: "localhost:3000"}
	rule := ngmodels.RuleGen.With(
		ngmodels.RuleGen.WithNoNotificationSettings(),
		ngmodels.RuleGen.WithAnnotations(data.Labels{"summary": "cpu saturated"}),
	).GenerateRef()

	frame := testdatasource.RandomWalk(backend.DataQuery{
		RefID: "A",
		TimeRange: backend.TimeRange{
			From: now.Add(-time.Minute),
			To:   now,
		},
		Interval: 10 * time.Second,
	}, kinds.TestDataQuery{
		Labels:     `{` + ngmodels.NamedRouteLabel + `="` + restrictedPolicy + `", host="web-1"}`,
		StartValue: 10,
		Min:        new(float64(1)),
	}, 0)
	series, err := mathexp.SeriesFromFrame(frame)
	require.NoError(t, err)
	require.Equal(t, restrictedPolicy, series.GetLabels()[ngmodels.NamedRouteLabel])

	tracer := tracing.NewNoopTracerService()
	reduce, err := expr.NewReduceCommand("B", mathexp.ReducerLast, "A", nil)
	require.NoError(t, err)
	reduced, err := reduce.Execute(context.Background(), now, mathexp.Vars{
		"A": {Values: mathexp.Values{series}},
	}, tracer, nil)
	require.NoError(t, err)

	threshold, err := expr.NewThresholdCommand("C", "B", expr.ThresholdIsAbove, []float64{0})
	require.NoError(t, err)
	fired, err := threshold.Execute(context.Background(), now, mathexp.Vars{
		"B": reduced,
	}, tracer, nil)
	require.NoError(t, err)
	number, ok := fired.Values[0].(mathexp.Number)
	require.True(t, ok)
	require.Equal(t, restrictedPolicy, number.GetLabels()[ngmodels.NamedRouteLabel])

	results := eval.EvaluateAlert(&backend.QueryDataResponse{Responses: backend.Responses{
		"C": {Frames: data.Frames{number.AsDataFrame()}},
	}}, ngmodels.Condition{Condition: "C"}, now, now)
	require.Len(t, results, 1)
	require.Equal(t, eval.Alerting, results[0].State)
	require.Equal(t, restrictedPolicy, results[0].Instance[ngmodels.NamedRouteLabel])
	require.Equal(t, "web-1", results[0].Instance["host"])

	extra := GetRuleExtraLabels(log.New("test"), rule, "folder", false, featuremgmt.WithFeatures())
	require.NotContains(t, extra, ngmodels.NamedRouteLabel)
	st := newState(context.Background(), log.New("test"), rule, results[0], extra, appURL, 0, nil)
	alert := StateToPostableAlert(StateTransition{State: st, PreviousState: eval.Normal}, appURL)
	require.Equal(t, "cpu saturated", string(alert.Annotations["summary"]))
	require.Equal(t, "web-1", string(alert.Labels["host"]))

	receiver := receiverForAlert(t, alert)
	require.Equal(t, defaultReceiver, receiver)
	require.NotContains(t, alert.Labels, ngmodels.NamedRouteLabel)
}

// TestNotificationSettingsStillSelectNamedPolicy keeps the server-side label that
// notification settings add. That label is what routes an alert to a named policy.
func TestNotificationSettingsStillSelectNamedPolicy(t *testing.T) {
	now := time.Now()
	appURL := &url.URL{Scheme: "http", Host: "localhost:3000"}
	rule := ngmodels.RuleGen.With(
		ngmodels.RuleGen.WithPolicyRouting(ngmodels.PolicyRouting{Policy: restrictedPolicy}),
	).GenerateRef()
	extra := GetRuleExtraLabels(log.New("test"), rule, "folder", false, featuremgmt.WithFeatures())
	require.Equal(t, restrictedPolicy, extra[ngmodels.NamedRouteLabel])

	st := newState(context.Background(), log.New("test"), rule, eval.Result{
		State:       eval.Alerting,
		Instance:    data.Labels{"host": "web-1"},
		EvaluatedAt: now,
	}, extra, appURL, 0, nil)
	alert := StateToPostableAlert(StateTransition{State: st, PreviousState: eval.Normal}, appURL)
	require.Equal(t, restrictedPolicy, string(alert.Labels[ngmodels.NamedRouteLabel]))
	require.Equal(t, restrictedReceiver, receiverForAlert(t, alert))
}

func receiverForAlert(t *testing.T, alert *amv2.PostableAlert) string {
	t.Helper()
	converted, validationErr := alertingNotify.PostableAlertsToAlertmanagerAlerts(amv2.PostableAlerts{alert}, time.Now())
	require.Nil(t, validationErr)
	require.Len(t, converted, 1)

	root := legacy_storage.WithManagedRoutes(&v1.Route{Receiver: defaultReceiver}, map[string]*v1.Route{
		restrictedPolicy: {Receiver: restrictedReceiver},
	})
	route := dispatch.NewRoute(notifier.RouteToAPI(root).AsAMRoute(), nil)
	matches := route.Match(converted[0].Labels)
	require.NotEmpty(t, matches)
	return matches[0].RouteOpts.Receiver
}
