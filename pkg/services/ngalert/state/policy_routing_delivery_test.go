package state

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/alertmanager/dispatch"
	"github.com/stretchr/testify/require"

	alertingNotify "github.com/grafana/alerting/notify"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
)

func TestPolicyRoutingFiresToThatPolicysReceiver(t *testing.T) {
	route := alertRouteForPolicyTest(t)
	appURL := &url.URL{Scheme: "http", Host: "localhost:3000", Path: "/"}
	logger := log.New("test")
	now := time.Now()

	t.Run("notification settings policy label selects that policy receiver", func(t *testing.T) {
		rule := ngmodels.RuleGen.With(
			ngmodels.RuleGen.WithPolicyRouting(ngmodels.PolicyRouting{Policy: "restricted-policy"}),
		).GenerateRef()
		receiver := receiverForFiredRule(t, route, rule, appURL, logger, now)
		require.Equal(t, "restricted-receiver", receiver)
	})

	t.Run("a different policy selects its own receiver", func(t *testing.T) {
		rule := ngmodels.RuleGen.With(
			ngmodels.RuleGen.WithPolicyRouting(ngmodels.PolicyRouting{Policy: "sibling-policy"}),
		).GenerateRef()
		receiver := receiverForFiredRule(t, route, rule, appURL, logger, now)
		require.Equal(t, "sibling-receiver", receiver)
	})

	t.Run("a caller-supplied managed route label selects that policy receiver", func(t *testing.T) {
		rule := ngmodels.RuleGen.With(ngmodels.RuleGen.WithNoNotificationSettings()).GenerateRef()
		rule.Labels = map[string]string{ngmodels.NamedRouteLabel: "restricted-policy"}
		receiver := receiverForFiredRule(t, route, rule, appURL, logger, now)
		require.Equal(t, "restricted-receiver", receiver)
	})

	t.Run("without the marker the default receiver is used", func(t *testing.T) {
		rule := ngmodels.RuleGen.With(ngmodels.RuleGen.WithNoNotificationSettings()).GenerateRef()
		receiver := receiverForFiredRule(t, route, rule, appURL, logger, now)
		require.Equal(t, "default-receiver", receiver)
	})
}

func receiverForFiredRule(t *testing.T, route *dispatch.Route, rule *ngmodels.AlertRule, appURL *url.URL, logger log.Logger, now time.Time) string {
	t.Helper()
	extra := GetRuleExtraLabels(logger, rule, "folder", true, featuremgmt.WithFeatures())
	st := newState(context.Background(), logger, rule, eval.Result{
		State:       eval.Alerting,
		EvaluatedAt: now,
		Instance:    map[string]string{},
	}, extra, appURL, 0, nil)
	st.SetAlerting("", now, now.Add(time.Minute))

	postable := StateToPostableAlert(StateTransition{State: st, PreviousState: eval.Normal}, appURL)
	alerts, validationErr := alertingNotify.PostableAlertsToAlertmanagerAlerts(models.PostableAlerts{postable}, now)
	require.Nil(t, validationErr)
	require.Len(t, alerts, 1)

	matches := route.Match(alerts[0].Labels)
	require.NotEmpty(t, matches)
	return matches[0].RouteOpts.Receiver
}

func alertRouteForPolicyTest(t *testing.T) *dispatch.Route {
	t.Helper()
	raw := []byte(`{
		"alertmanager_config": {
			"route": {"receiver": "default-receiver"},
			"receivers": [
				{"name": "default-receiver"},
				{"name": "restricted-receiver"},
				{"name": "sibling-receiver"}
			]
		},
		"managed_routes": {
			"restricted-policy": {"receiver": "restricted-receiver"},
			"sibling-policy": {"receiver": "sibling-receiver"}
		}
	}`)
	cfg, err := notifier.Load(raw)
	require.NoError(t, err)
	cfg.AlertmanagerConfig.Route = legacy_storage.WithManagedRoutes(cfg.AlertmanagerConfig.Route, cfg.ManagedRoutes)
	notifications, err := notifier.PostableAPIConfigToNotificationsConfiguration(*cfg, alertingNotify.DynamicLimits{})
	require.NoError(t, err)
	return dispatch.NewRoute(notifications.RoutingTree.AsAMRoute(), nil)
}
