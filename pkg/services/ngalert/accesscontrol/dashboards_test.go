package accesscontrol

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

type dashboardGetterFake map[string]*dashboards.Dashboard

func (f dashboardGetterFake) GetDashboard(_ context.Context, q *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
	if d, ok := f[q.UID]; ok {
		return d, nil
	}
	return nil, dashboards.ErrDashboardNotFound
}

func TestAuthorizeDashboardPanels(t *testing.T) {
	dashWithPanels := func(id int64, uid string, data string) *dashboards.Dashboard {
		j, err := simplejson.NewJson([]byte(data))
		require.NoError(t, err)
		return &dashboards.Dashboard{ID: id, UID: uid, OrgID: 1, Data: j}
	}
	getter := dashboardGetterFake{
		"allowed": dashWithPanels(10, "allowed", `{"panels":[{"id":1},{"id":2,"type":"row","collapsed":true,"panels":[{"id":7}]}]}`),
		"denied":  dashWithPanels(20, "denied", `{"panels":[{"id":7}]}`),
		"legacy":  dashWithPanels(30, "legacy", `{"rows":[{"panels":[{"id":7}]}]}`),
		"v2":      dashWithPanels(40, "v2", `{"elements":{"panel-7":{"kind":"Panel","spec":{"id":7}}}}`),
	}
	user := createUserWithPermissions(map[string][]string{
		accesscontrol.ActionAnnotationsCreate: {
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID("allowed"),
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID("legacy"),
			dashboards.ScopeDashboardsProvider.GetResourceScopeUID("v2"),
		},
	})
	svc := NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures()), getter)

	ruleFor := func(dashUID string, panelID int64, annotations map[string]string) *models.AlertRule {
		rule := models.RuleGen.With(models.RuleGen.WithOrgID(1)).GenerateRef()
		rule.Annotations = annotations
		rule.DashboardUID = &dashUID
		rule.PanelID = &panelID
		return rule
	}

	t.Run("records the ID of an authorized dashboard and discards a client supplied one", func(t *testing.T) {
		for uid, id := range map[string]string{"allowed": "10", "legacy": "30", "v2": "40"} {
			rule := ruleFor(uid, 7, map[string]string{models.DashboardIDAnnotation: "20", "summary": "s"})
			require.NoError(t, svc.AuthorizeDashboardPanels(context.Background(), user, rule))
			require.Equal(t, id, rule.Annotations[models.DashboardIDAnnotation])
			require.Equal(t, "s", rule.Annotations["summary"])
		}
	})

	t.Run("rejects a dashboard the user cannot annotate", func(t *testing.T) {
		rule := ruleFor("denied", 7, nil)
		err := svc.AuthorizeDashboardPanels(context.Background(), user, rule)
		require.ErrorIs(t, err, ErrAuthorizationBase)
		require.NotContains(t, rule.Annotations, models.DashboardIDAnnotation)
	})

	t.Run("rejects an unknown dashboard", func(t *testing.T) {
		err := svc.AuthorizeDashboardPanels(context.Background(), user, ruleFor("missing", 7, nil))
		require.ErrorIs(t, err, models.ErrAlertRuleFailedValidation)
	})

	t.Run("rejects a panel that is not on the dashboard", func(t *testing.T) {
		err := svc.AuthorizeDashboardPanels(context.Background(), user, ruleFor("allowed", 999, nil))
		require.ErrorIs(t, err, models.ErrAlertRuleFailedValidation)
	})

	t.Run("existing-only variant leaves missing dashboards and panels unauthorized", func(t *testing.T) {
		for _, rule := range []*models.AlertRule{
			ruleFor("missing", 7, map[string]string{models.DashboardIDAnnotation: "20"}),
			ruleFor("allowed", 999, map[string]string{models.DashboardIDAnnotation: "20"}),
		} {
			require.NoError(t, svc.AuthorizeExistingDashboardPanels(context.Background(), user, rule))
			require.NotContains(t, rule.Annotations, models.DashboardIDAnnotation)
		}

		err := svc.AuthorizeExistingDashboardPanels(context.Background(), user, ruleFor("denied", 7, nil))
		require.ErrorIs(t, err, ErrAuthorizationBase)

		rule := ruleFor("allowed", 7, nil)
		require.NoError(t, svc.AuthorizeExistingDashboardPanels(context.Background(), user, rule))
		require.Equal(t, "10", rule.Annotations[models.DashboardIDAnnotation])
	})

	t.Run("removes a client supplied ID from a rule without a dashboard", func(t *testing.T) {
		rule := models.RuleGen.With(models.RuleGen.WithOrgID(1), models.RuleGen.WithAnnotation(models.DashboardIDAnnotation, "20")).GenerateRef()
		rule.DashboardUID = nil
		rule.PanelID = nil
		require.NoError(t, svc.AuthorizeDashboardPanels(context.Background(), user, rule))
		require.NotContains(t, rule.Annotations, models.DashboardIDAnnotation)
	})
}
