package accesscontrol

import (
	"context"
	"errors"
	"fmt"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

type DashboardGetter interface {
	GetDashboard(ctx context.Context, query *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error)
}

// AuthorizeDashboardPanels checks every rule that links a dashboard panel: the dashboard must exist, contain the panel,
// and the user must be allowed to create annotations on it, because state history writes the rule's title and labels
// to that dashboard as annotations. The internal ID of the dashboard that passed the check is recorded on the rule,
// so state history annotates only that dashboard and not one that later takes over the same UID.
// Any recorded ID that a rule already carries is discarded.
func (r *RuleService) AuthorizeDashboardPanels(ctx context.Context, user identity.Requester, rules ...*models.AlertRule) error {
	return r.authorizeDashboardPanels(ctx, user, false, rules)
}

// AuthorizeExistingDashboardPanels works like AuthorizeDashboardPanels, except that a link to a dashboard or panel
// that does not exist is left unauthorized instead of being rejected, so state history does not annotate it.
// File provisioning uses it because alert rules are provisioned before the dashboards they link to,
// and it authorizes the links again on every provisioning run.
func (r *RuleService) AuthorizeExistingDashboardPanels(ctx context.Context, user identity.Requester, rules ...*models.AlertRule) error {
	return r.authorizeDashboardPanels(ctx, user, true, rules)
}

func (r *RuleService) authorizeDashboardPanels(ctx context.Context, user identity.Requester, skipMissing bool, rules []*models.AlertRule) error {
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		rule.SetAuthorizedDashboardID(0)
		if rule.DashboardUID == nil || *rule.DashboardUID == "" {
			continue
		}
		if rule.PanelID == nil {
			return fmt.Errorf("%w: rule '%s' links dashboard %s without a panel", models.ErrAlertRuleFailedValidation, rule.Title, *rule.DashboardUID)
		}
		dash, err := r.getDashboard(ctx, rule.OrgID, *rule.DashboardUID)
		if err != nil {
			if errors.Is(err, dashboards.ErrDashboardNotFound) {
				if skipMissing {
					logger.Warn("Alert rule links a dashboard that does not exist, state history will not annotate it", "ruleUID", rule.UID, "dashboardUID", *rule.DashboardUID)
					continue
				}
				return fmt.Errorf("%w: rule '%s' links dashboard %s, which does not exist", models.ErrAlertRuleFailedValidation, rule.Title, *rule.DashboardUID)
			}
			return fmt.Errorf("failed to get dashboard %s linked by rule '%s': %w", *rule.DashboardUID, rule.Title, err)
		}
		if dash.ID == 0 {
			return fmt.Errorf("dashboard %s linked by rule '%s' has no internal ID", dash.UID, rule.Title)
		}
		if !dashboardHasPanel(dash.Data, *rule.PanelID) {
			if skipMissing {
				logger.Warn("Alert rule links a panel that is not on the dashboard, state history will not annotate it", "ruleUID", rule.UID, "dashboardUID", dash.UID, "panelID", *rule.PanelID)
				continue
			}
			return fmt.Errorf("%w: rule '%s' links panel %d, which is not on dashboard %s", models.ErrAlertRuleFailedValidation, rule.Title, *rule.PanelID, dash.UID)
		}
		evaluator := accesscontrol.EvalPermission(accesscontrol.ActionAnnotationsCreate, dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dash.UID))
		if err := r.HasAccessOrError(ctx, user, evaluator, func() string {
			return fmt.Sprintf("link alert rule '%s' to dashboard %s, which requires creating annotations on it", rule.Title, dash.UID)
		}); err != nil {
			return err
		}
		rule.SetAuthorizedDashboardID(dash.ID)
	}
	return nil
}

func (r *RuleService) getDashboard(ctx context.Context, orgID int64, uid string) (*dashboards.Dashboard, error) {
	if r.dashboards == nil {
		return nil, errors.New("dashboard lookup is not configured")
	}
	dash, err := identity.WithServiceIdentityFn(ctx, orgID, func(ctx context.Context) (*dashboards.Dashboard, error) {
		return r.dashboards.GetDashboard(ctx, &dashboards.GetDashboardQuery{UID: uid, OrgID: orgID})
	})
	if err != nil {
		return nil, err
	}
	if dash == nil || dash.UID != uid {
		return nil, dashboards.ErrDashboardNotFound
	}
	return dash, nil
}

func dashboardHasPanel(data *simplejson.Json, panelID int64) bool {
	if data == nil {
		return false
	}
	if panelsContain(data.Get("panels").MustArray(), panelID) {
		return true
	}
	for _, row := range data.Get("rows").MustArray() {
		if panelsContain(simplejson.NewFromAny(row).Get("panels").MustArray(), panelID) {
			return true
		}
	}
	for _, element := range data.Get("elements").MustMap() {
		if id, err := simplejson.NewFromAny(element).GetPath("spec", "id").Int64(); err == nil && id == panelID {
			return true
		}
	}
	return false
}

func panelsContain(panels []any, panelID int64) bool {
	for _, p := range panels {
		panel := simplejson.NewFromAny(p)
		if id, err := panel.Get("id").Int64(); err == nil && id == panelID {
			return true
		}
		if panelsContain(panel.Get("panels").MustArray(), panelID) {
			return true
		}
	}
	return false
}
