package model

import (
	"context"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
)

// RuleMeta is the metadata about a rule that is needed by state history.
type RuleMeta struct {
	ID           int64
	OrgID        int64
	UID          string
	Title        string
	Group        string
	NamespaceUID string
	DashboardUID string
	// DashboardID is the internal ID of the dashboard that was authorized for DashboardUID when the rule was saved.
	// It is 0 if the link was never authorized, in which case nothing may be attached to the dashboard.
	DashboardID int64
	PanelID     int64
	Condition   string
}

func NewRuleMeta(r *models.AlertRule, logger log.Logger) RuleMeta {
	meta := RuleMeta{
		ID:           r.ID,
		OrgID:        r.OrgID,
		UID:          r.UID,
		Title:        r.Title,
		Group:        r.RuleGroup,
		NamespaceUID: r.NamespaceUID,
		Condition:    r.Condition,
	}
	if r.DashboardUID != nil && *r.DashboardUID != "" && r.PanelID != nil {
		meta.DashboardUID = *r.DashboardUID
		meta.PanelID = *r.PanelID
		if dashID, ok := r.AuthorizedDashboardID(); ok {
			meta.DashboardID = dashID
		} else {
			logger.Debug("Rule links a dashboard that was not authorized when the rule was saved", "ruleUID", r.UID, "dashboardUID", meta.DashboardUID)
		}
	}
	return meta
}

func WithRuleData(ctx context.Context, rule RuleMeta) context.Context {
	return models.WithRuleKey(ctx, models.AlertRuleKey{OrgID: rule.OrgID, UID: rule.UID})
}
