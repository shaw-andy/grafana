package historian

import (
	"context"
	"fmt"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
)

type AnnotationService interface {
	Find(ctx context.Context, query *annotations.ItemQuery) ([]*annotations.ItemDTO, error)
	SaveMany(ctx context.Context, items []annotations.Item) error
}

type AnnotationServiceStore struct {
	svc        AnnotationService
	dashboards dashboards.DashboardService
	metrics    *metrics.Historian
}

func NewAnnotationStore(svc AnnotationService, dashboards dashboards.DashboardService, metrics *metrics.Historian) *AnnotationServiceStore {
	return &AnnotationServiceStore{
		svc:        svc,
		dashboards: dashboards,
		metrics:    metrics,
	}
}

func (s *AnnotationServiceStore) Save(ctx context.Context, panel *PanelKey, annotations []annotations.Item, orgID int64, logger log.Logger) error {
	if panel != nil {
		if s.isAuthorizedDashboard(ctx, panel, logger) {
			for i := range annotations {
				annotations[i].DashboardID = panel.dashID // nolint: staticcheck
				annotations[i].DashboardUID = panel.dashUID
				annotations[i].PanelID = panel.panelID
			}
		}
	}

	org := fmt.Sprint(orgID)
	s.metrics.WritesTotal.WithLabelValues(org, "annotations").Inc()
	s.metrics.TransitionsTotal.WithLabelValues(org).Add(float64(len(annotations)))
	if err := s.svc.SaveMany(ctx, annotations); err != nil {
		s.metrics.WritesFailed.WithLabelValues(org, "annotations").Inc()
		s.metrics.TransitionsFailed.WithLabelValues(org).Add(float64(len(annotations)))
		return fmt.Errorf("error saving alert annotation batch: %w", err)
	}
	return nil
}

// isAuthorizedDashboard reports whether the panel's dashboard UID belongs to the dashboard that was authorized
// when the rule was saved. A link that was never authorized, or a dashboard that was deleted and replaced under
// the same UID, does not match. The lookup is not cached because a cached ID would hide such a replacement.
func (s *AnnotationServiceStore) isAuthorizedDashboard(ctx context.Context, panel *PanelKey, logger log.Logger) bool {
	if s.dashboards == nil {
		return false
	}
	dash, err := identity.WithServiceIdentityFn(ctx, panel.orgID, func(ctx context.Context) (*dashboards.Dashboard, error) {
		return s.dashboards.GetDashboard(ctx, &dashboards.GetDashboardQuery{UID: panel.dashUID, OrgID: panel.orgID})
	})
	if err != nil {
		logger.Error("Error getting dashboard for alert annotation, the annotation will not be attached to it", "dashboardUID", panel.dashUID, "error", err)
		return false
	}
	if dash == nil || dash.UID != panel.dashUID || panel.dashID == 0 || dash.ID != panel.dashID {
		logger.Warn("Dashboard is not the one authorized for the alert rule, the annotation will not be attached to it", "dashboardUID", panel.dashUID, "authorizedDashboardID", panel.dashID)
		return false
	}
	return true
}

func (s *AnnotationServiceStore) Find(ctx context.Context, query *annotations.ItemQuery) ([]*annotations.ItemDTO, error) {
	return s.svc.Find(ctx, query)
}
