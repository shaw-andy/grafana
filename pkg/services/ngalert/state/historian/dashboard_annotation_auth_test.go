package historian

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/state"
	history_model "github.com/grafana/grafana/pkg/services/ngalert/state/historian/model"
)

// logoutImageTitle is the rule title the panel tooltip would render. textUtil.sanitize
// keeps an image tag whose source is the logout path.
const logoutImageTitle = `<img src="/logout">`

// capturingAnnotationService records the annotations AnnotationServiceStore.Save persists.
type capturingAnnotationService struct {
	items []annotations.Item
}

func (c *capturingAnnotationService) Find(context.Context, *annotations.ItemQuery) ([]*annotations.ItemDTO, error) {
	return nil, nil
}

func (c *capturingAnnotationService) SaveMany(_ context.Context, items []annotations.Item) error {
	c.items = append([]annotations.Item(nil), items...)
	return nil
}

func TestRecordAttachesOnlyTheDashboardAuthorizedOnTheRule(t *testing.T) {
	const (
		authorizedUID = "auth-dash"
		otherUID      = "other-dash"
		authorizedID  = int64(10)
		otherID       = int64(20)
		panelID       = int64(7)
	)

	dbs := dashboards.NewFakeDashboardService(t)
	dbs.On("GetDashboard", mock.Anything, mock.Anything).Return(func(_ context.Context, q *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
		switch q.UID {
		case authorizedUID:
			return &dashboards.Dashboard{ID: authorizedID, UID: authorizedUID, OrgID: q.OrgID}, nil
		case otherUID:
			return &dashboards.Dashboard{ID: otherID, UID: otherUID, OrgID: q.OrgID}, nil
		default:
			return nil, dashboards.ErrDashboardNotFound
		}
	})

	captured := &capturingAnnotationService{}
	store := NewAnnotationStore(captured, dbs, metrics.NewHistorianMetrics(prometheus.NewRegistry(), metrics.Subsystem))
	backend := NewAnnotationBackend(log.NewNopLogger(), store, nil, metrics.NewHistorianMetrics(prometheus.NewRegistry(), metrics.Subsystem), nil, 500)

	// DashboardUID and PanelID are the pair copied onto the rule when it is saved.
	// The annotation map is what the state-history writer reads again at transition time.
	// They name different dashboards here, which is what happens when the value used
	// for the permission check is not the value later attached to the annotation.
	authorizedPanel := panelID
	authorizedDashboard := authorizedUID
	rule := &ngmodels.AlertRule{
		ID:           41,
		OrgID:        1,
		UID:          "rule-1",
		Title:        logoutImageTitle,
		NamespaceUID: "rules-folder",
		RuleGroup:    "group",
		Condition:    "A",
		DashboardUID: &authorizedDashboard,
		PanelID:      &authorizedPanel,
		Annotations: map[string]string{
			ngmodels.DashboardUIDAnnotation: otherUID,
			ngmodels.PanelIDAnnotation:      "9",
		},
	}

	err := <-backend.Record(context.Background(), history_model.NewRuleMeta(rule, log.NewNopLogger()), []state.StateTransition{{
		PreviousState: eval.Normal,
		State: &state.State{
			OrgID:              1,
			State:              eval.Alerting,
			LastEvaluationTime: time.Unix(1_700_000_000, 0),
		},
	}})
	require.NoError(t, err)
	require.NotEmpty(t, captured.items)

	for _, item := range captured.items {
		require.Contains(t, item.Text, logoutImageTitle)
		require.NotEqual(t, otherUID, item.DashboardUID, "state history attached the annotation to a dashboard that was not the one copied onto the rule at save time")
		require.NotEqual(t, otherID, item.DashboardID)
		if item.DashboardUID != "" || item.DashboardID != 0 || item.PanelID != 0 {
			require.Equal(t, authorizedUID, item.DashboardUID)
			require.Equal(t, authorizedID, item.DashboardID)
			require.Equal(t, panelID, item.PanelID)
		}
	}
}
