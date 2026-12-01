package historian

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/annotationstest"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
)

func TestAnnotationServiceStoreSaveAttachesOnlyTheAuthorizedDashboard(t *testing.T) {
	const dashUID = "dash"
	const currentID = int64(10)

	save := func(t *testing.T, panel PanelKey) annotations.Item {
		dbs := dashboards.NewFakeDashboardService(t)
		dbs.On("GetDashboard", mock.Anything, mock.Anything).Return(&dashboards.Dashboard{ID: currentID, UID: dashUID, OrgID: 1}, nil).Once()
		repo := annotationstest.NewFakeAnnotationsRepo()
		store := NewAnnotationStore(repo, dbs, metrics.NewHistorianMetrics(prometheus.NewRegistry(), metrics.Subsystem))
		require.NoError(t, store.Save(context.Background(), &panel, []annotations.Item{{OrgID: 1, Text: "text"}}, 1, log.NewNopLogger()))
		items := repo.Items()
		require.Len(t, items, 1)
		for _, item := range items {
			return item
		}
		return annotations.Item{}
	}

	t.Run("attaches the dashboard that was authorized", func(t *testing.T) {
		item := save(t, NewPanelKey(1, dashUID, currentID, 7))
		require.Equal(t, dashUID, item.DashboardUID)
		require.Equal(t, currentID, item.DashboardID) // nolint: staticcheck
		require.Equal(t, int64(7), item.PanelID)
	})

	t.Run("does not attach a dashboard that replaced the authorized one", func(t *testing.T) {
		item := save(t, NewPanelKey(1, dashUID, currentID+1, 7))
		require.Empty(t, item.DashboardUID)
		require.Zero(t, item.DashboardID) // nolint: staticcheck
		require.Zero(t, item.PanelID)
	})

	t.Run("does not attach a dashboard link that was never authorized", func(t *testing.T) {
		item := save(t, NewPanelKey(1, dashUID, 0, 7))
		require.Empty(t, item.DashboardUID)
		require.Zero(t, item.DashboardID) // nolint: staticcheck
		require.Zero(t, item.PanelID)
	})
}
