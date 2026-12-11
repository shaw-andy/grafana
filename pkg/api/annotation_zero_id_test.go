package api

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

func TestLegacyAnnotationIDZeroDoesNotBulkDelete(t *testing.T) {
	sqlDB := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 150

	const (
		orgID      = int64(1)
		ownedUID   = "owned-dash"
		ownedID    = int64(10)
		ownedEpoch = int64(9_000_000_000_000)
	)

	dashSvc := &dashboards.FakeDashboardService{}
	dashSvc.On("SearchDashboards", mock.Anything, mock.Anything).Return(model.HitList{
		{UID: ownedUID, ID: ownedID},
	}, nil)
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(&dashboards.Dashboard{
		ID:    ownedID,
		UID:   ownedUID,
		OrgID: orgID,
	}, nil)

	repo := annotationsimpl.ProvideService(
		sqlDB,
		cfg,
		featuremgmt.WithFeatures(),
		tagimpl.ProvideService(sqlDB),
		tracing.InitializeTracerForTest(),
		nil,
		dashSvc,
		nil,
	)

	require.NoError(t, repo.Save(context.Background(), &annotations.Item{
		OrgID:        orgID,
		UserID:       7,
		DashboardID:  ownedID,
		DashboardUID: ownedUID,
		PanelID:      3,
		Text:         "owned-note",
		Epoch:        ownedEpoch,
	}))
	require.NoError(t, repo.Save(context.Background(), &annotations.Item{
		OrgID:  orgID,
		UserID: 1,
		Text:   "org-shared",
		Epoch:  ownedEpoch - 10,
		Tags:   []string{"shared"},
	}))
	require.NoError(t, repo.Save(context.Background(), &annotations.Item{
		OrgID:   orgID,
		UserID:  1,
		AlertID: 55,
		Text:    "alert-note",
		Epoch:   ownedEpoch - 20,
	}))

	before := legacyAnnotationTexts(t, sqlDB)

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.annotationsRepo = repo
		hs.Features = featuremgmt.WithFeatures()
		hs.DashboardService = dashSvc
		hs.folderService = &foldertest.FakeService{}
		hs.AccessControl = acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
		hs.AccessControl.RegisterScopeAttributeResolver(AnnotationTypeScopeResolver(repo, hs.Features, dashSvc, hs.folderService))
	})

	scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(ownedUID)
	user := authedUserWithPermissions(7, orgID, []accesscontrol.Permission{
		{Action: accesscontrol.ActionAnnotationsRead, Scope: scope},
		{Action: accesscontrol.ActionAnnotationsDelete, Scope: scope},
	})
	req := webtest.RequestWithSignedInUser(server.NewRequest(http.MethodDelete, "/api/annotations/0", nil), user)
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(res.Body)
	require.NoError(t, res.Body.Close())

	require.Equal(t, before, legacyAnnotationTexts(t, sqlDB), "DELETE /api/annotations/0 removed annotations the caller was not allowed to delete; status=%d body=%s", res.StatusCode, body)
	require.NotEqual(t, http.StatusOK, res.StatusCode, "DELETE /api/annotations/0 body=%s", body)
}

func legacyAnnotationTexts(t *testing.T, sqlDB db.DB) []string {
	t.Helper()
	var rows []struct {
		Text string `xorm:"text"`
	}
	err := sqlDB.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL("SELECT text FROM annotation ORDER BY text").Find(&rows)
	})
	require.NoError(t, err)
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Text)
	}
	return out
}
