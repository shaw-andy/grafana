package annotationsimpl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/testutil"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	tutil "github.com/grafana/grafana/pkg/util/testutil"
)

func TestIntegrationFindBoundsDashboardPages(t *testing.T) {
	tutil.SkipIntegrationTestInShortMode(t)

	sql := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500

	pages := testutil.NewPagingDashboardSearch()
	pages.SetSafetyBound(32)
	repo := ProvideService(sql, cfg, featuremgmt.WithFeatures(), tagimpl.ProvideService(sql), tracing.InitializeTracerForTest(), nil, pages, nil)

	const orgID int64 = 1
	// Matches an unscoped search, but its dashboard is not visible to the
	// viewer, so no page of visible dashboards returns it.
	otherDashboard := &annotations.Item{OrgID: orgID, DashboardID: 424242, DashboardUID: "not-visible", Text: "other dashboard", Epoch: 1}
	require.NoError(t, repo.Save(context.Background(), otherDashboard))

	viewer := &user.SignedInUser{
		UserID:  2,
		OrgID:   orgID,
		OrgRole: org.RoleViewer,
		Permissions: map[int64]map[string][]string{
			orgID: {accesscontrol.ActionAnnotationsRead: {accesscontrol.ScopeAnnotationsTypeOrganization, dashboards.ScopeDashboardsAll}},
		},
	}

	// Both catalogs span several default-sized pages of 1000 dashboards.
	searches := func(t *testing.T, catalog int, query annotations.ItemQuery) int {
		t.Helper()
		pages.SetCatalog(testutil.VisibleDashboards(orgID, catalog))
		pages.ResetCounts()
		query.OrgID = orgID
		query.SignedInUser = viewer
		_, err := repo.Find(context.Background(), &query)
		require.NoError(t, err)
		for _, limit := range pages.Limits() {
			require.Less(t, limit, int64(catalog))
		}
		return pages.Calls()
	}

	t.Run("small limit does not scan more pages for a larger catalog", func(t *testing.T) {
		query := annotations.ItemQuery{Limit: 1}
		smallCatalog := searches(t, 2000, query)
		largeCatalog := searches(t, 4000, query)
		require.Positive(t, largeCatalog)
		require.LessOrEqual(t, largeCatalog, smallCatalog)
	})

	t.Run("lookup by id of a dashboard annotation searches only that dashboard", func(t *testing.T) {
		query := annotations.ItemQuery{AnnotationID: otherDashboard.ID}
		require.LessOrEqual(t, searches(t, 2000, query), 1)
		require.LessOrEqual(t, searches(t, 4000, query), 1)
	})

	t.Run("lookup by id of an organization annotation searches no dashboards", func(t *testing.T) {
		orgAnnotation := &annotations.Item{OrgID: orgID, Text: "organization", Epoch: 1}
		require.NoError(t, repo.Save(context.Background(), orgAnnotation))

		pages.SetCatalog(testutil.VisibleDashboards(orgID, 4000))
		pages.ResetCounts()
		found, err := repo.Find(context.Background(), &annotations.ItemQuery{OrgID: orgID, AnnotationID: orgAnnotation.ID, SignedInUser: viewer})
		require.NoError(t, err)
		require.Len(t, found, 1)
		require.Equal(t, orgAnnotation.ID, found[0].ID)
		require.Zero(t, pages.Calls())
	})

	t.Run("a single dashboard stays on that dashboard", func(t *testing.T) {
		visible := testutil.VisibleDashboards(orgID, 1)[0]
		require.NoError(t, repo.Save(context.Background(), &annotations.Item{OrgID: orgID, DashboardID: visible.ID, DashboardUID: visible.UID, Text: "visible dashboard", Epoch: 2}))

		pages.SetCatalog(testutil.VisibleDashboards(orgID, 3000))
		pages.ResetCounts()
		found, err := repo.Find(context.Background(), &annotations.ItemQuery{OrgID: orgID, DashboardUID: visible.UID, Limit: 1, SignedInUser: viewer})
		require.NoError(t, err)
		require.NotEmpty(t, found)
		require.LessOrEqual(t, pages.Calls(), 1)
	})
}
