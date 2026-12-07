package annotation_test

import (
	"context"
	"database/sql"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/api"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/registry/apps/annotation"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	annotationac "github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// A dashboard annotation saved by the app-platform legacy-sql adapter must not
// be readable or removable as an organization annotation. Organization
// annotations are rows with no dashboard, and Viewers can read those by default.
func TestIntegrationAppPlatformDashboardAnnotationIsNotOrganizationScoped(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // same harness as the other annotation integration tests

	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 500
	cfg.AnnotationCleanupJobBatchSize = 100

	const (
		orgID            int64 = 1
		restrictedUID          = "restricted-dash"
		restrictedDashID int64 = 77
		secretPanelID    int64 = 42
		secretText             = "bridge outage on restricted dashboard"
		orgText                = "planned org maintenance"
		cleanupSecret          = "restricted dashboard note pending retention"
		cleanupOrg             = "old organization annotation"
		deleteSecret           = "restricted dashboard note with no panel"
		deleteOrg              = "organization annotation on panel zero"
	)

	dashSvc := dashboards.NewFakeDashboardService(t)
	dashSvc.On("SearchDashboards", mock.Anything, mock.Anything).
		Return(func(_ context.Context, query *dashboards.FindPersistedDashboardsQuery) (model.HitList, error) {
			return dashboardsVisibleTo(query, restrictedUID, restrictedDashID), nil
		}).Maybe()
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).
		Return(&dashboards.Dashboard{ID: restrictedDashID, UID: restrictedUID, OrgID: orgID}, nil).Maybe()

	features := featuremgmt.WithFeatures()
	xormStore := annotationsimpl.NewXormStore(cfg, log.New("annotation.test"), sqlStore, tagimpl.ProvideService(sqlStore), nil)
	repo := annotationsimpl.NewRepositoryImpl(
		annotationac.NewAuthService(sqlStore, features, dashSvc, cfg),
		features,
		xormStore,
		xormStore,
	)
	adapter := annotation.NewSQLAdapter(repo, nil, annotations.CleanupSettings{})

	creator := &user.SignedInUser{UserID: 10, OrgID: orgID}
	ctx := identity.WithRequester(context.Background(), creator)

	secretPanel := secretPanelID
	secretUID := restrictedUID
	created, err := adapter.Create(ctx, &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
		Spec: annotationV0.AnnotationSpec{
			Text:         secretText,
			Time:         1_700_000_000_000,
			DashboardUID: &secretUID,
			PanelID:      &secretPanel,
			Tags:         []string{"bridge", "sev:1"},
		},
	})
	require.NoError(t, err)
	secretID := annotationNameID(t, created.Name)

	require.NoError(t, repo.Save(ctx, &annotations.Item{
		OrgID: orgID,
		Text:  orgText,
		Epoch: 1_700_000_000_100,
		Tags:  []string{"maintenance"},
	}))

	// Same storage path, used for organization-wide cleanup and for the
	// legacy mass-delete of organization annotations (dashboard id 0, panel 0).
	for _, spec := range []struct {
		text    string
		panelID int64
	}{
		{text: cleanupSecret, panelID: 3},
		{text: deleteSecret, panelID: 0},
	} {
		panel := spec.panelID
		_, err := adapter.Create(ctx, &annotationV0.Annotation{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
			Spec: annotationV0.AnnotationSpec{
				Text:         spec.text,
				Time:         1_700_000_000_200,
				DashboardUID: &secretUID,
				PanelID:      &panel,
				Tags:         []string{"bridge"},
			},
		})
		require.NoError(t, err)
	}
	require.NoError(t, repo.Save(ctx, &annotations.Item{OrgID: orgID, Text: cleanupOrg, Epoch: 1_700_000_000_300}))
	require.NoError(t, repo.Save(ctx, &annotations.Item{OrgID: orgID, Text: deleteOrg, Epoch: 1_700_000_000_400}))

	storedID, storedUID := storedDashboardRef(t, sqlStore, secretText)
	t.Logf("app-platform annotation stored dashboard_id=%v dashboard_uid=%v", storedID, storedUID)

	// Viewer has the built-in organization annotation read grant and no dashboard access.
	viewer := &user.SignedInUser{
		UserID: 20,
		OrgID:  orgID,
		Permissions: map[int64]map[string][]string{
			orgID: {
				accesscontrol.ActionAnnotationsRead: {accesscontrol.ScopeAnnotationsTypeOrganization},
			},
		},
	}
	// Someone who can open the restricted dashboard must still see the note.
	dashboardReader := &user.SignedInUser{
		UserID: 21,
		OrgID:  orgID,
		Permissions: map[int64]map[string][]string{
			orgID: {
				accesscontrol.ActionAnnotationsRead: {accesscontrol.ScopeAnnotationsTypeOrganization},
				dashboards.ActionDashboardsRead:     {dashboards.ScopeDashboardsProvider.GetResourceScopeUID(restrictedUID)},
			},
		},
	}
	// Editor can delete organization annotations and cannot open the dashboard.
	orgDeleter := &user.SignedInUser{
		UserID: 22,
		OrgID:  orgID,
		Permissions: map[int64]map[string][]string{
			orgID: {
				accesscontrol.ActionAnnotationsDelete: {accesscontrol.ScopeAnnotationsTypeOrganization},
			},
		},
	}

	// GET /api/annotations authorizes annotations:read with no scope, which any
	// scope satisfies, then loads rows through Repository.Find.
	require.True(t, accesscontrol.EvalPermission(accesscontrol.ActionAnnotationsRead).Evaluate(viewer.GetPermissions()))

	t.Run("list hides dashboard annotation from viewer", func(t *testing.T) {
		items := findAnnotations(t, repo, annotations.ItemQuery{OrgID: orgID, SignedInUser: viewer})
		require.False(t, containsAnnotation(items, secretText), "viewer list included the restricted dashboard annotation: %s", annotationTexts(items))
		require.True(t, containsAnnotation(items, orgText), "viewer should still read a real organization annotation")
	})

	t.Run("list by dashboard uid hides it from viewer", func(t *testing.T) {
		items := findAnnotations(t, repo, annotations.ItemQuery{
			OrgID:        orgID,
			SignedInUser: viewer,
			DashboardUID: restrictedUID,
		})
		require.Empty(t, annotationTexts(items))
	})

	t.Run("get by id hides it from viewer", func(t *testing.T) {
		items := findAnnotations(t, repo, annotations.ItemQuery{
			OrgID:        orgID,
			SignedInUser: viewer,
			AnnotationID: secretID,
		})
		require.Empty(t, annotationTexts(items))
	})

	t.Run("dashboard reader still receives text tags panel and uid", func(t *testing.T) {
		items := findAnnotations(t, repo, annotations.ItemQuery{OrgID: orgID, SignedInUser: dashboardReader})
		item := annotationByText(t, items, secretText)
		require.Equal(t, []string{"bridge", "sev:1"}, item.Tags)
		require.Equal(t, secretPanelID, item.PanelID)
		require.NotNil(t, item.DashboardUID)
		require.Equal(t, restrictedUID, *item.DashboardUID)

		byID := findAnnotations(t, repo, annotations.ItemQuery{
			OrgID:        orgID,
			SignedInUser: dashboardReader,
			AnnotationID: secretID,
		})
		require.Len(t, byID, 1)
		require.Equal(t, secretText, byID[0].Text)
	})

	t.Run("legacy get by id route does not authorize the viewer", func(t *testing.T) {
		ac := acimpl.ProvideAccessControlTest()
		ac.RegisterScopeAttributeResolver(api.AnnotationTypeScopeResolver(repo, features, dashSvc, foldertest.NewFakeService()))
		scope := accesscontrol.Scope(accesscontrol.ScopeAnnotationsRoot, "id", strconv.FormatInt(secretID, 10))
		allowed, err := ac.Evaluate(context.Background(), viewer, accesscontrol.EvalPermission(accesscontrol.ActionAnnotationsRead, scope))
		require.NoError(t, err)
		require.False(t, allowed, "viewer must not pass the annotation id scope check for a dashboard annotation")
	})

	t.Run("organization cleanup keeps dashboard annotations", func(t *testing.T) {
		ageAnnotations(t, sqlStore, cleanupSecret, cleanupOrg)
		cleaner := annotationsimpl.ProvideCleanupService(sqlStore, cfg)
		_, _, err := cleaner.Run(context.Background(), annotations.CleanupSettings{
			API: setting.AnnotationCleanupSettings{MaxAge: time.Hour},
		})
		require.NoError(t, err)
		require.True(t, annotationTextExists(t, sqlStore, cleanupSecret), "organization cleanup deleted a dashboard annotation")
		require.False(t, annotationTextExists(t, sqlStore, cleanupOrg), "organization cleanup should still delete a real organization annotation")
	})

	t.Run("organization mass delete keeps dashboard annotations", func(t *testing.T) {
		// Mass delete of organization annotations checks this permission, then
		// deletes rows with dashboard id 0 and the given panel id.
		require.True(t, accesscontrol.EvalPermission(
			accesscontrol.ActionAnnotationsDelete,
			accesscontrol.ScopeAnnotationsTypeOrganization,
		).Evaluate(orgDeleter.GetPermissions()))

		err := repo.Delete(context.Background(), &annotations.DeleteParams{OrgID: orgID, DashboardID: 0, PanelID: 0})
		require.NoError(t, err)
		require.True(t, annotationTextExists(t, sqlStore, deleteSecret), "organization mass delete removed a dashboard annotation")
		require.False(t, annotationTextExists(t, sqlStore, deleteOrg), "organization mass delete should still remove a real organization annotation")
	})
}

// dashboardsVisibleTo is the permission decision SearchDashboards enforces for
// this test: a dashboard is visible only when the caller has dashboards:read
// on that UID, on every dashboard, or on every scope. Callers with no such
// grant, including a Viewer who only has organization annotation read, see nothing.
func dashboardsVisibleTo(query *dashboards.FindPersistedDashboardsQuery, uid string, id int64) model.HitList {
	if query == nil || query.SignedInUser == nil || query.SignedInUser.IsNil() {
		return nil
	}
	if len(query.DashboardUIDs) > 0 {
		matched := false
		for _, candidate := range query.DashboardUIDs {
			if candidate == uid {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
	}
	if !canReadDashboard(query.SignedInUser.GetPermissions()[dashboards.ActionDashboardsRead], uid) {
		return nil
	}
	return model.HitList{&model.Hit{UID: uid, ID: id, OrgID: query.OrgId}}
}

func canReadDashboard(scopes []string, uid string) bool {
	for _, scope := range scopes {
		switch scope {
		case "*", dashboards.ScopeDashboardsAll, dashboards.ScopeDashboardsPrefix + "*", dashboards.ScopeDashboardsPrefix + uid:
			return true
		}
	}
	return false
}

func findAnnotations(t *testing.T, repo annotations.Repository, query annotations.ItemQuery) []*annotations.ItemDTO {
	t.Helper()
	items, err := repo.Find(context.Background(), &query)
	require.NoError(t, err)
	return items
}

func annotationTexts(items []*annotations.ItemDTO) []string {
	texts := make([]string, 0, len(items))
	for _, item := range items {
		texts = append(texts, item.Text)
	}
	return texts
}

func containsAnnotation(items []*annotations.ItemDTO, text string) bool {
	for _, item := range items {
		if item.Text == text {
			return true
		}
	}
	return false
}

func annotationByText(t *testing.T, items []*annotations.ItemDTO, text string) *annotations.ItemDTO {
	t.Helper()
	for _, item := range items {
		if item.Text == text {
			return item
		}
	}
	require.Failf(t, "missing annotation", "text %q not in %#v", text, items)
	return nil
}

func annotationNameID(t *testing.T, name string) int64 {
	t.Helper()
	require.Greater(t, len(name), 2)
	require.Equal(t, "a-", name[:2])
	id, err := strconv.ParseInt(name[2:], 10, 64)
	require.NoError(t, err)
	return id
}

func storedDashboardRef(t *testing.T, store db.DB, text string) (sql.NullInt64, sql.NullString) {
	t.Helper()
	var row struct {
		DashboardID  sql.NullInt64  `xorm:"dashboard_id"`
		DashboardUID sql.NullString `xorm:"dashboard_uid"`
	}
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL("SELECT dashboard_id, dashboard_uid FROM annotation WHERE text = ?", text).Get(&row)
		return err
	})
	require.NoError(t, err)
	return row.DashboardID, row.DashboardUID
}

func ageAnnotations(t *testing.T, store db.DB, texts ...string) {
	t.Helper()
	created := time.Now().Add(-48 * time.Hour).UnixMilli()
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		for _, text := range texts {
			if _, err := sess.Exec("UPDATE annotation SET created = ? WHERE text = ?", created, text); err != nil {
				return err
			}
		}
		return nil
	})
	require.NoError(t, err)
}

func annotationTextExists(t *testing.T, store db.DB, text string) bool {
	t.Helper()
	var count int64
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		count, err = sess.Where("text = ?", text).Count(&annotations.Item{})
		return err
	})
	require.NoError(t, err)
	return count > 0
}
