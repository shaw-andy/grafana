package annotation

import (
	"context"
	"fmt"
	"testing"

	authtypes "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	zeroIDNamespace   = "default"
	zeroIDOrg         = int64(1)
	ownedDashboardUID = "owned-dash"
	ownedDashboardID  = int64(10)
	otherDashboardUID = "other-dash"
	otherDashboardID  = int64(20)
	ownedFolderUID    = "owned-folder"
)

// mapperAccessClient applies the in-process RBAC mapper to the caller's
// permission map. Dashboard annotation checks use dashboards:uid:<name>;
// organization annotation checks use annotations:type:<name>. A scope matches
// only when the caller holds that action on that scope.
type mapperAccessClient struct {
	mapper rbac.MapperRegistry
}

func newMapperAccessClient() *mapperAccessClient {
	return &mapperAccessClient{mapper: rbac.NewMapperRegistry()}
}

func (c *mapperAccessClient) Check(ctx context.Context, info authtypes.AuthInfo, req authtypes.CheckRequest, folder string) (authtypes.CheckResponse, error) {
	res, err := c.BatchCheck(ctx, info, authtypes.BatchCheckRequest{
		Namespace: req.Namespace,
		Checks: []authtypes.BatchCheckItem{{
			CorrelationID: "0",
			Verb:          req.Verb,
			Group:         req.Group,
			Resource:      req.Resource,
			Name:          req.Name,
			Subresource:   req.Subresource,
			Folder:        folder,
		}},
	})
	if err != nil {
		return authtypes.CheckResponse{}, err
	}
	return authtypes.CheckResponse{Allowed: res.Results["0"].Allowed}, nil
}

func (c *mapperAccessClient) Compile(context.Context, authtypes.AuthInfo, authtypes.ListRequest) (authtypes.ItemChecker, authtypes.Zookie, error) {
	return nil, nil, fmt.Errorf("compile is not used by annotation delete")
}

func (c *mapperAccessClient) BatchCheck(_ context.Context, info authtypes.AuthInfo, req authtypes.BatchCheckRequest) (authtypes.BatchCheckResponse, error) {
	requester, ok := info.(identity.Requester)
	if !ok {
		return authtypes.BatchCheckResponse{}, fmt.Errorf("expected identity.Requester")
	}
	perms := requester.GetPermissions()
	results := make(map[string]authtypes.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		results[item.CorrelationID] = authtypes.BatchCheckResult{Allowed: c.allow(perms, item)}
	}
	return authtypes.BatchCheckResponse{Results: results}, nil
}

func (c *mapperAccessClient) allow(perms map[string][]string, item authtypes.BatchCheckItem) bool {
	mapping, ok := c.mapper.Get(item.Group, item.Resource, item.Subresource)
	if !ok {
		return false
	}
	action, ok := mapping.Action(item.Verb)
	if !ok {
		return false
	}
	var scopes []string
	if item.Name != "" && !mapping.SkipScope(item.Verb) {
		scopes = append(scopes, mapping.Scope(item.Name))
	}
	if mapping.HasFolderSupport() && item.Folder != "" {
		scopes = append(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID(item.Folder))
	}
	if len(scopes) == 0 {
		return accesscontrol.EvalPermission(action).Evaluate(perms)
	}
	return accesscontrol.EvalPermission(action, scopes...).Evaluate(perms)
}

// fixedFolderResolver reports one parent folder. The caller in these tests has
// no permission on that folder, so a dashboard annotation is allowed only by
// its own dashboard uid.
type fixedFolderResolver struct{ folder string }

func (f fixedFolderResolver) ResolveFolder(context.Context, string, string) (string, error) {
	return f.folder, nil
}

type annotationRow struct {
	OrgID       int64  `xorm:"org_id"`
	Text        string `xorm:"text"`
	DashboardID int64  `xorm:"dashboard_id"`
	PanelID     int64  `xorm:"panel_id"`
	AlertID     int64  `xorm:"alert_id"`
}

func TestZeroAnnotationNameDoesNotDeleteOtherRows(t *testing.T) {
	sqlDB := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.AnnotationMaximumTagsLength = 150

	dashSvc := &dashboards.FakeDashboardService{}
	dashSvc.On("SearchDashboards", mock.Anything, mock.Anything).Return(model.HitList{
		{UID: ownedDashboardUID, ID: ownedDashboardID},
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
	store := NewSQLAdapter(repo, nil, annotations.CleanupSettings{})
	access := newMapperAccessClient()
	api := newTestAdapter(store, access, fixedFolderResolver{folder: ownedFolderUID})

	editor := dashboardEditor(ownedDashboardUID)
	reader := dashboardReader(ownedDashboardUID)

	// Names that parse as id zero. The legacy SQL delete treats id zero as unset
	// and falls through to dashboard_id = 0 AND panel_id = 0.
	for _, name := range []string{"a-0", "a-00", "a-+0"} {
		t.Run("api delete "+name, func(t *testing.T) {
			seedZeroIDAnnotations(t, sqlDB, repo)
			ctx := annotationCtx(editor)
			before := annotationRows(t, sqlDB)

			_, _, err := api.Delete(ctx, name, nil, &metav1.DeleteOptions{})
			require.Equal(t, before, annotationRows(t, sqlDB), "deleting %s removed annotations that were not authorized", name)
			require.Error(t, err, "deleting %s must be rejected", name)
		})

		t.Run("store delete "+name, func(t *testing.T) {
			seedZeroIDAnnotations(t, sqlDB, repo)
			ctx := annotationCtx(editor)
			before := annotationRows(t, sqlDB)

			err := store.Delete(ctx, zeroIDNamespace, name)
			require.Equal(t, before, annotationRows(t, sqlDB), "store delete of %s removed annotations", name)
			require.Error(t, err, "store delete of %s must be rejected", name)
		})
	}

	t.Run("get a-0 does not substitute another annotation", func(t *testing.T) {
		seedZeroIDAnnotations(t, sqlDB, repo)
		ctx := annotationCtx(editor)
		before := annotationRows(t, sqlDB)

		obj, err := api.Get(ctx, "a-0", &metav1.GetOptions{})
		require.Error(t, err)
		require.Nil(t, obj)
		require.Equal(t, before, annotationRows(t, sqlDB))
	})

	t.Run("negative id does not delete by dashboard and panel", func(t *testing.T) {
		seedZeroIDAnnotations(t, sqlDB, repo)
		ctx := annotationCtx(editor)
		before := annotationRows(t, sqlDB)

		_, _, err := api.Delete(ctx, "a--1", nil, &metav1.DeleteOptions{})
		require.Error(t, err)
		require.Equal(t, before, annotationRows(t, sqlDB))
	})

	t.Run("reader who cannot delete the resolved annotation", func(t *testing.T) {
		seedZeroIDAnnotations(t, sqlDB, repo)
		ctx := annotationCtx(reader)
		before := annotationRows(t, sqlDB)

		_, _, err := api.Delete(ctx, "a-0", nil, &metav1.DeleteOptions{})
		require.Error(t, err)
		require.Equal(t, before, annotationRows(t, sqlDB))
	})

	t.Run("update a-0 does not modify stored annotations", func(t *testing.T) {
		seeded := seedZeroIDAnnotations(t, sqlDB, repo)
		ctx := annotationCtx(editor)
		before := annotationRows(t, sqlDB)
		dashUID := ownedDashboardUID
		panelID := int64(3)
		timeEnd := seeded.ownedEpoch

		// The body matches the caller's own annotation, which is what a read of a-0
		// currently returns. The URL name is still a-0, so the write must not land.
		_, _, err := api.Update(ctx, "a-0", &updatedObjectInfo{obj: &annotationV0.Annotation{
			ObjectMeta: metav1.ObjectMeta{Name: "a-0", Namespace: zeroIDNamespace},
			Spec: annotationV0.AnnotationSpec{
				Text:         "rewritten",
				Time:         seeded.ownedEpoch,
				TimeEnd:      &timeEnd,
				DashboardUID: &dashUID,
				PanelID:      &panelID,
			},
		}}, nil, nil, false, &metav1.UpdateOptions{})
		require.Error(t, err)
		require.Equal(t, before, annotationRows(t, sqlDB))
	})

	t.Run("delete of the caller's own annotation removes only that row", func(t *testing.T) {
		seeded := seedZeroIDAnnotations(t, sqlDB, repo)
		ctx := annotationCtx(editor)
		name := fmt.Sprintf("a-%d", seeded.ownedID)

		_, _, err := api.Delete(ctx, name, nil, &metav1.DeleteOptions{})
		require.NoError(t, err)

		rows := annotationRows(t, sqlDB)
		require.NotContains(t, texts(rows), "owned-note")
		for _, keep := range []string{"org-shared", "org-shared-2", "alert-note", "other-dashboard", "panel-note", "other-org"} {
			require.Contains(t, texts(rows), keep)
		}
	})
}

type seededAnnotations struct {
	ownedID    int64
	ownedEpoch int64
}

func seedZeroIDAnnotations(t *testing.T, sqlDB db.DB, repo annotations.Repository) seededAnnotations {
	t.Helper()
	clearAnnotations(t, sqlDB)

	ownedEpoch := int64(1_700_000_000_000)
	items := []*annotations.Item{
		{
			OrgID:        zeroIDOrg,
			UserID:       7,
			DashboardID:  ownedDashboardID,
			DashboardUID: ownedDashboardUID,
			PanelID:      3,
			Text:         "owned-note",
			Epoch:        ownedEpoch,
			Tags:         []string{"owned"},
		},
		{
			OrgID:   zeroIDOrg,
			UserID:  1,
			PanelID: 0,
			Text:    "org-shared",
			Epoch:   ownedEpoch - 10,
			Tags:    []string{"shared"},
		},
		{
			OrgID:  zeroIDOrg,
			UserID: 1,
			Text:   "org-shared-2",
			Epoch:  ownedEpoch - 20,
		},
		{
			OrgID:   zeroIDOrg,
			UserID:  1,
			AlertID: 55,
			Text:    "alert-note",
			Epoch:   ownedEpoch + 50,
		},
		{
			OrgID:        zeroIDOrg,
			UserID:       1,
			DashboardID:  otherDashboardID,
			DashboardUID: otherDashboardUID,
			PanelID:      1,
			Text:         "other-dashboard",
			Epoch:        ownedEpoch + 100,
		},
		{
			OrgID:   zeroIDOrg,
			UserID:  1,
			PanelID: 9,
			Text:    "panel-note",
			Epoch:   ownedEpoch - 5,
		},
		{
			OrgID:  2,
			UserID: 1,
			Text:   "other-org",
			Epoch:  ownedEpoch,
		},
	}
	for _, item := range items {
		require.NoError(t, repo.Save(context.Background(), item))
	}
	require.Greater(t, items[0].ID, int64(0))
	return seededAnnotations{ownedID: items[0].ID, ownedEpoch: ownedEpoch}
}

func dashboardEditor(dashboardUID string) *identity.StaticRequester {
	scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashboardUID)
	return &identity.StaticRequester{
		Type:    authtypes.TypeUser,
		UserID:  7,
		UserUID: "editor-one-dash",
		OrgID:   zeroIDOrg,
		Permissions: map[int64]map[string][]string{
			zeroIDOrg: {
				accesscontrol.ActionAnnotationsRead:   {scope},
				accesscontrol.ActionAnnotationsWrite:  {scope},
				accesscontrol.ActionAnnotationsCreate: {scope},
				accesscontrol.ActionAnnotationsDelete: {scope},
			},
		},
	}
}

func dashboardReader(dashboardUID string) *identity.StaticRequester {
	scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashboardUID)
	return &identity.StaticRequester{
		Type:    authtypes.TypeUser,
		UserID:  8,
		UserUID: "reader-one-dash",
		OrgID:   zeroIDOrg,
		Permissions: map[int64]map[string][]string{
			zeroIDOrg: {
				accesscontrol.ActionAnnotationsRead: {scope},
			},
		},
	}
}

func annotationCtx(user identity.Requester) context.Context {
	return k8srequest.WithNamespace(identity.WithRequester(context.Background(), user), zeroIDNamespace)
}

func clearAnnotations(t *testing.T, sqlDB db.DB) {
	t.Helper()
	err := sqlDB.WithDbSession(context.Background(), func(sess *db.Session) error {
		if _, err := sess.Exec("DELETE FROM annotation_tag"); err != nil {
			return err
		}
		_, err := sess.Exec("DELETE FROM annotation")
		return err
	})
	require.NoError(t, err)
}

func annotationRows(t *testing.T, sqlDB db.DB) []annotationRow {
	t.Helper()
	var rows []annotationRow
	err := sqlDB.WithDbSession(context.Background(), func(sess *db.Session) error {
		return sess.SQL("SELECT org_id, text, dashboard_id, panel_id, alert_id FROM annotation ORDER BY org_id, text").Find(&rows)
	})
	require.NoError(t, err)
	return rows
}

func texts(rows []annotationRow) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Text)
	}
	return out
}
