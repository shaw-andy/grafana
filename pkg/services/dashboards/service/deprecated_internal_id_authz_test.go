package service

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	authlib "github.com/grafana/authlib/types"

	dashboardapp "github.com/grafana/grafana/apps/dashboard/pkg/apis"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/publicdashboards"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

const (
	idAuthzNamespace = "default"
	idAuthzGroup     = "dashboard.grafana.app"
	idAuthzResource  = "dashboards"
	hiddenDashName   = "hidden-dash"
	visibleDashName  = "visible-dash"
	hiddenLegacyID   = int64(42)
	visibleLegacyID  = int64(7)
)

// callerScopedAccess is the permission check the dashboard index applies.
// The editor can read visible-dash and cannot read hidden-dash. A service
// identity can read every dashboard. This is the restriction an administrator
// configures; the bug is running the id lookup under the editor's identity.
type callerScopedAccess struct {
	authlib.AccessClient
}

func (c callerScopedAccess) Check(_ context.Context, id authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: c.allow(id, req.Name)}, nil
}

func (c callerScopedAccess) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, authlib.NoopZookie{}, nil
}

func (c callerScopedAccess) BatchCheck(_ context.Context, id authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		results[item.CorrelationID] = authlib.BatchCheckResult{Allowed: c.allow(id, item.Name)}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

func (c callerScopedAccess) allow(id authlib.AuthInfo, name string) bool {
	if id != nil && id.GetIdentityType() == authlib.TypeAccessPolicy {
		return true
	}
	return name != hiddenDashName
}

// filteringSearchHandler is the dashboard K8s search client. Search runs the
// real index for whatever identity is on the context, which is what
// k8sHandler.Search does with the caller's context.
type filteringSearchHandler struct {
	*client.MockK8sHandler
	index  resource.ResourceIndex
	access authlib.AccessClient
}

func (h *filteringSearchHandler) Search(ctx context.Context, _ int64, req *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return h.index.Search(ctx, h.access, req, nil, resource.NewSearchStats("deprecated-internal-id"))
}

func (h *filteringSearchHandler) GetNamespace(int64) string {
	return idAuthzNamespace
}

func TestGetDashboardUIDByID_FindsDashboardEditorCannotRead(t *testing.T) {
	index := newLegacyIDIndex(t, false)
	handler := &filteringSearchHandler{
		MockK8sHandler: new(client.MockK8sHandler),
		index:          index,
		access:         callerScopedAccess{},
	}
	svc := &DashboardServiceImpl{k8sclient: handler}
	ctx := editorRequester()

	visible, err := svc.GetDashboardUIDByID(ctx, &dashboards.GetDashboardRefByIDQuery{ID: visibleLegacyID})
	require.NoError(t, err)
	require.Equal(t, visibleDashName, visible.UID)

	// The editor cannot read hidden-dash. The id lookup still has to return it,
	// including when the same editor context is used for the search.
	hidden, err := svc.GetDashboardUIDByID(ctx, &dashboards.GetDashboardRefByIDQuery{ID: hiddenLegacyID})
	require.NoError(t, err)
	require.Equal(t, hiddenDashName, hidden.UID)
}

func TestProcessDashboardBatch_KeepsAnnotationsAndACLOfOtherDashboards(t *testing.T) {
	sqlStore, _ := sqlstore.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	k8s := new(client.MockK8sHandler)
	k8s.On("GetUsersFromMeta", mock.Anything, mock.Anything).Return(map[string]*user.User{}, nil)
	publicDashboards := publicdashboards.NewFakePublicDashboardServiceWrapper(t)
	publicDashboards.On("DeleteByDashboardUIDs", mock.Anything, int64(1), []string{"attacker-dash"}).Return(nil)

	svc := &DashboardServiceImpl{
		cfg:                    setting.NewCfg(),
		log:                    log.New("test.deprecated-internal-id"),
		sqlStore:               sqlStore,
		k8sclient:              k8s,
		publicDashboardService: publicDashboards,
	}

	const (
		orgID      int64 = 1
		otherOrgID int64 = 2
	)
	err := sqlStore.WithTransactionalDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		rows := []any{
			&annotations.Item{OrgID: orgID, DashboardID: hiddenLegacyID, DashboardUID: hiddenDashName, Text: "hidden", Epoch: 1, Created: 1, Updated: 1},
			&annotations.Item{OrgID: orgID, DashboardID: hiddenLegacyID, DashboardUID: "attacker-dash", Text: "own", Epoch: 1, Created: 1, Updated: 1},
			&annotations.Item{OrgID: otherOrgID, DashboardID: hiddenLegacyID, DashboardUID: "other-org", Text: "other-org", Epoch: 1, Created: 1, Updated: 1},
			&dashboards.DashboardACL{OrgID: orgID, DashboardID: hiddenLegacyID, UserID: 11, TeamID: 101, Permission: dashboardaccess.PERMISSION_VIEW, Created: time.Now(), Updated: time.Now()},
			&dashboards.DashboardACL{OrgID: otherOrgID, DashboardID: hiddenLegacyID, UserID: 22, TeamID: 202, Permission: dashboardaccess.PERMISSION_VIEW, Created: time.Now(), Updated: time.Now()},
		}
		for _, row := range rows {
			if _, err := sess.Insert(row); err != nil {
				return err
			}
		}
		return nil
	})
	require.NoError(t, err)

	deleted := createTestUnstructuredDashboard("attacker-dash", "attacker", "1")
	deleted.SetLabels(map[string]string{utils.LabelKeyDeprecatedInternalID: strconv.FormatInt(hiddenLegacyID, 10)})

	processed, errs := svc.processDashboardBatch(context.Background(), orgID, []unstructured.Unstructured{deleted})
	require.Empty(t, errs)
	require.Equal(t, 1, processed)

	require.Equal(t, 1, countACL(t, sqlStore, otherOrgID, hiddenLegacyID), "legacy access rows in another organization must remain")
	require.Equal(t, 1, countAnnotations(t, sqlStore, orgID, hiddenDashName), "annotations on the dashboard the editor cannot open must remain")
	require.Equal(t, 0, countAnnotations(t, sqlStore, orgID, "attacker-dash"), "annotations that belong to the deleted dashboard are removed")
	require.Equal(t, 1, countAnnotations(t, sqlStore, otherOrgID, "other-org"))
}

func countAnnotations(t *testing.T, sqlStore *sqlstore.SQLStore, orgID int64, uid string) int {
	t.Helper()
	var count int64
	err := sqlStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.SQL("SELECT COUNT(*) FROM annotation WHERE org_id = ? AND dashboard_uid = ?", orgID, uid).Get(&count)
		return err
	})
	require.NoError(t, err)
	return int(count)
}

func countACL(t *testing.T, sqlStore *sqlstore.SQLStore, orgID, dashboardID int64) int {
	t.Helper()
	var count int64
	err := sqlStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.SQL("SELECT COUNT(*) FROM dashboard_acl WHERE org_id = ? AND dashboard_id = ?", orgID, dashboardID).Get(&count)
		return err
	})
	require.NoError(t, err)
	return int(count)
}

func newLegacyIDIndex(t *testing.T, postRank bool) resource.ResourceIndex {
	t.Helper()
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:                 t.TempDir(),
		FileThreshold:        9999,
		PostRankAuthzEnabled: postRank,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(idAuthzGroup, idAuthzResource): resource.NewManifestBackedProvider(dashboardapp.LocalManifest().ManifestData),
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: idAuthzNamespace})
	index, err := backend.BuildIndex(ctx, resource.NamespacedResource{
		Namespace: idAuthzNamespace,
		Group:     idAuthzGroup,
		Resource:  idAuthzResource,
	}, 2, "test", func(resource.ResourceIndex) (int64, error) { return 0, nil }, nil, false, time.Time{}, 0)
	require.NoError(t, err)
	require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{
		legacyIDIndexItem(hiddenDashName, hiddenLegacyID),
		legacyIDIndexItem(visibleDashName, visibleLegacyID),
	}}))
	return index
}

func legacyIDIndexItem(name string, id int64) *resource.BulkIndexItem {
	return &resource.BulkIndexItem{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  name,
			Title: name,
			Key: &resourcepb.ResourceKey{
				Name:      name,
				Namespace: idAuthzNamespace,
				Group:     idAuthzGroup,
				Resource:  idAuthzResource,
			},
			Labels: map[string]string{
				utils.LabelKeyDeprecatedInternalID: strconv.FormatInt(id, 10),
			},
		},
	}
}

func editorRequester() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    2,
		UserUID:   "editor",
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
		Login:     "editor",
		Name:      "editor",
		Namespace: idAuthzNamespace,
	})
}
