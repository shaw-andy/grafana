package apistore

import (
	"context"
	"math/rand/v2"
	"strconv"
	"testing"
	"time"

	"github.com/bwmarrin/snowflake"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	authlib "github.com/grafana/authlib/types"

	dashboardapp "github.com/grafana/grafana/apps/dashboard/pkg/apis"
	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

const (
	deprecatedIDNamespace = "default"
	deprecatedIDGroup     = "dashboard.grafana.app"
	deprecatedIDResource  = "dashboards"
	hiddenDashboardName   = "hidden-dash"
	visibleDashboardName  = "visible-dash"
	hiddenInternalID      = int64(42)
	visibleInternalID     = int64(7)
)

// callerScopedAccess is the dashboard search authorizer the uniqueness check
// runs with. A signed-in editor is allowed to read visible-dash and denied
// hidden-dash. A service identity (the identity WithServiceIdentity installs)
// can read every dashboard in the namespace. BatchCheck is what bleve's
// permission filter calls.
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
	return name != hiddenDashboardName
}

// filteringIndex runs the real bleve search, including its permission filter,
// for the identity on the context.
type filteringIndex struct {
	resourcepb.ResourceIndexClient
	index  resource.ResourceIndex
	access authlib.AccessClient
}

func (f filteringIndex) Search(ctx context.Context, req *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	return f.index.Search(ctx, f.access, req, nil, resource.NewSearchStats("deprecated-internal-id"))
}

func TestPrepareObjectForStorage_RejectsUnreadableDeprecatedInternalID(t *testing.T) {
	for _, postRank := range []bool{false, true} {
		name := "in-searcher authz"
		if postRank {
			name = "post-rank authz"
		}
		t.Run(name, func(t *testing.T) {
			index := newDashboardIDIndex(t, postRank)
			store := newDeprecatedIDStorage(t, filteringIndex{index: index, access: callerScopedAccess{}})

			editor := editorContext()
			service := serviceContext()

			// An id the editor is allowed to see is already taken.
			_, err := store.prepareObjectForStorage(editor, dashboardWithInternalID("another-dash", visibleInternalID))
			require.True(t, apierrors.IsConflict(err), "visible id must be rejected, got %v", err)

			// An id nobody has is free.
			_, err = store.prepareObjectForStorage(editor, dashboardWithInternalID("fresh-dash", 99))
			require.NoError(t, err)

			_, err = store.prepareObjectForStorage(service, dashboardWithInternalID("service-dash", hiddenInternalID))
			require.True(t, apierrors.IsConflict(err), "hidden id must be rejected for a service identity, got %v", err)

			// The hidden dashboard's id is in the index. The editor cannot read
			// that dashboard, but the write must still be rejected. Searching
			// again as the same editor does not make the id free.
			_, err = store.prepareObjectForStorage(editor, dashboardWithInternalID("attacker-dash", hiddenInternalID))
			require.True(t, apierrors.IsConflict(err), "hidden id must be rejected for the editor, got %v", err)
		})
	}
}

func newDeprecatedIDStorage(t *testing.T, index resourcepb.ResourceIndexClient) *Storage {
	t.Helper()
	node, err := snowflake.NewNode(rand.Int64N(1024))
	require.NoError(t, err)
	return &Storage{
		gr:         dashv1.DashboardResourceInfo.GroupResource(),
		serializer: &jsonSerializer{},
		snowflake:  node,
		opts: StorageOptions{
			GVK:                  dashv1.DashboardResourceInfo.GroupVersionKind(),
			EnableFolderSupport:  true,
			DeprecatedInternalID: DeprecatedID_Required,
			Index:                index,
		},
	}
}

func newDashboardIDIndex(t *testing.T, postRank bool) resource.ResourceIndex {
	t.Helper()
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:                 t.TempDir(),
		FileThreshold:        9999,
		PostRankAuthzEnabled: postRank,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(deprecatedIDGroup, deprecatedIDResource): resource.NewManifestBackedProvider(dashboardapp.LocalManifest().ManifestData),
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: deprecatedIDNamespace})
	index, err := backend.BuildIndex(ctx, resource.NamespacedResource{
		Namespace: deprecatedIDNamespace,
		Group:     deprecatedIDGroup,
		Resource:  deprecatedIDResource,
	}, 2, "test", func(resource.ResourceIndex) (int64, error) { return 0, nil }, nil, false, time.Time{}, 0)
	require.NoError(t, err)

	require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{
		dashboardIndexItem(hiddenDashboardName, hiddenInternalID),
		dashboardIndexItem(visibleDashboardName, visibleInternalID),
	}}))
	return index
}

func dashboardIndexItem(name string, id int64) *resource.BulkIndexItem {
	return &resource.BulkIndexItem{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:   1,
			Name: name,
			Key: &resourcepb.ResourceKey{
				Name:      name,
				Namespace: deprecatedIDNamespace,
				Group:     deprecatedIDGroup,
				Resource:  deprecatedIDResource,
			},
			Title: name,
			Labels: map[string]string{
				utils.LabelKeyDeprecatedInternalID: formatInt(id),
			},
		},
	}
}

func dashboardWithInternalID(name string, id int64) *dashv1.Dashboard {
	dash := &dashv1.Dashboard{ObjectMeta: v1.ObjectMeta{
		Name:      name,
		Namespace: deprecatedIDNamespace,
	}}
	meta, err := utils.MetaAccessor(dash)
	if err != nil {
		panic(err)
	}
	meta.SetDeprecatedInternalID(id) // nolint:staticcheck
	return dash
}

func editorContext() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    2,
		UserUID:   "editor",
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
		Login:     "editor",
		Name:      "editor",
		Namespace: deprecatedIDNamespace,
	})
}

func serviceContext() context.Context {
	ctx, _ := identity.WithServiceIdentity(context.Background(), 1)
	return ctx
}

func formatInt(id int64) string {
	return strconv.FormatInt(id, 10)
}
