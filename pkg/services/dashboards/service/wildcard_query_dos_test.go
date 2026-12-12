package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	dashboardapp "github.com/grafana/grafana/apps/dashboard/pkg/apis"
	folderv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

// Long enough that wrapping the title as "*<title>*" compiles a large
// wildcard automaton, and short enough that Bleve's instruction cap does
// not reject the wrapped pattern.
const legacyLongTitle = 2000

const legacyWildcardStallLimit = 400 * time.Millisecond

func TestLegacyDashboardSearchWildcardDoesNotStall(t *testing.T) {
	dashboardsIdx := newDosIndex(t, resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}, true)
	foldersIdx := newDosIndex(t, resource.NamespacedResource{
		Namespace: "default",
		Group:     folderv1.GROUP,
		Resource:  folderv1.RESOURCE,
	}, false)

	handler := searchingHandler{
		search: func(ctx context.Context, req *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
			primary := dashboardsIdx
			if req.GetOptions().GetKey().GetResource() == folderv1.RESOURCE {
				primary = foldersIdx
			}
			federate := make([]resource.ResourceIndex, len(req.Federated))
			for i, key := range req.Federated {
				if key.GetResource() == folderv1.RESOURCE {
					federate[i] = foldersIdx
					continue
				}
				federate[i] = dashboardsIdx
			}
			return primary.Search(ctx, nil, req, federate, nil)
		},
	}
	svc := &DashboardServiceImpl{k8sclient: handler}

	t.Run("short title", func(t *testing.T) {
		elapsed := timeLegacySearch(t, svc, "hello")
		t.Logf("elapsed=%s", elapsed)
		require.Less(t, elapsed, legacyWildcardStallLimit)
	})

	t.Run("long title", func(t *testing.T) {
		elapsed := timeLegacySearch(t, svc, strings.Repeat("n", legacyLongTitle))
		t.Logf("elapsed=%s", elapsed)
		require.Less(t, elapsed, legacyWildcardStallLimit, "legacy dashboard search wrapped a long title in an expensive wildcard")
	})

	t.Run("asterisks", func(t *testing.T) {
		elapsed := timeLegacySearch(t, svc, strings.Repeat("*", legacyLongTitle))
		t.Logf("elapsed=%s", elapsed)
		require.Less(t, elapsed, legacyWildcardStallLimit, "legacy dashboard search compiled caller asterisks into an expensive wildcard")
	})
}

func timeLegacySearch(t *testing.T, svc *DashboardServiceImpl, title string) time.Duration {
	t.Helper()
	start := time.Now()
	_, err := svc.searchDashboardsThroughK8sRaw(t.Context(), &dashboards.FindPersistedDashboardsQuery{
		Title: title,
		OrgId: 1,
		Limit: 50,
		Page:  1,
	})
	elapsed := time.Since(start)
	// A refusal is a successful defense. A search that ran is also fine when
	// it stayed inside the budget. Either way the call itself must return.
	t.Logf("search err=%v", err)
	return elapsed
}

type searchingHandler struct {
	*client.MockK8sHandler
	search func(context.Context, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error)
}

func (s searchingHandler) GetNamespace(int64) string { return "default" }

func (s searchingHandler) Search(ctx context.Context, _ int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return s.search(ctx, in)
}

func newDosIndex(t *testing.T, key resource.NamespacedResource, withDashboardFields bool) resource.ResourceIndex {
	t.Helper()
	opts := search.BleveOptions{Root: t.TempDir(), FileThreshold: 9999}
	if withDashboardFields {
		opts.SearchFields = resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(key.Group, key.Resource): resource.NewManifestBackedProvider(dashboardapp.LocalManifest().ManifestData),
		})
	}
	backend, err := search.NewBleveBackend(opts, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: key.Namespace})
	index, err := backend.BuildIndex(ctx, key, 2, "test", func(resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)

	if withDashboardFields {
		require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{{
			Action: resource.ActionIndex,
			Doc: &resource.IndexableDocument{
				RV: 1, Name: "name1", Title: "Hello World",
				Key: &resourcepb.ResourceKey{Name: "name1", Namespace: key.Namespace, Group: key.Group, Resource: key.Resource},
			},
		}}}))
	}
	return index
}
