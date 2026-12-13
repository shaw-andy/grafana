package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	manifestdata "github.com/grafana/grafana/apps/dashboard/pkg/apis"
	dashboardv0alpha1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

// indexedDashboards is larger than a page of dashboard search results. One
// request that asks for every dashboard must not get this many back.
const indexedDashboards = 520

// TestDashboardSearchPageSizeIsBounded checks that a signed-in viewer cannot
// make one dashboard search retain every dashboard they are allowed to see.
// Limit, offset, and page are the query parameters that select the page.
func TestDashboardSearchPageSizeIsBounded(t *testing.T) {
	handler := newDashboardSearchHandler(t, indexedDashboards)
	viewer := &user.SignedInUser{
		UserID:    7,
		OrgID:     1,
		OrgRole:   org.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
	}

	t.Run("a small page still returns stored dashboard fields", func(t *testing.T) {
		rr := searchAs(t, handler, viewer, "/search?type=dashboard&limit=5")
		results := requireSearchOK(t, rr)
		require.Len(t, results.Hits, 5)
		for _, hit := range results.Hits {
			require.NotEmpty(t, hit.Title)
			require.NotEmpty(t, hit.Description)
			require.NotEmpty(t, hit.Tags)
		}
	})

	t.Run("limit at the index maximum does not return every dashboard", func(t *testing.T) {
		rr := searchAs(t, handler, viewer, "/search?type=dashboard&limit=2147483647")
		assertBoundedDashboardPage(t, rr, indexedDashboards)
	})

	t.Run("offset at the index maximum does not retain the corpus", func(t *testing.T) {
		rr := searchAs(t, handler, viewer, "/search?type=dashboard&limit=1&offset=2147483647")
		assertBoundedDashboardPage(t, rr, indexedDashboards)
	})

	t.Run("page that skips past a bounded window does not retain the corpus", func(t *testing.T) {
		// offset = (page-1)*limit stays within the integer the index accepts,
		// and is still far past every dashboard in the index.
		rr := searchAs(t, handler, viewer, "/search?type=dashboard&limit=50&page=40000")
		assertBoundedDashboardPage(t, rr, indexedDashboards)
	})
}

// assertBoundedDashboardPage fails while one request can collect every
// indexed dashboard. A bounded page is a non-empty subset. Rejecting the
// request is also a bounded outcome.
func assertBoundedDashboardPage(t *testing.T, rr *httptest.ResponseRecorder, indexed int) {
	t.Helper()
	if rr.Code != http.StatusOK {
		require.GreaterOrEqual(t, rr.Code, http.StatusBadRequest)
		require.Less(t, rr.Code, http.StatusInternalServerError)
		return
	}
	results := requireSearchOK(t, rr)
	require.Less(t, len(results.Hits), indexed)
	require.NotEmpty(t, results.Hits)
	for _, hit := range results.Hits {
		require.NotEmpty(t, hit.Title)
		require.NotEmpty(t, hit.Description)
		require.NotEmpty(t, hit.Tags)
	}
}

func requireSearchOK(t *testing.T, rr *httptest.ResponseRecorder) dashboardv0alpha1.SearchResults {
	t.Helper()
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var results dashboardv0alpha1.SearchResults
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &results))
	return results
}

func searchAs(t *testing.T, handler *SearchHandler, viewer identity.Requester, path string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req = req.WithContext(identity.WithRequester(req.Context(), viewer))
	handler.DoSearch(rr, req)
	return rr
}

func newDashboardSearchHandler(t *testing.T, n int) *SearchHandler {
	t.Helper()
	index := newIndexedDashboards(t, n)
	return NewSearchHandler(tracing.NewNoopTracerService(), &dashboardIndexClient{index: index}, nil)
}

type dashboardIndexClient struct {
	MockClient
	index resource.ResourceIndex
}

func (c *dashboardIndexClient) Search(ctx context.Context, req *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	return c.index.Search(ctx, nil, req, nil, nil)
}

func newIndexedDashboards(t *testing.T, n int) resource.ResourceIndex {
	t.Helper()
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     dashboardv0alpha1.GROUP,
		Resource:  dashboardv0alpha1.DASHBOARD_RESOURCE,
	}
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 9999,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(key.Group, key.Resource): resource.NewManifestBackedProvider(manifestdata.LocalManifest().ManifestData),
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: key.Namespace})
	index, err := backend.BuildIndex(ctx, key, 2, "test", func(index resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)

	items := make([]*resource.BulkIndexItem, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("dash-%04d", i)
		items = append(items, &resource.BulkIndexItem{
			Action: resource.ActionIndex,
			Doc: &resource.IndexableDocument{
				RV:          1,
				Name:        name,
				Title:       "title-" + name,
				Description: "description-" + name,
				Tags:        []string{"tag-" + name},
				Key: &resourcepb.ResourceKey{
					Name:      name,
					Namespace: key.Namespace,
					Group:     key.Group,
					Resource:  key.Resource,
				},
			},
		})
	}
	require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{Items: items}))
	return index
}
