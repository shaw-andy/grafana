package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	dashboardapp "github.com/grafana/grafana/apps/dashboard/pkg/apis"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

const dashboardWildcardSearchBudget = time.Second

func TestDashboardSearchDoesNotRunUncappedWildcard(t *testing.T) {
	ctx := context.Background()
	index := newDashboardTitleIndex(t)
	indexDashboardTitle(t, index, "hello-dash", "Hello World")
	svc := &DashboardServiceImpl{
		k8sclient:     indexSearchClient{index: index},
		folderService: &foldertest.FakeService{},
	}

	started := time.Now()
	_, err := svc.FindDashboards(ctx, &dashboards.FindPersistedDashboardsQuery{
		OrgId: 1,
		Title: repeatedDashboardAsterisks(250),
		Type:  model.TypeDashboard,
		Limit: 10,
	})
	require.Less(t, time.Since(started), dashboardWildcardSearchBudget, "dashboard title search evaluated an uncapped Bleve wildcard: %v", err)
}

func TestDashboardSearchStillMatchesLiteralTitle(t *testing.T) {
	ctx := context.Background()
	index := newDashboardTitleIndex(t)
	indexDashboardTitle(t, index, "hello-dash", "Hello World")
	svc := &DashboardServiceImpl{
		k8sclient:     indexSearchClient{index: index},
		folderService: &foldertest.FakeService{},
	}

	started := time.Now()
	hits, err := svc.FindDashboards(ctx, &dashboards.FindPersistedDashboardsQuery{
		OrgId: 1,
		Title: "hello",
		Type:  model.TypeDashboard,
		Limit: 10,
	})
	require.NoError(t, err)
	require.Less(t, time.Since(started), dashboardWildcardSearchBudget)
	require.NotEmpty(t, hits)
	require.Equal(t, "hello-dash", hits[0].UID)
	require.Equal(t, "Hello World", hits[0].Title)
}

func repeatedDashboardAsterisks(n int) string {
	pattern := make([]byte, 0, n*2)
	for i := 0; i < n; i++ {
		pattern = append(pattern, 'a', '*')
	}
	return string(pattern)
}

func newDashboardTitleIndex(t *testing.T) resource.ResourceIndex {
	t.Helper()
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 9999,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(key.Group, key.Resource): resource.NewManifestBackedProvider(dashboardapp.LocalManifest().ManifestData),
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: "ns"})
	index, err := backend.BuildIndex(ctx, key, 2, "test", func(resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)
	return index
}

func indexDashboardTitle(t *testing.T, index resource.ResourceIndex, name, title string) {
	t.Helper()
	err := index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  name,
			Title: title,
			Key: &resourcepb.ResourceKey{
				Name:      name,
				Namespace: "default",
				Group:     "dashboard.grafana.app",
				Resource:  "dashboards",
			},
		},
	}}})
	require.NoError(t, err)
}

type indexSearchClient struct {
	index resource.ResourceIndex
}

func (c indexSearchClient) GetNamespace(int64) string { return "default" }

func (c indexSearchClient) Search(ctx context.Context, _ int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	// A dashboard search with no type federates folders. This test asks for
	// dashboards only; drop a federated key if one is present so the single
	// test index evaluates the query the service built.
	if in != nil && len(in.Federated) > 0 {
		in.Federated = nil
	}
	return c.index.Search(ctx, nil, in, nil, nil)
}

func (c indexSearchClient) Get(context.Context, string, int64, v1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errors.New("not implemented")
}

func (c indexSearchClient) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errors.New("not implemented")
}

func (c indexSearchClient) List(context.Context, int64, v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) GetWithPreferredAPIVersion(context.Context, string, int64, v1.GetOptions, string, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}
