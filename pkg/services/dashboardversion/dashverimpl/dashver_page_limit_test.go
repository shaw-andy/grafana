package dashverimpl

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	dashboardclient "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	dashver "github.com/grafana/grafana/pkg/services/dashboardversion"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// maxDashboardVersionPage is the most full history documents one list may load.
// A request must not ask storage for more than this, and must not append more
// than this into the in-memory page, including when start is large.
const maxDashboardVersionPage = 100

// historyListPageBytes is the default unified-storage list page size
// (pkg/storage/unified/resource/server.go, MaxPageSizeBytes <= 0).
const historyListPageBytes = 2 * 1024 * 1024

// historyBodyBytes is large enough that one storage page cannot hold every
// revision, so a list has to follow continue tokens. listAuthorized stops a
// page when the accumulated value bytes reach historyListPageBytes.
const historyBodyBytes = 100 * 1024

func TestListDashboardVersionsPageIsCapped(t *testing.T) {
	const dashboardUID = "dash-uid"
	const historyCount = maxDashboardVersionPage + 50

	t.Run("small limit still returns that page", func(t *testing.T) {
		client := newPagingHistoryClient(dashboardUID, historyCount)
		svc := &Service{k8sclient: client}
		res, err := svc.List(context.Background(), &dashver.ListDashboardVersionsQuery{
			OrgID:        1,
			DashboardUID: dashboardUID,
			Limit:        2,
			Start:        1,
		})
		require.NoError(t, err)
		require.Len(t, res.Versions, 2)
		require.LessOrEqual(t, client.itemsReturned, maxDashboardVersionPage)
		for _, limit := range client.limits {
			require.LessOrEqual(t, limit, int64(maxDashboardVersionPage))
		}
	})

	t.Run("huge limit does not load every stored revision", func(t *testing.T) {
		client := newPagingHistoryClient(dashboardUID, historyCount)
		svc := &Service{k8sclient: client}
		res, err := svc.List(context.Background(), &dashver.ListDashboardVersionsQuery{
			OrgID:        1,
			DashboardUID: dashboardUID,
			Limit:        1_000_000,
		})
		require.NoError(t, err)
		require.NotEmpty(t, res.Versions)
		require.LessOrEqual(t, len(res.Versions), maxDashboardVersionPage)
		client.requireBounded(t)
		for _, version := range res.Versions {
			require.NotNil(t, version.Data)
			body, err := version.Data.Get("body").String()
			require.NoError(t, err)
			require.Len(t, body, historyBodyBytes)
		}
	})

	t.Run("missing limit does not fall back to an uncapped page", func(t *testing.T) {
		client := newPagingHistoryClient(dashboardUID, historyCount)
		svc := &Service{k8sclient: client}
		res, err := svc.List(context.Background(), &dashver.ListDashboardVersionsQuery{
			OrgID:        1,
			DashboardUID: dashboardUID,
		})
		require.NoError(t, err)
		require.NotEmpty(t, res.Versions)
		require.LessOrEqual(t, len(res.Versions), maxDashboardVersionPage)
		client.requireBounded(t)
	})

	t.Run("large start does not materialize start plus limit objects", func(t *testing.T) {
		client := newPagingHistoryClient(dashboardUID, historyCount)
		svc := &Service{k8sclient: client}
		res, err := svc.List(context.Background(), &dashver.ListDashboardVersionsQuery{
			OrgID:        1,
			DashboardUID: dashboardUID,
			Limit:        1_000_000,
			Start:        10_000,
		})
		if err != nil {
			client.requireBounded(t)
			return
		}
		require.LessOrEqual(t, len(res.Versions), maxDashboardVersionPage)
		client.requireBounded(t)
	})
}

// pagingHistoryClient serves history the way unified storage lists it:
// each List returns at most the requested limit and at most historyListPageBytes
// of object bodies, then a continue token. The version service is what walks
// those tokens. See pkg/storage/unified/resource/server.go listAuthorized.
type pagingHistoryClient struct {
	mu            sync.Mutex
	items         []unstructured.Unstructured
	sizes         []int
	dashboardUID  string
	limits        []int64
	itemsReturned int
}

func newPagingHistoryClient(dashboardUID string, count int) *pagingHistoryClient {
	body := strings.Repeat("x", historyBodyBytes)
	items := make([]unstructured.Unstructured, count)
	sizes := make([]int, count)
	for i := 0; i < count; i++ {
		items[i] = unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "dashboard.grafana.app/v0alpha1",
			"kind":       "Dashboard",
			"metadata": map[string]any{
				"name":            dashboardUID,
				"resourceVersion": strconv.Itoa(i + 1),
				"generation":      int64(i + 1),
			},
			"spec": map[string]any{
				"title": "version",
				"body":  body,
			},
		}}
		raw, err := json.Marshal(items[i].Object)
		if err != nil {
			panic(err)
		}
		sizes[i] = len(raw)
	}
	return &pagingHistoryClient{items: items, sizes: sizes, dashboardUID: dashboardUID}
}

func (c *pagingHistoryClient) requireBounded(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.LessOrEqual(t, c.itemsReturned, maxDashboardVersionPage, "history objects loaded into one list")
	for _, limit := range c.limits {
		require.LessOrEqualf(t, limit, int64(maxDashboardVersionPage), "storage list limit %d", limit)
	}
}

func (c *pagingHistoryClient) List(_ context.Context, _ int64, options v1.ListOptions) (*unstructured.UnstructuredList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !strings.Contains(options.FieldSelector, "metadata.name="+c.dashboardUID) {
		return nil, errWrongDashboard
	}
	if !strings.Contains(options.LabelSelector, utils.LabelKeyGetHistory+"=true") {
		return nil, errWrongDashboard
	}

	// resource.server.List replaces a non-positive limit with 500 before reading.
	limit := options.Limit
	if limit < 1 {
		limit = 500
	}
	c.limits = append(c.limits, limit)

	start := 0
	if options.Continue != "" {
		n, err := strconv.Atoi(options.Continue)
		if err != nil {
			return nil, err
		}
		start = n
	}

	out := &unstructured.UnstructuredList{}
	pageBytes := 0
	i := start
	for ; i < len(c.items); i++ {
		if len(out.Items) >= int(limit) || pageBytes >= historyListPageBytes {
			out.SetContinue(strconv.Itoa(i))
			break
		}
		out.Items = append(out.Items, c.items[i])
		pageBytes += c.sizes[i]
	}
	c.itemsReturned += len(out.Items)
	return out, nil
}

var errWrongDashboard = errString("history list was not for the requested dashboard")

type errString string

func (e errString) Error() string { return string(e) }

func (c *pagingHistoryClient) GetNamespace(int64) string { return "org-1" }

func (c *pagingHistoryClient) Get(context.Context, string, int64, v1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Get")
}

func (c *pagingHistoryClient) GetWithPreferredAPIVersion(context.Context, string, int64, v1.GetOptions, string, ...string) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected GetWithPreferredAPIVersion")
}

func (c *pagingHistoryClient) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Create")
}

func (c *pagingHistoryClient) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Update")
}

func (c *pagingHistoryClient) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Patch")
}

func (c *pagingHistoryClient) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errString("unexpected Delete")
}

func (c *pagingHistoryClient) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errString("unexpected DeleteCollection")
}

func (c *pagingHistoryClient) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, errString("unexpected Search")
}

func (c *pagingHistoryClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errString("unexpected GetStats")
}

func (c *pagingHistoryClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return map[string]*user.User{}, nil
}

var _ dashboardclient.K8sHandlerWithFallback = (*pagingHistoryClient)(nil)
