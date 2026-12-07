package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardclient "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	dashver "github.com/grafana/grafana/pkg/services/dashboardversion"
	"github.com/grafana/grafana/pkg/services/dashboardversion/dashverimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// maxDashboardVersionPage is the most full history documents one versions
// request may load. See dashverimpl.TestListDashboardVersionsPageIsCapped.
const maxDashboardVersionPage = 100

const historyListPageBytes = 2 * 1024 * 1024
const historyBodyBytes = 100 * 1024

func TestGetDashboardVersionsPageIsCapped(t *testing.T) {
	const dashboardUID = "1"
	const historyCount = maxDashboardVersionPage + 50

	permissions := []accesscontrol.Permission{
		{Action: dashboards.ActionDashboardsWrite, Scope: "dashboards:uid:" + dashboardUID},
	}

	t.Run("editor request with a huge limit keeps a bounded page", func(t *testing.T) {
		client := newAPIPagingHistoryClient(dashboardUID, historyCount)
		server := setupVersionPageServer(t, client, dashboardUID)
		res := getVersions(t, server, "/api/dashboards/uid/"+dashboardUID+"/versions?limit=1000000", permissions)
		require.Equal(t, http.StatusOK, res.StatusCode)
		body := decodeVersions(t, res)
		require.NotEmpty(t, body.Versions)
		require.LessOrEqual(t, len(body.Versions), maxDashboardVersionPage)
		client.requireBounded(t)
		require.Equal(t, dashboardUID, body.Versions[0].DashboardUID)
	})

	t.Run("omitted limit stays bounded", func(t *testing.T) {
		client := newAPIPagingHistoryClient(dashboardUID, historyCount)
		server := setupVersionPageServer(t, client, dashboardUID)
		res := getVersions(t, server, "/api/dashboards/uid/"+dashboardUID+"/versions", permissions)
		require.Equal(t, http.StatusOK, res.StatusCode)
		body := decodeVersions(t, res)
		require.NotEmpty(t, body.Versions)
		require.LessOrEqual(t, len(body.Versions), maxDashboardVersionPage)
		client.requireBounded(t)
	})

	t.Run("large start does not load start plus limit revisions", func(t *testing.T) {
		client := newAPIPagingHistoryClient(dashboardUID, historyCount)
		server := setupVersionPageServer(t, client, dashboardUID)
		res := getVersions(t, server, "/api/dashboards/uid/"+dashboardUID+"/versions?limit=1000000&start=10000", permissions)
		if res.StatusCode == http.StatusBadRequest {
			require.NoError(t, res.Body.Close())
			client.requireBounded(t)
			return
		}
		require.Equal(t, http.StatusOK, res.StatusCode)
		body := decodeVersions(t, res)
		require.LessOrEqual(t, len(body.Versions), maxDashboardVersionPage)
		client.requireBounded(t)
	})

	t.Run("small limit still pages", func(t *testing.T) {
		client := newAPIPagingHistoryClient(dashboardUID, historyCount)
		server := setupVersionPageServer(t, client, dashboardUID)
		res := getVersions(t, server, "/api/dashboards/uid/"+dashboardUID+"/versions?limit=2&start=1", permissions)
		require.Equal(t, http.StatusOK, res.StatusCode)
		body := decodeVersions(t, res)
		require.Len(t, body.Versions, 2)
		client.requireBounded(t)
	})

	t.Run("write on a different dashboard does not list this one", func(t *testing.T) {
		client := newAPIPagingHistoryClient(dashboardUID, historyCount)
		server := setupVersionPageServer(t, client, dashboardUID)
		other := []accesscontrol.Permission{
			{Action: dashboards.ActionDashboardsWrite, Scope: "dashboards:uid:other"},
		}
		res := getVersions(t, server, "/api/dashboards/uid/"+dashboardUID+"/versions?limit=1000000", other)
		require.Equal(t, http.StatusForbidden, res.StatusCode)
		require.NoError(t, res.Body.Close())
		client.mu.Lock()
		defer client.mu.Unlock()
		require.Zero(t, client.itemsReturned)
		require.Empty(t, client.limits)
	})
}

func setupVersionPageServer(t *testing.T, client *apiPagingHistoryClient, dashboardUID string) *webtest.Server {
	t.Helper()
	svc := &dashverimpl.Service{}
	setVersionClient(t, svc, client)

	return SetupAPITestServer(t, func(hs *HTTPServer) {
		dash := dashboards.NewDashboard("some dash")
		dash.ID = 1
		dash.UID = dashboardUID

		dashSvc := dashboards.NewFakeDashboardService(t)
		dashSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil).Maybe()
		hs.DashboardService = dashSvc
		hs.Cfg = setting.NewCfg()
		hs.dashboardVersionService = svc
	})
}

func getVersions(t *testing.T, server *webtest.Server, target string, permissions []accesscontrol.Permission) *http.Response {
	t.Helper()
	res, err := server.Send(webtest.RequestWithSignedInUser(server.NewGetRequest(target), userWithPermissions(1, permissions)))
	require.NoError(t, err)
	return res
}

func decodeVersions(t *testing.T, res *http.Response) dashver.DashboardVersionResponseMeta {
	t.Helper()
	defer func() { require.NoError(t, res.Body.Close()) }()
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	var body dashver.DashboardVersionResponseMeta
	require.NoError(t, json.Unmarshal(raw, &body))
	return body
}

func setVersionClient(t *testing.T, svc *dashverimpl.Service, client dashboardclient.K8sHandlerWithFallback) {
	t.Helper()
	field := reflect.ValueOf(svc).Elem().FieldByName("k8sclient")
	require.True(t, field.IsValid())
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(client))
}

type apiPagingHistoryClient struct {
	mu            sync.Mutex
	items         []unstructured.Unstructured
	sizes         []int
	dashboardUID  string
	limits        []int64
	itemsReturned int
}

func newAPIPagingHistoryClient(dashboardUID string, count int) *apiPagingHistoryClient {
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
	return &apiPagingHistoryClient{items: items, sizes: sizes, dashboardUID: dashboardUID}
}

func (c *apiPagingHistoryClient) requireBounded(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.LessOrEqual(t, c.itemsReturned, maxDashboardVersionPage, "history objects loaded into one list")
	for _, limit := range c.limits {
		require.LessOrEqualf(t, limit, int64(maxDashboardVersionPage), "storage list limit %d", limit)
	}
}

func (c *apiPagingHistoryClient) List(_ context.Context, _ int64, options v1.ListOptions) (*unstructured.UnstructuredList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !strings.Contains(options.FieldSelector, "metadata.name="+c.dashboardUID) {
		return nil, errString("history list was not for the authorized dashboard")
	}
	if !strings.Contains(options.LabelSelector, utils.LabelKeyGetHistory+"=true") {
		return nil, errString("history list was not for the authorized dashboard")
	}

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

func (c *apiPagingHistoryClient) GetNamespace(int64) string { return "org-1" }

func (c *apiPagingHistoryClient) Get(context.Context, string, int64, v1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Get")
}

func (c *apiPagingHistoryClient) GetWithPreferredAPIVersion(context.Context, string, int64, v1.GetOptions, string, ...string) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected GetWithPreferredAPIVersion")
}

func (c *apiPagingHistoryClient) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Create")
}

func (c *apiPagingHistoryClient) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Update")
}

func (c *apiPagingHistoryClient) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errString("unexpected Patch")
}

func (c *apiPagingHistoryClient) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errString("unexpected Delete")
}

func (c *apiPagingHistoryClient) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errString("unexpected DeleteCollection")
}

func (c *apiPagingHistoryClient) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, errString("unexpected Search")
}

func (c *apiPagingHistoryClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errString("unexpected GetStats")
}

func (c *apiPagingHistoryClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return map[string]*user.User{}, nil
}

type errString string

func (e errString) Error() string { return string(e) }

var _ dashboardclient.K8sHandlerWithFallback = (*apiPagingHistoryClient)(nil)
