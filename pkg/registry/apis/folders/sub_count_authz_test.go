package folders

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authnlib "github.com/grafana/authlib/authn"
	claims "github.com/grafana/authlib/types"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

const (
	secretFolder = "secret"
	otherFolder  = "other"

	// Counts indexed under secretFolder. Non-zero so a response that echoes the
	// index discloses the size of content the caller cannot list.
	secretDashboards      int64 = 4
	secretVariables       int64 = 3
	secretLibraryPanels   int64 = 2
	secretAlertRules      int64 = 5
	secretRecordingRules  int64 = 6
	secretChildFolders    int64 = 1
	otherFolderDashboards int64 = 9
)

// indexStatsClient answers GetStats from real bleve indexes.
// Counting follows searchServer.GetStats for an explicit kind list: one DocCount
// per folder, summed (pkg/storage/unified/resource/search.go sumDocCount). The
// index does not receive the caller's permissions.
type statsCall struct {
	folders []string
	kinds   []string
}

type indexStatsClient struct {
	indexes map[string]resource.ResourceIndex
	reqs    []statsCall
}

func (c *indexStatsClient) GetStats(ctx context.Context, in *resourcepb.ResourceStatsRequest, _ ...grpc.CallOption) (*resourcepb.ResourceStatsResponse, error) {
	c.reqs = append(c.reqs, statsCall{
		folders: append([]string(nil), in.Folder...),
		kinds:   append([]string(nil), in.Kinds...),
	})

	rsp := &resourcepb.ResourceStatsResponse{
		Stats: make([]*resourcepb.ResourceStatsResponse_Stats, len(in.Kinds)),
	}
	folders := folderFilter(in.Folder)
	for i, kind := range in.Kinds {
		idx := c.indexes[kind]
		if idx == nil {
			return nil, errMissingIndex(kind)
		}
		var total int64
		if len(folders) == 0 {
			n, err := idx.DocCount(ctx, "", nil)
			if err != nil {
				return nil, err
			}
			total = n
		} else {
			for _, folderUID := range folders {
				n, err := idx.DocCount(ctx, folderUID, nil)
				if err != nil {
					return nil, err
				}
				total += n
			}
		}
		group, resourceName, _ := strings.Cut(kind, "/")
		rsp.Stats[i] = &resourcepb.ResourceStatsResponse_Stats{
			Group:    group,
			Resource: resourceName,
			Count:    total,
		}
	}
	return rsp, nil
}

func (c *indexStatsClient) Search(context.Context, *resourcepb.ResourceSearchRequest, ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	return nil, nil
}
func (c *indexStatsClient) RebuildIndexes(context.Context, *resourcepb.RebuildIndexesRequest, ...grpc.CallOption) (*resourcepb.RebuildIndexesResponse, error) {
	return nil, nil
}
func (c *indexStatsClient) VectorSearch(context.Context, *resourcepb.VectorSearchRequest, ...grpc.CallOption) (*resourcepb.VectorSearchResponse, error) {
	return nil, nil
}
func (c *indexStatsClient) HybridSearch(context.Context, *resourcepb.HybridSearchRequest, ...grpc.CallOption) (*resourcepb.HybridSearchResponse, error) {
	return nil, nil
}

type missingIndexError string

func errMissingIndex(kind string) error { return missingIndexError(kind) }

func (e missingIndexError) Error() string { return "no index for " + string(e) }

// folderFilter matches folderFilterSet: drop empty entries and duplicates.
func folderFilter(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, f := range in {
		if f == "" {
			continue
		}
		if _, ok := seen[f]; ok {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

func buildCountIndexes(t *testing.T) *indexStatsClient {
	t.Helper()
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 100,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	kinds := map[string]map[string]int{
		"folder.grafana.app/folders": {
			secretFolder: int(secretChildFolders),
		},
		"dashboard.grafana.app/dashboards": {
			secretFolder: int(secretDashboards),
			otherFolder:  int(otherFolderDashboards),
		},
		"dashboard.grafana.app/variables": {
			secretFolder: int(secretVariables),
		},
		"dashboard.grafana.app/librarypanels": {
			secretFolder: int(secretLibraryPanels),
		},
		"rules.alerting.grafana.app/alertrules": {
			secretFolder: int(secretAlertRules),
		},
		"rules.alerting.grafana.app/recordingrules": {
			secretFolder: int(secretRecordingRules),
		},
	}

	client := &indexStatsClient{indexes: make(map[string]resource.ResourceIndex, len(kinds))}
	ctx := context.Background()
	for kind, byFolder := range kinds {
		group, resourceName, _ := strings.Cut(kind, "/")
		var items []*resource.BulkIndexItem
		n := 0
		for folderUID, count := range byFolder {
			for i := 0; i < count; i++ {
				n++
				name := folderUID + "-" + resourceName + "-" + strings.Repeat("x", 0) + itoa(n)
				items = append(items, &resource.BulkIndexItem{
					Action: resource.ActionIndex,
					Doc: &resource.IndexableDocument{
						RV:    1,
						Name:  name,
						Title: name,
						Key: &resourcepb.ResourceKey{
							Name:      name,
							Namespace: "default",
							Group:     group,
							Resource:  resourceName,
						},
						Folder: folderUID,
						Fields: map[string]any{},
					},
				})
			}
		}
		idx, err := backend.BuildIndex(ctx, resource.NamespacedResource{
			Namespace: "default",
			Group:     group,
			Resource:  resourceName,
		}, int64(len(items)), "test", func(index resource.ResourceIndex) (int64, error) {
			if err := index.BulkIndex(&resource.BulkIndexRequest{Items: items}); err != nil {
				return 0, err
			}
			return 1, nil
		}, nil, false, time.Time{}, 0)
		require.NoError(t, err)
		client.indexes[kind] = idx
	}
	return client
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

type recordingGetter struct {
	obj   runtime.Object
	err   error
	names []string
}

func (g *recordingGetter) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	g.names = append(g.names, name)
	if g.err != nil {
		return nil, g.err
	}
	return g.obj, nil
}

func countsContext(perms map[string][]string) context.Context {
	ctx := k8srequest.WithNamespace(context.Background(), "default")
	return identity.WithRequester(ctx, &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  7,
		UserUID: "restricted-user",
		OrgID:   1,
		Permissions: map[int64]map[string][]string{
			1: perms,
		},
	})
}

func folderScope(uid string) string {
	return folder.ScopeFoldersProvider.GetResourceScopeUID(uid)
}

func serveFolderCounts(t *testing.T, ctx context.Context, name string, getter rest.Getter, search resourcepb.ResourceIndexClient) *folders.DescendantCounts {
	t.Helper()
	h := &subCountREST{getter: getter, searcher: search}
	resp := &recordingResponder{}
	handler, err := h.Connect(ctx, name, nil, resp)
	require.NoError(t, err)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+name+"/counts", nil))
	require.NoError(t, resp.err)
	counts, ok := resp.obj.(*folders.DescendantCounts)
	require.True(t, ok)
	return counts
}

func countFor(counts *folders.DescendantCounts, resourceName string) (int64, bool) {
	for _, c := range counts.Counts {
		if c.Resource == resourceName {
			return c.Count, true
		}
	}
	return 0, false
}

func requireHiddenCount(t *testing.T, counts *folders.DescendantCounts, resourceName string) {
	t.Helper()
	n, ok := countFor(counts, resourceName)
	if ok {
		require.Zero(t, n, "count of %s a caller cannot list in this folder", resourceName)
	}
}

func requireVisibleCount(t *testing.T, counts *folders.DescendantCounts, resourceName string, want int64) {
	t.Helper()
	n, ok := countFor(counts, resourceName)
	require.True(t, ok, "expected a count for %s", resourceName)
	require.Equal(t, want, n, "count for %s", resourceName)
}

func TestFolderCounts_KindReadFiltersIndexCounts(t *testing.T) {
	searcher := buildCountIndexes(t)
	// The index really holds the secret-folder dashboard count the handler must not echo.
	n, err := searcher.indexes["dashboard.grafana.app/dashboards"].DocCount(context.Background(), secretFolder, nil)
	require.NoError(t, err)
	require.Equal(t, secretDashboards, n)

	hidden := []string{"dashboards", "variables", "librarypanels", "alertrules", "recordingrules"}

	tests := []struct {
		name   string
		perms  map[string][]string
		want   map[string]int64
		hidden []string
	}{
		{
			name: "folder read does not reveal child counts",
			perms: map[string][]string{
				folder.ActionFoldersRead: {folderScope(secretFolder)},
			},
			hidden: hidden,
		},
		{
			name: "folder read on every folder still hides child counts",
			perms: map[string][]string{
				folder.ActionFoldersRead: {folder.ScopeFoldersAll},
			},
			hidden: hidden,
		},
		{
			name: "dashboard read on this folder reveals only dashboards",
			perms: map[string][]string{
				folder.ActionFoldersRead:        {folderScope(secretFolder)},
				dashboards.ActionDashboardsRead: {folderScope(secretFolder)},
			},
			want:   map[string]int64{"dashboards": secretDashboards},
			hidden: []string{"variables", "librarypanels", "alertrules", "recordingrules"},
		},
		{
			name: "dashboard read on a different folder does not reveal this folder",
			perms: map[string][]string{
				folder.ActionFoldersRead:        {folderScope(secretFolder)},
				dashboards.ActionDashboardsRead: {folderScope(otherFolder)},
			},
			hidden: hidden,
		},
		{
			name: "read of one dashboard does not reveal the folder total",
			perms: map[string][]string{
				folder.ActionFoldersRead:        {folderScope(secretFolder)},
				dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsProvider.GetResourceScopeUID("one-dash")},
			},
			hidden: hidden,
		},
		{
			name: "wildcard dashboard read reveals dashboards in the folder",
			perms: map[string][]string{
				folder.ActionFoldersRead:        {folderScope(secretFolder)},
				dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsAll},
			},
			want:   map[string]int64{"dashboards": secretDashboards},
			hidden: []string{"variables", "librarypanels", "alertrules", "recordingrules"},
		},
		{
			name: "folder view action set reveals every bundled kind",
			perms: map[string][]string{
				"folders:view": {folderScope(secretFolder)},
			},
			want: map[string]int64{
				"dashboards":     secretDashboards,
				"variables":      secretVariables,
				"librarypanels":  secretLibraryPanels,
				"alertrules":     secretAlertRules,
				"recordingrules": secretRecordingRules,
			},
		},
		{
			name: "folder admin action set reveals every bundled kind",
			perms: map[string][]string{
				"folders:admin": {folderScope(secretFolder)},
			},
			want: map[string]int64{
				"dashboards":     secretDashboards,
				"variables":      secretVariables,
				"librarypanels":  secretLibraryPanels,
				"alertrules":     secretAlertRules,
				"recordingrules": secretRecordingRules,
			},
		},
		{
			name: "folder edit action set reveals every bundled kind",
			perms: map[string][]string{
				"folders:edit": {folderScope(secretFolder)},
			},
			want: map[string]int64{
				"dashboards":     secretDashboards,
				"variables":      secretVariables,
				"librarypanels":  secretLibraryPanels,
				"alertrules":     secretAlertRules,
				"recordingrules": secretRecordingRules,
			},
		},
		{
			name: "dashboard view does not reveal alert rules",
			perms: map[string][]string{
				folder.ActionFoldersRead: {folderScope(secretFolder)},
				"dashboards:view":        {folderScope(secretFolder)},
			},
			want:   map[string]int64{"dashboards": secretDashboards},
			hidden: []string{"variables", "librarypanels", "alertrules", "recordingrules"},
		},
		{
			name: "alert rule read reveals alert and recording rules only",
			perms: map[string][]string{
				folder.ActionFoldersRead:             {folderScope(secretFolder)},
				accesscontrol.ActionAlertingRuleRead: {folderScope(secretFolder)},
			},
			want: map[string]int64{
				"alertrules":     secretAlertRules,
				"recordingrules": secretRecordingRules,
			},
			hidden: []string{"dashboards", "variables", "librarypanels"},
		},
		{
			name: "library panel read reveals only library panels",
			perms: map[string][]string{
				folder.ActionFoldersRead:              {folderScope(secretFolder)},
				accesscontrol.ActionLibraryPanelsRead: {folderScope(secretFolder)},
			},
			want:   map[string]int64{"librarypanels": secretLibraryPanels},
			hidden: []string{"dashboards", "variables", "alertrules", "recordingrules"},
		},
		{
			name: "variable read on all folders reveals variables in this folder",
			perms: map[string][]string{
				folder.ActionFoldersRead:          {folderScope(secretFolder)},
				accesscontrol.ActionVariablesRead: {folder.ScopeFoldersAll},
			},
			want:   map[string]int64{"variables": secretVariables},
			hidden: []string{"dashboards", "librarypanels", "alertrules", "recordingrules"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getter := &recordingGetter{obj: &folders.Folder{ObjectMeta: metav1.ObjectMeta{Name: secretFolder}}}
			before := len(searcher.reqs)
			counts := serveFolderCounts(t, countsContext(tt.perms), secretFolder, getter, searcher)
			require.Equal(t, []string{secretFolder}, getter.names)
			require.Greater(t, len(searcher.reqs), before)
			for _, req := range searcher.reqs[before:] {
				require.Equal(t, []string{secretFolder}, folderFilter(req.folders), "stats folder must be the folder that was authorized")
			}
			for resourceName, want := range tt.want {
				requireVisibleCount(t, counts, resourceName, want)
			}
			for _, resourceName := range tt.hidden {
				requireHiddenCount(t, counts, resourceName)
			}
		})
	}
}

func TestFolderCounts_DeniedFolderGetDoesNotCount(t *testing.T) {
	searcher := buildCountIndexes(t)
	getter := &recordingGetter{err: errMissingIndex("gone")}
	h := &subCountREST{getter: getter, searcher: searcher}
	handler, err := h.Connect(countsContext(map[string][]string{
		dashboards.ActionDashboardsRead: {folderScope(secretFolder)},
	}), secretFolder, nil, &recordingResponder{})
	require.Error(t, err)
	require.Nil(t, handler)
	require.Empty(t, searcher.reqs)
}

func TestValidateOnDelete_StillSeesHiddenChildCounts(t *testing.T) {
	searcher := buildCountIndexes(t)
	err := validateOnDelete(countsContext(map[string][]string{
		folder.ActionFoldersRead: {folderScope(secretFolder)},
	}), &folders.Folder{ObjectMeta: metav1.ObjectMeta{Name: secretFolder, Namespace: "default"}}, searcher, &metav1.DeleteOptions{}, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "folder.not-empty")
	require.Regexp(t, `contains [1-9][0-9]* `, err.Error())
}

func TestServiceAuthorizerAllowsSignedInUserFolderGet(t *testing.T) {
	user := &identity.StaticRequester{
		Type:   claims.TypeUser,
		UserID: 7,
		OrgID:  1,
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
	decision, _, err := grafanaauthorizer.NewServiceAuthorizer().Authorize(identity.WithRequester(context.Background(), user), authorizer.AttributesRecord{
		User:            user,
		Verb:            "get",
		APIGroup:        "folder.grafana.app",
		Resource:        "folders",
		Subresource:     "counts",
		Name:            secretFolder,
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
}
