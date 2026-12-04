package team

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/runtime/schema"

	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
	"github.com/grafana/grafana/pkg/storage/unified/search/builders"
)

// maxForwardedTeamQueryLen is the longest query string the handler may hand to
// the index. A few hundred characters of nested "*a" already take seconds to
// compile into the wildcard automaton, so a forwarded query has to stay small.
const maxForwardedTeamQueryLen = 256

// Team search is the operation under test. These siblings copy a caller query
// toward search and are not covered here:
//   - pkg/registry/apis/dashboard/search.go convertHttpSearchRequestToResourceSearchRequest
//     (lexical dashboard search; same index wildcard compiler, different route)
//   - pkg/registry/apis/iam/user/search.go already escapes '*' and '?' before wrapping
//     the query, so it does not forward a caller-supplied nested wildcard
//   - pkg/services/team/teamapi/team.go legacy /api/teams/search sends the query to SQL
//     LIKE, which does not build this automaton
//   - pkg/registry/apis/iam/team/legacy_search.go forwards whatever the handler already
//     put on the request; the handler tests below cover that string

func TestTeamSearchNestedWildcardDoesNotStallUnifiedIndex(t *testing.T) {
	unified, legacy := newUnifiedTeamSearch(t, "Platform")
	handler := newTeamSearchHandler(t, unified, legacy)

	// 192 repetitions is a few hundred bytes and, unescaped, compiles two
	// wildcard automata (title and title_phrase) that take seconds.
	query := strings.Repeat("*a", 192)
	started := time.Now()
	rr := doTeamSearch(handler, query)
	elapsed := time.Since(started)

	require.Less(t, elapsed, time.Second, "team search evaluated an unbounded wildcard in the unified index")
	require.Nil(t, legacy.LastSearchRequest, "unified read mode must not send this query to legacy search")
	if unified.got == nil {
		require.Equal(t, http.StatusBadRequest, rr.Code, "a query the index never sees must be rejected")
		return
	}
	requireBoundedTeamQuery(t, unified.got.Query)
}

func TestTeamSearchEscapesWildcardMetacharacters(t *testing.T) {
	client := &MockClient{MockResponses: []*resourcepb.ResourceSearchResponse{{}}}
	handler := &SearchHandler{client: client, tracer: tracing.NewNoopTracerService()}

	rr := doTeamSearch(handler, `west?ops*team`)
	require.NotNil(t, client.LastSearchRequest)
	requireBoundedTeamQuery(t, client.LastSearchRequest.Query)
	require.Contains(t, []int{http.StatusOK, http.StatusBadRequest}, rr.Code)
}

func TestTeamSearchRejectsOversizedQuery(t *testing.T) {
	client := &MockClient{MockResponses: []*resourcepb.ResourceSearchResponse{{}}}
	handler := &SearchHandler{client: client, tracer: tracing.NewNoopTracerService()}

	rr := doTeamSearch(handler, strings.Repeat("a", maxForwardedTeamQueryLen+1))
	if client.LastSearchRequest == nil {
		require.Equal(t, http.StatusBadRequest, rr.Code)
		return
	}
	requireBoundedTeamQuery(t, client.LastSearchRequest.Query)
}

func TestTeamSearchLiteralQueryStillMatches(t *testing.T) {
	unified, legacy := newUnifiedTeamSearch(t, "Platform")
	handler := newTeamSearchHandler(t, unified, legacy)

	rr := doTeamSearch(handler, "platform")
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NotNil(t, unified.got)
	requireBoundedTeamQuery(t, unified.got.Query)

	var body iamv0alpha1.GetSearchTeamsResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Equal(t, int64(1), body.TotalHits)
	require.Equal(t, "Platform", body.Hits[0].Title)
}

func newTeamSearchHandler(t *testing.T, unified, legacy resourcepb.ResourceIndexClient) *SearchHandler {
	t.Helper()
	gr := iamv0alpha1.TeamResourceInfo.GroupResource()
	cfg := &setting.Cfg{
		UnifiedStorage: map[string]setting.UnifiedStorageConfig{
			gr.String(): {DualWriterMode: rest.Mode4},
		},
	}
	client := resource.NewSearchClient(dualwrite.NewSearchAdapter(dualwrite.ProvideServiceForTests(cfg)), gr, unified, legacy)
	return NewSearchHandler(tracing.NewNoopTracerService(), client, nil)
}

func newUnifiedTeamSearch(t *testing.T, title string) (*unifiedIndexClient, *MockClient) {
	t.Helper()
	gr := iamv0alpha1.TeamResourceInfo.GroupResource()
	gvr := iamv0alpha1.TeamResourceInfo.GroupVersionResource()
	key := resource.NamespacedResource{Namespace: "default", Group: gr.Group, Resource: gr.Resource}
	provider := resource.NewMapProvider(
		map[schema.GroupVersionResource][]resource.SearchFieldDefinition{gvr: builders.TeamSearchFields},
		map[schema.GroupResource]string{gr: gvr.Version},
	)
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 9999,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(gr.Group, gr.Resource): provider,
		}),
	}, resource.ProvideIndexMetrics(prometheus.NewRegistry()))
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: key.Namespace})
	index, err := backend.BuildIndex(ctx, key, 1, "test", func(resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)
	require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  "team-platform",
			Title: title,
			Key: &resourcepb.ResourceKey{
				Namespace: key.Namespace,
				Group:     key.Group,
				Resource:  key.Resource,
				Name:      "team-platform",
			},
		},
	}}}))

	return &unifiedIndexClient{index: index}, &MockClient{}
}

func doTeamSearch(handler *SearchHandler, query string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/searchTeams?query="+url.QueryEscape(query), nil)
	req = req.WithContext(identity.WithRequester(req.Context(), &user.SignedInUser{
		UserID:    7,
		Namespace: "default",
		OrgID:     1,
	}))
	handler.DoTeamSearch(rr, req)
	return rr
}

func requireBoundedTeamQuery(t *testing.T, query string) {
	t.Helper()
	require.LessOrEqual(t, len(query), maxForwardedTeamQueryLen)
	stars := make([]int, 0, 2)
	escaped := false
	for i, r := range query {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		switch r {
		case '*':
			stars = append(stars, i)
		case '?':
			t.Fatalf("team search forwarded an unescaped question mark in %q", query)
		}
	}
	switch len(stars) {
	case 0:
	case 1:
		require.True(t, stars[0] == 0 || stars[0] == len(query)-1, "wildcard must be a prefix or suffix, got %q", query)
	case 2:
		require.Equal(t, 0, stars[0], query)
		require.Equal(t, len(query)-1, stars[1], query)
	default:
		t.Fatalf("team search forwarded a nested wildcard %q", query)
	}
}

type unifiedIndexClient struct {
	resourcepb.ResourceIndexClient
	index resource.ResourceIndex
	got   *resourcepb.ResourceSearchRequest
}

func (c *unifiedIndexClient) Search(ctx context.Context, in *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	c.got = in
	return c.index.Search(ctx, nil, in, nil, resource.NewSearchStats("team-search"))
}
