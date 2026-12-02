package display

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/selection"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// maxDisplayKeysPerRequest is the most key query parameters one display request
// may carry. The UI already batches at this size
// (public/app/features/search/service/deletedDashboardsCache.ts,
// IAM_DISPLAY_BATCH_SIZE). A larger request is a client error and must not
// start identity lookups.
const maxDisplayKeysPerRequest = 200

// maxDisplaySearchConcurrency is the most display searches that may run at
// once. After UID and ID lookups are batched, a request needs at most four:
// users and service accounts, each by UID and by internal ID.
const maxDisplaySearchConcurrency = 4

func TestDisplayHandlerRejectsTooManyKeysBeforeLookup(t *testing.T) {
	store := &recordingDisplayStore{}
	search := &countingIndexClient{}
	handler := NewDisplayHandler(
		NewLegacyDisplayProvider(store),
		NewSearchDisplayProvider(search),
	)

	rec := httptest.NewRecorder()
	handler.handleDisplay(rec, displayRequest(t, distinctUIDs(maxDisplayKeysPerRequest+1)))

	require.GreaterOrEqual(t, rec.Code, 400)
	require.Less(t, rec.Code, 500)
	require.Zero(t, store.calls, "legacy lookup ran before the request was refused")
	require.Zero(t, search.calls.Load(), "search lookup ran before the request was refused")
}

func TestDisplayHandlerLooksUpASingleKey(t *testing.T) {
	store := &recordingDisplayStore{}
	search := &countingIndexClient{}
	handler := NewDisplayHandler(
		NewLegacyDisplayProvider(store),
		NewSearchDisplayProvider(search),
	)

	rec := httptest.NewRecorder()
	handler.handleDisplay(rec, displayRequest(t, []string{"user:u000000001"}))

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, 1, store.calls)
	require.Equal(t, []string{"u000000001"}, store.query.UIDs)
	// The UID is unknown to legacy storage, so search resolves it once per
	// identity type and does not keep a goroutine per key.
	require.Equal(t, 2, int(search.calls.Load()))
}

func TestDisplayHandlerDedupesKeysBeforeLookup(t *testing.T) {
	store := &recordingDisplayStore{}
	search := &countingIndexClient{}
	handler := NewDisplayHandler(
		NewLegacyDisplayProvider(store),
		NewSearchDisplayProvider(search),
	)

	keys := make([]string, 0, 40)
	for i := 0; i < 10; i++ {
		keys = append(keys, "same-uid", "user:same-uid", "service-account:same-uid", "user:5")
	}

	rec := httptest.NewRecorder()
	handler.handleDisplay(rec, displayRequest(t, keys))

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, 1, store.calls)
	require.Equal(t, []string{"same-uid"}, store.query.UIDs)
	require.Equal(t, []int64{5}, store.query.IDs)
	// Unknown UID: one users search and one service-account search, plus the
	// same pair for the internal id. Duplicates must not multiply either.
	require.Equal(t, 4, int(search.calls.Load()))
	assertBatchedSearches(t, search.requests(), []string{"same-uid"}, []string{"5"})
}

func TestDisplayHandlerBatchesEveryKeyIntoOneSearchPerIdentityType(t *testing.T) {
	store := &recordingDisplayStore{}
	search := &countingIndexClient{}
	handler := NewDisplayHandler(
		NewLegacyDisplayProvider(store),
		NewSearchDisplayProvider(search),
	)

	uids := distinctUIDs(maxDisplayKeysPerRequest)
	rec := httptest.NewRecorder()
	handler.handleDisplay(rec, displayRequest(t, uids))

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, 1, store.calls)
	require.ElementsMatch(t, uids, store.query.UIDs)
	require.Equal(t, 2, int(search.calls.Load()))
	assertBatchedSearches(t, search.requests(), uids, nil)
}

func TestSearchDisplayBoundsFanout(t *testing.T) {
	uids := distinctUIDs(40)
	ids := make([]string, 10)
	for i := range ids {
		ids[i] = fmt.Sprintf("%d", i+1)
	}
	keys := append(append([]string{}, uids...), ids...)

	client := &blockingIndexClient{release: make(chan struct{})}
	provider := NewSearchDisplayProvider(client)

	done := make(chan error, 1)
	go func() {
		_, err := provider.GetDisplayList(context.Background(), authlib.NamespaceInfo{Value: "default", OrgID: 1}, keys)
		done <- err
	}()

	deadline := time.Now().Add(3 * time.Second)
	var last int32 = -1
	stableSince := time.Now()
	for {
		if client.max.Load() > int32(maxDisplaySearchConcurrency) || time.Now().After(deadline) {
			break
		}
		calls := client.calls.Load()
		if calls > 0 && calls == client.inflight.Load() {
			if calls != last {
				last = calls
				stableSince = time.Now()
			} else if time.Since(stableSince) >= 200*time.Millisecond {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	close(client.release)
	require.NoError(t, <-done)

	require.LessOrEqual(t, int(client.max.Load()), maxDisplaySearchConcurrency)
	require.Equal(t, 4, int(client.calls.Load()))
	assertBatchedSearches(t, client.requests(), uids, ids)
}

func displayRequest(t *testing.T, keys []string) *http.Request {
	t.Helper()
	query := url.Values{}
	for _, key := range keys {
		query.Add("key", key)
	}
	req := httptest.NewRequest(http.MethodGet, "/apis/iam.grafana.app/v0alpha1/namespaces/default/display?"+query.Encode(), nil)
	req = req.WithContext(identity.WithRequester(req.Context(), &user.SignedInUser{
		UserID:    2,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
	}))
	return req
}

func distinctUIDs(n int) []string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("uid-%04d", i)
	}
	return keys
}

func assertBatchedSearches(t *testing.T, reqs []*resourcepb.ResourceSearchRequest, uids []string, ids []string) {
	t.Helper()
	var uidResources, idResources []string
	for _, req := range reqs {
		require.NotNil(t, req.Options)
		require.NotNil(t, req.Options.Key)
		switch {
		case len(req.Options.Fields) == 1:
			field := req.Options.Fields[0]
			require.Equal(t, resource.SEARCH_FIELD_NAME, field.Key)
			require.Equal(t, string(selection.In), field.Operator)
			require.ElementsMatch(t, uids, field.Values)
			uidResources = append(uidResources, req.Options.Key.Resource)
		case len(req.Options.Labels) == 1:
			label := req.Options.Labels[0]
			require.Equal(t, string(selection.In), label.Operator)
			require.ElementsMatch(t, ids, label.Values)
			idResources = append(idResources, req.Options.Key.Resource)
		default:
			t.Fatalf("search %s was not one batched UID or ID lookup: fields=%d labels=%d", req.Options.Key.Resource, len(req.Options.Fields), len(req.Options.Labels))
		}
	}
	require.ElementsMatch(t, []string{"users", "serviceaccounts"}, uidResources)
	if ids == nil {
		require.Empty(t, idResources)
		return
	}
	require.ElementsMatch(t, []string{"users", "serviceaccounts"}, idResources)
}

type recordingDisplayStore struct {
	mu    sync.Mutex
	calls int
	query legacy.ListDisplayQuery
}

func (s *recordingDisplayStore) ListDisplay(_ context.Context, _ authlib.NamespaceInfo, query legacy.ListDisplayQuery) (*legacy.ListUserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.query = query
	return &legacy.ListUserResult{}, nil
}

type countingIndexClient struct {
	mu    sync.Mutex
	reqs  []*resourcepb.ResourceSearchRequest
	calls atomic.Int32
}

func (c *countingIndexClient) Search(_ context.Context, in *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	c.calls.Add(1)
	c.mu.Lock()
	c.reqs = append(c.reqs, in)
	c.mu.Unlock()
	return &resourcepb.ResourceSearchResponse{}, nil
}

func (c *countingIndexClient) requests() []*resourcepb.ResourceSearchRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*resourcepb.ResourceSearchRequest, len(c.reqs))
	copy(out, c.reqs)
	return out
}

func (c *countingIndexClient) GetStats(context.Context, *resourcepb.ResourceStatsRequest, ...grpc.CallOption) (*resourcepb.ResourceStatsResponse, error) {
	return nil, fmt.Errorf("unused")
}

func (c *countingIndexClient) RebuildIndexes(context.Context, *resourcepb.RebuildIndexesRequest, ...grpc.CallOption) (*resourcepb.RebuildIndexesResponse, error) {
	return nil, fmt.Errorf("unused")
}

func (c *countingIndexClient) VectorSearch(context.Context, *resourcepb.VectorSearchRequest, ...grpc.CallOption) (*resourcepb.VectorSearchResponse, error) {
	return nil, fmt.Errorf("unused")
}

func (c *countingIndexClient) HybridSearch(context.Context, *resourcepb.HybridSearchRequest, ...grpc.CallOption) (*resourcepb.HybridSearchResponse, error) {
	return nil, fmt.Errorf("unused")
}

type blockingIndexClient struct {
	countingIndexClient
	release  chan struct{}
	inflight atomic.Int32
	max      atomic.Int32
}

func (c *blockingIndexClient) Search(ctx context.Context, in *resourcepb.ResourceSearchRequest, opts ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	cur := c.inflight.Add(1)
	for {
		old := c.max.Load()
		if cur <= old || c.max.CompareAndSwap(old, cur) {
			break
		}
	}
	defer c.inflight.Add(-1)

	c.calls.Add(1)
	c.mu.Lock()
	c.reqs = append(c.reqs, in)
	c.mu.Unlock()

	select {
	case <-c.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &resourcepb.ResourceSearchResponse{}, nil
}

func (c *blockingIndexClient) requests() []*resourcepb.ResourceSearchRequest {
	return c.countingIndexClient.requests()
}
