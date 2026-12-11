package search

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blevesearch/bleve/v2"
	"github.com/blevesearch/bleve/v2/mapping"
	index "github.com/blevesearch/bleve_index_api"
	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// maxBleveSearchOffset matches folders.childrenMaxLimit * 10 and
// resource.maxSearchOffset. A larger offset must be rejected before it is
// copied into the bleve query as the number of hits to skip.
const maxBleveSearchOffset int64 = 500 * 10

// fromRecordingIndex records SearchInContext, which is where a request offset
// becomes bleve's From (the number of hits the collector skips). The inner
// index is a named field because bleve.Index has a method named Index, so
// embedding it does not implement the interface.
type fromRecordingIndex struct {
	inner    bleve.Index
	searches atomic.Int32
	lastFrom atomic.Int64
}

func (r *fromRecordingIndex) SearchInContext(ctx context.Context, req *bleve.SearchRequest) (*bleve.SearchResult, error) {
	r.searches.Add(1)
	if req != nil {
		r.lastFrom.Store(int64(req.From))
	}
	return r.inner.SearchInContext(ctx, req)
}

func (r *fromRecordingIndex) Index(id string, data interface{}) error { return r.inner.Index(id, data) }
func (r *fromRecordingIndex) Delete(id string) error                  { return r.inner.Delete(id) }
func (r *fromRecordingIndex) NewBatch() *bleve.Batch                  { return r.inner.NewBatch() }
func (r *fromRecordingIndex) Batch(b *bleve.Batch) error              { return r.inner.Batch(b) }
func (r *fromRecordingIndex) Document(id string) (index.Document, error) {
	return r.inner.Document(id)
}
func (r *fromRecordingIndex) DocCount() (uint64, error) { return r.inner.DocCount() }
func (r *fromRecordingIndex) Search(req *bleve.SearchRequest) (*bleve.SearchResult, error) {
	return r.inner.Search(req)
}
func (r *fromRecordingIndex) Fields() ([]string, error) { return r.inner.Fields() }
func (r *fromRecordingIndex) FieldDict(field string) (index.FieldDict, error) {
	return r.inner.FieldDict(field)
}
func (r *fromRecordingIndex) FieldDictRange(field string, startTerm []byte, endTerm []byte) (index.FieldDict, error) {
	return r.inner.FieldDictRange(field, startTerm, endTerm)
}
func (r *fromRecordingIndex) FieldDictPrefix(field string, termPrefix []byte) (index.FieldDict, error) {
	return r.inner.FieldDictPrefix(field, termPrefix)
}
func (r *fromRecordingIndex) Close() error                     { return r.inner.Close() }
func (r *fromRecordingIndex) Mapping() mapping.IndexMapping    { return r.inner.Mapping() }
func (r *fromRecordingIndex) Stats() *bleve.IndexStat          { return r.inner.Stats() }
func (r *fromRecordingIndex) StatsMap() map[string]interface{} { return r.inner.StatsMap() }
func (r *fromRecordingIndex) GetInternal(key []byte) ([]byte, error) {
	return r.inner.GetInternal(key)
}
func (r *fromRecordingIndex) SetInternal(key, val []byte) error { return r.inner.SetInternal(key, val) }
func (r *fromRecordingIndex) DeleteInternal(key []byte) error   { return r.inner.DeleteInternal(key) }
func (r *fromRecordingIndex) Name() string                      { return r.inner.Name() }
func (r *fromRecordingIndex) SetName(name string)               { r.inner.SetName(name) }
func (r *fromRecordingIndex) Advanced() (index.Index, error)    { return r.inner.Advanced() }

func newOffsetBleveIndex(t *testing.T, postRank bool) (*bleveIndex, *fromRecordingIndex) {
	t.Helper()
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	backend, err := NewBleveBackend(BleveOptions{
		Root:                 t.TempDir(),
		FileThreshold:        9999,
		PostRankAuthzEnabled: postRank,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(key.Group, key.Resource): DashboardSearchFieldsProviderForTest(),
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: key.Namespace, UserID: 1})
	built, err := backend.BuildIndex(ctx, key, 2, "test", func(idx resource.ResourceIndex) (int64, error) {
		return 1, idx.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{
			indexItem(key, "one"),
			indexItem(key, "two"),
		}})
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)

	concrete, ok := built.(*bleveIndex)
	require.True(t, ok)
	recording := &fromRecordingIndex{inner: concrete.index}
	concrete.index = recording
	return concrete, recording
}

func indexItem(key resource.NamespacedResource, name string) *resource.BulkIndexItem {
	return &resource.BulkIndexItem{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  name,
			Title: name,
			Key: &resourcepb.ResourceKey{
				Namespace: key.Namespace,
				Group:     key.Group,
				Resource:  key.Resource,
				Name:      name,
			},
		},
	}
}

func offsetSearchRequest(key resource.NamespacedResource, offset int64) *resourcepb.ResourceSearchRequest {
	return &resourcepb.ResourceSearchRequest{
		Options: &resourcepb.ListOptions{Key: &resourcepb.ResourceKey{
			Namespace: key.Namespace,
			Group:     key.Group,
			Resource:  key.Resource,
		}},
		Limit:  1,
		Offset: offset,
		Fields: []string{resource.SEARCH_FIELD_TITLE},
	}
}

func TestBleveSearchRejectsOffsetAbovePageMultipleBeforeIndexQuery(t *testing.T) {
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: key.Namespace, UserID: 1})
	access := &StubAccessClient{resourceResponses: map[string]bool{"dashboards": true}}

	for _, postRank := range []bool{false, true} {
		t.Run(fmt.Sprintf("postRank=%t", postRank), func(t *testing.T) {
			for _, offset := range []int64{maxBleveSearchOffset + 1, math.MaxInt32} {
				t.Run(fmt.Sprintf("offset=%d", offset), func(t *testing.T) {
					idx, recording := newOffsetBleveIndex(t, postRank)
					var client authlib.AccessClient
					if postRank {
						client = access
					}

					rsp, err := idx.Search(ctx, client, offsetSearchRequest(key, offset), nil, resource.NewSearchStats("test"))
					require.NoError(t, err)
					require.NotNil(t, rsp)
					if recording.searches.Load() != 0 {
						t.Fatalf("index query ran %d time(s) with from=%d for offset %d before rejection", recording.searches.Load(), recording.lastFrom.Load(), offset)
					}
					require.NotNil(t, rsp.Error)
					require.Equal(t, int32(http.StatusBadRequest), rsp.Error.Code)
					require.Contains(t, rsp.Error.Message, fmt.Sprintf("offset exceeds maximum of %d", maxBleveSearchOffset))
				})
			}
		})
	}
}

func TestBleveSearchForwardsOffsetAtMaximum(t *testing.T) {
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: key.Namespace, UserID: 1})

	t.Run("in-searcher copies offset into from", func(t *testing.T) {
		idx, recording := newOffsetBleveIndex(t, false)
		rsp, err := idx.Search(ctx, nil, offsetSearchRequest(key, maxBleveSearchOffset), nil, resource.NewSearchStats("test"))
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Equal(t, int32(1), recording.searches.Load())
		require.Equal(t, maxBleveSearchOffset, recording.lastFrom.Load())
	})

	t.Run("post-rank still queries for an in-bound offset", func(t *testing.T) {
		idx, recording := newOffsetBleveIndex(t, true)
		access := &StubAccessClient{resourceResponses: map[string]bool{"dashboards": true}}
		rsp, err := idx.Search(ctx, access, offsetSearchRequest(key, maxBleveSearchOffset), nil, resource.NewSearchStats("test"))
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Positive(t, recording.searches.Load())
	})
}
