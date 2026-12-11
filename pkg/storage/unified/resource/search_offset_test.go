package resource

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// maxSearchOffset matches folders.childrenMaxLimit * 10. Search must reject a
// larger offset before it asks an index to run the query. The same bound is
// asserted by the folder children continue-token tests.
const maxSearchOffset int64 = 500 * 10

type offsetRecordingIndex struct {
	MockResourceIndex
	searches   atomic.Int32
	lastOffset atomic.Int64
}

func (m *offsetRecordingIndex) Search(_ context.Context, _ types.AccessClient, req *resourcepb.ResourceSearchRequest, _ []ResourceIndex, _ *SearchStats) (*resourcepb.ResourceSearchResponse, error) {
	m.searches.Add(1)
	if req != nil {
		m.lastOffset.Store(req.Offset)
	}
	return &resourcepb.ResourceSearchResponse{}, nil
}

func newOffsetSearchServer(t *testing.T, index *offsetRecordingIndex) *searchServer {
	t.Helper()
	key := NamespacedResource{Namespace: "ns", Group: "group", Resource: "resource"}
	backend := &mockSearchBackend{
		cache: map[NamespacedResource]ResourceIndex{key: index},
	}
	support, err := newSearchServer(SearchOptions{
		Backend: backend,
		Resources: &TestDocumentBuilderSupplier{
			GroupsResources: map[string]string{"group": "resource"},
		},
		InitMinCount: 1,
	}, &mockStorageBackend{}, nil, nil, nil, nil, nil, nil, nil, nil)
	require.NoError(t, err)
	return support
}

func searchOffsetRequest(offset int64) *resourcepb.ResourceSearchRequest {
	return &resourcepb.ResourceSearchRequest{
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: "ns",
				Group:     "group",
				Resource:  "resource",
			},
		},
		Limit:  10,
		Offset: offset,
	}
}

func TestSearchRejectsOffsetAbovePageMultipleBeforeIndexQuery(t *testing.T) {
	for _, offset := range []int64{maxSearchOffset + 1, math.MaxInt32, int64(math.MaxInt32) + 1} {
		t.Run(fmt.Sprintf("offset=%d", offset), func(t *testing.T) {
			index := &offsetRecordingIndex{}
			support := newOffsetSearchServer(t, index)

			rsp, err := support.Search(context.Background(), searchOffsetRequest(offset))
			require.NoError(t, err)
			require.NotNil(t, rsp)
			if index.searches.Load() != 0 {
				t.Fatalf("index query ran with offset %d before rejection", index.lastOffset.Load())
			}
			require.NotNil(t, rsp.Error)
			require.Equal(t, http.StatusBadRequest, int(rsp.Error.Code))
			require.Contains(t, rsp.Error.Message, fmt.Sprintf("offset exceeds maximum of %d", maxSearchOffset))
		})
	}
}

func TestSearchForwardsOffsetAtMaximum(t *testing.T) {
	index := &offsetRecordingIndex{}
	support := newOffsetSearchServer(t, index)

	rsp, err := support.Search(context.Background(), searchOffsetRequest(maxSearchOffset))
	require.NoError(t, err)
	require.Nil(t, rsp.Error)
	require.Equal(t, int32(1), index.searches.Load())
	require.Equal(t, maxSearchOffset, index.lastOffset.Load())
}
