package folders

import (
	"fmt"
	"math"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/services/folder"
)

// maxFolderChildrenContinueMultiple is how many maximum-size pages a continue
// token may skip. Tokens above that are rejected before folder search runs.
const maxFolderChildrenContinueMultiple = 10

func maxFolderChildrenOffset() int64 {
	return int64(childrenMaxLimit) * maxFolderChildrenContinueMultiple
}

func TestSubChildren_GeneralFolderRejectsUncappedContinueBeforeSearch(t *testing.T) {
	getter := &stubGetter{err: fmt.Errorf("general folder must not be loaded")}
	search := &capturingSearchClient{resp: childrenFieldValueResponse("a", "Alpha")}
	rest := &subChildrenREST{getter: getter, searcher: search}

	resp := &recordingResponder{}
	handler, err := rest.Connect(newChildrenCtx(), folder.GeneralFolderUID, nil, resp)
	require.NoError(t, err)
	require.NotNil(t, handler)

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(
		"GET", fmt.Sprintf("/general/children?continue=%d", math.MaxInt32), nil))

	if search.lastReq != nil {
		t.Fatalf("search ran with offset %d before the handler rejected continue=%d", search.lastReq.Offset, math.MaxInt32)
	}
	require.ErrorContains(t, resp.err, fmt.Sprintf("continue token exceeds maximum offset of %d", maxFolderChildrenOffset()))
	require.Nil(t, resp.obj)
}

func TestSubChildren_NamedFolderRejectsUncappedContinueBeforeSearch(t *testing.T) {
	getter := &stubGetter{obj: &folders.Folder{ObjectMeta: metav1.ObjectMeta{Name: "parent"}}}
	search := &capturingSearchClient{resp: childrenFieldValueResponse("a", "Alpha")}
	rest := &subChildrenREST{getter: getter, searcher: search}

	for _, continueToken := range []int64{maxFolderChildrenOffset() + 1, math.MaxInt32, math.MaxInt32 + 1} {
		t.Run(fmt.Sprintf("continue=%d", continueToken), func(t *testing.T) {
			search.lastReq = nil
			resp := &recordingResponder{}
			handler, err := rest.Connect(newChildrenCtx(), "parent", nil, resp)
			require.NoError(t, err)

			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(
				"GET", fmt.Sprintf("/parent/children?continue=%d", continueToken), nil))

			if search.lastReq != nil {
				t.Fatalf("search ran with offset %d before the handler rejected continue=%d", search.lastReq.Offset, continueToken)
			}
			require.ErrorContains(t, resp.err, fmt.Sprintf("continue token exceeds maximum offset of %d", maxFolderChildrenOffset()))
			require.Nil(t, resp.obj)
		})
	}
}

func TestSubChildren_ContinueAtMaximumOffsetIsForwarded(t *testing.T) {
	getter := &stubGetter{obj: &folders.Folder{ObjectMeta: metav1.ObjectMeta{Name: "parent"}}}
	search := &capturingSearchClient{resp: childrenFieldValueResponse("a", "Alpha")}
	rest := &subChildrenREST{getter: getter, searcher: search}

	resp := &recordingResponder{}
	handler, err := rest.Connect(newChildrenCtx(), "parent", nil, resp)
	require.NoError(t, err)

	offset := maxFolderChildrenOffset()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(
		"GET", fmt.Sprintf("/parent/children?continue=%d", offset), nil))

	require.NoError(t, resp.err)
	require.NotNil(t, search.lastReq)
	require.Equal(t, offset, search.lastReq.Offset)
}
