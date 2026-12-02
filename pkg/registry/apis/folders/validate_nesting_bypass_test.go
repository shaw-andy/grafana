package folders

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	authlib "github.com/grafana/authlib/types"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// nestingLimit is the deepest folder validateOnCreate accepts for the configured
// max depth. parents() counts the folder and every ancestor except the root
// sentinel, and create rejects only when that length is greater than maxDepth+1,
// so a folder at depth maxDepth+1 is still a legal parent to exist.
func nestingLimit(maxDepth int) int {
	return maxDepth + 1
}

// folderAt builds a folder whose parent annotation is parent. An empty parent
// is the root sentinel parents() stops on.
func folderAt(name, parent string) *folders.Folder {
	obj := &folders.Folder{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
		},
		Spec: folders.FolderSpec{Title: name},
	}
	if parent != "" {
		obj.Annotations = map[string]string{utils.AnnoKeyFolder: parent}
	}
	return obj
}

// chain builds depth folders named prefix1..prefix{depth}. prefix1 sits at the
// root. The last folder is the deepest.
func chain(prefix string, depth int) []*folders.Folder {
	out := make([]*folders.Folder, 0, depth)
	parent := ""
	for i := 1; i <= depth; i++ {
		name := fmt.Sprintf("%s%d", prefix, i)
		out = append(out, folderAt(name, parent))
		parent = name
	}
	return out
}

func registerFolders(t *testing.T, stored ...*folders.Folder) *grafanarest.MockStorage {
	t.Helper()
	storage := grafanarest.NewMockStorage(t)
	for _, f := range stored {
		storedFolder := f
		storage.On("Get", mock.Anything, storedFolder.Name, mock.Anything).Return(storedFolder, nil).Maybe()
	}
	return storage
}

// editorMoveClient allows the destination-write check and every tier probe on
// the source under both parents, so checkMoveAccess admits the move and the
// depth decision is the only thing left.
func editorMoveClient(source, oldParent, newParent string) authlib.AccessClient {
	gvr := folders.FolderResourceInfo.GroupVersionResource()
	allows := []allow{{
		group: gvr.Group, resource: gvr.Resource, verb: utils.VerbCreate, folder: newParent,
	}}
	for _, verb := range []string{utils.VerbGet, utils.VerbCreate, utils.VerbUpdate, utils.VerbDelete, utils.VerbSetPermissions} {
		allows = append(allows,
			allow{group: gvr.Group, resource: gvr.Resource, verb: verb, name: source, folder: newParent},
			allow{group: gvr.Group, resource: gvr.Resource, verb: verb, name: source, folder: oldParent},
		)
	}
	return newMockAccessClient(allows)
}

func moveContext() context.Context {
	return identity.WithRequester(context.Background(), &user.SignedInUser{UserID: 1, OrgID: 1})
}

func TestMoveOntoFolderAtNestingLimit(t *testing.T) {
	maxDepth := setting.DefaultMaxNestedFolderDepth
	limit := nestingLimit(maxDepth)

	// Destination chain is exactly as deep as creation allows. A further child
	// of its leaf is what validateOnCreate rejects.
	destination := chain("d", limit)
	leaf := destination[len(destination)-1]

	stored := append([]*folders.Folder{}, destination...)
	shallow := folderAt("shallow", "")
	stored = append(stored, shallow)

	storage := registerFolders(t, stored...)
	parents := newParentsGetter(storage, maxDepth)
	ctx := moveContext()

	t.Run("creation accepts the destination leaf and rejects one more level", func(t *testing.T) {
		require.NoError(t, validateOnCreate(ctx, leaf, parents, maxDepth))
		child := folderAt("one-past", leaf.Name)
		err := validateOnCreate(ctx, child, parents, maxDepth)
		require.Error(t, err)
		require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
	})

	t.Run("moving a folder with descendants under the leaf is rejected", func(t *testing.T) {
		// branch1 is a root folder. Its descendants are another full legal
		// chain, so accepting the move would stack a second limit under a
		// folder that is already at the limit.
		branch := chain("b", limit)
		moved := folderAt(branch[0].Name, "")
		moved.Namespace = "default"
		old := folderAt(branch[0].Name, "")
		updated := folderAt(branch[0].Name, leaf.Name)
		updated.Namespace = "default"

		// Descendants are indexed only under the folder being moved. Searching a
		// different folder finds nothing and must not clear the move.
		searcher := &mockSearchClient{folders: derefFolders(branch[1:])}
		err := validateOnUpdate(ctx, updated, old, storage, parents, searcher, editorMoveClient(moved.Name, "", leaf.Name), maxDepth)
		require.Error(t, err)
		require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
	})

	t.Run("moving a childless folder under the leaf is rejected", func(t *testing.T) {
		// The leaf is already at the depth create allows, so the moved folder
		// itself would sit past that depth even with no descendants.
		old := folderAt("leaf-move", "")
		updated := folderAt("leaf-move", leaf.Name)
		updated.Namespace = "default"
		searcher := &mockSearchClient{}
		err := validateOnUpdate(ctx, updated, old, storage, parents, searcher, editorMoveClient("leaf-move", "", leaf.Name), maxDepth)
		require.Error(t, err)
		require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
	})

	t.Run("moving a descendant chain from a shallower non-root parent under the leaf is rejected", func(t *testing.T) {
		// Old parent is shallower than the destination, so the "old parent is
		// already as deep" shortcut must not accept the move either.
		branch := chain("c", limit)
		old := folderAt(branch[0].Name, shallow.Name)
		updated := folderAt(branch[0].Name, leaf.Name)
		updated.Namespace = "default"
		searcher := &mockSearchClient{folders: derefFolders(branch[1:])}
		err := validateOnUpdate(ctx, updated, old, storage, parents, searcher, editorMoveClient(branch[0].Name, shallow.Name, leaf.Name), maxDepth)
		require.Error(t, err)
		require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
	})

	t.Run("moving a childless folder to the last depth create allows is accepted", func(t *testing.T) {
		// One step shallower than the leaf: the moved folder lands on the
		// deepest level create still accepts, and it has no children.
		parent := destination[len(destination)-2]
		old := folderAt("fits", "")
		updated := folderAt("fits", parent.Name)
		updated.Namespace = "default"
		searcher := &mockSearchClient{}
		err := validateOnUpdate(ctx, updated, old, storage, parents, searcher, editorMoveClient("fits", "", parent.Name), maxDepth)
		require.NoError(t, err)
	})

	t.Run("moving a folder with a child onto a parent that leaves no room for that child is rejected", func(t *testing.T) {
		// Same destination as the accepted leaf move. The child is what pushes
		// the tree past the limit, and that rejection already happens before
		// the zero-remaining shortcut.
		parent := destination[len(destination)-2]
		old := folderAt("with-child", "")
		updated := folderAt("with-child", parent.Name)
		updated.Namespace = "default"
		searcher := &mockSearchClient{folders: []folders.Folder{*folderAt("with-child-kid", "with-child")}}
		err := validateOnUpdate(ctx, updated, old, storage, parents, searcher, editorMoveClient("with-child", "", parent.Name), maxDepth)
		require.Error(t, err)
		require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
	})
}

func TestCheckSubtreeDepthZeroRemaining(t *testing.T) {
	const namespace = "default"
	maxDepth := setting.DefaultMaxNestedFolderDepth

	t.Run("remaining depth of zero is a depth error when children exist", func(t *testing.T) {
		searcher := &mockSearchClient{folders: []folders.Folder{*folderAt("child", "moved")}}
		err := checkSubtreeDepth(context.Background(), searcher, namespace, "moved", 0, maxDepth)
		require.Error(t, err)
		require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
		require.NotZero(t, searcher.searchCalls)
		require.Equal(t, "moved", searchedParent(t, searcher))
	})

	t.Run("remaining depth of zero is allowed when the folder has no children", func(t *testing.T) {
		searcher := &mockSearchClient{}
		err := checkSubtreeDepth(context.Background(), searcher, namespace, "moved", 0, maxDepth)
		require.NoError(t, err)
		require.NotZero(t, searcher.searchCalls)
	})
}

func TestCheckSubtreeDepthPaginationFailsClosed(t *testing.T) {
	// The walker stops after 1000 pages. A parent that still reports further
	// siblings at that point has not been fully checked, even when every page
	// that was read was itself shallow.
	searcher := &nonterminatingChildSearch{root: "moved"}
	err := checkSubtreeDepth(context.Background(), searcher, "default", "moved", 5, setting.DefaultMaxNestedFolderDepth)
	require.Error(t, err)
	require.ErrorIs(t, err, folder.ErrMaximumDepthReached)
	require.GreaterOrEqual(t, searcher.calls, 1000)
}

// nonterminatingChildSearch reports one shallow child of root and a hit count
// that never runs out, which is the condition getChildrenBatch treats as
// another page. Children of anyone else are empty, so the depth walk itself
// does not fail; only the unfinished sibling scan can.
type nonterminatingChildSearch struct {
	mockSearchClient
	root  string
	calls int
}

func (s *nonterminatingChildSearch) Search(_ context.Context, req *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	s.calls++
	parents := map[string]bool{}
	if req.Options != nil {
		for _, field := range req.Options.Fields {
			if field.Key == "folder" && field.Operator == "in" {
				for _, v := range field.Values {
					parents[v] = true
				}
			}
		}
	}
	if !parents[s.root] {
		return &resourcepb.ResourceSearchResponse{
			Results: &resourcepb.ResourceTable{},
		}, nil
	}
	return &resourcepb.ResourceSearchResponse{
		Results: &resourcepb.ResourceTable{Rows: []*resourcepb.ResourceTableRow{{
			Key: &resourcepb.ResourceKey{Name: "shallow-child"},
		}}},
		// Larger than every offset the 1000-page cap can reach.
		TotalHits: 1 << 62,
	}, nil
}

func derefFolders(in []*folders.Folder) []folders.Folder {
	out := make([]folders.Folder, 0, len(in))
	for _, f := range in {
		out = append(out, *f)
	}
	return out
}

func searchedParent(t *testing.T, searcher *mockSearchClient) string {
	t.Helper()
	require.NotNil(t, searcher.lastSearchRequest)
	require.NotNil(t, searcher.lastSearchRequest.Options)
	for _, field := range searcher.lastSearchRequest.Options.Fields {
		if field.Key == "folder" && len(field.Values) > 0 {
			return field.Values[0]
		}
	}
	t.Fatal("search did not filter on a parent folder")
	return ""
}
