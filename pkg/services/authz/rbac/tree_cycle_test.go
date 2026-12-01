package rbac

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
)

// checkInheritedPermissions walks Ancestors. listPermissionWithFolderAuthz
// walks Children via buildItemList. A parent cycle must not keep either walk running.
func TestRBACFolderTreeWalksTerminateOnParentCycle(t *testing.T) {
	parentOfA := "folder-b"
	parentOfB := "folder-a"
	tree := newFolderTree([]store.Folder{
		{UID: "folder-a", ParentUID: &parentOfA},
		{UID: "folder-b", ParentUID: &parentOfB},
	})

	t.Run("ancestors", func(t *testing.T) {
		ancestors := collectRBACNodes(t, tree.Ancestors("folder-a"))
		requireUniqueRBACUIDs(t, ancestors)
		require.LessOrEqual(t, len(ancestors), 2)
		require.NotEmpty(t, ancestors)
	})

	t.Run("children", func(t *testing.T) {
		children := collectRBACNodes(t, tree.Children("folder-a"))
		requireUniqueRBACUIDs(t, children)
		require.LessOrEqual(t, len(children), 2)
	})
}

func collectRBACNodes(t *testing.T, seq func(yield func(folderNode) bool)) []folderNode {
	t.Helper()
	done := make(chan []folderNode, 1)
	go func() {
		const limit = 8
		out := make([]folderNode, 0, limit)
		for node := range seq {
			out = append(out, node)
			if len(out) > limit {
				break
			}
		}
		done <- out
	}()
	select {
	case out := <-done:
		return out
	case <-time.After(2 * time.Second):
		t.Fatal("rbac folder tree walk did not finish")
		return nil
	}
}

func requireUniqueRBACUIDs(t *testing.T, nodes []folderNode) {
	t.Helper()
	seen := make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		if _, ok := seen[node.UID]; ok {
			t.Fatalf("walk yielded folder %q more than once: %+v", node.UID, nodes)
		}
		seen[node.UID] = struct{}{}
	}
}
