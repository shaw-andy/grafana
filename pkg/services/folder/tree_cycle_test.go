package folder

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Two folders that name each other as parent are what a mutual move persists.
// Ancestors and Children are the walks library-panel permission checks and
// authz folder expansion use. Both must stop without repeating a folder.
func TestFolderTreeWalksTerminateOnParentCycle(t *testing.T) {
	tree := NewFolderTree([]*Folder{
		{UID: "folder-a", Title: "A", ParentUID: "folder-b"},
		{UID: "folder-b", Title: "B", ParentUID: "folder-a"},
	})

	t.Run("ancestors", func(t *testing.T) {
		ancestors := collectFolderNodes(t, tree.Ancestors("folder-a"))
		requireUniqueFolderUIDs(t, ancestors)
		require.LessOrEqual(t, len(ancestors), 2)
		require.NotEmpty(t, ancestors)
	})

	t.Run("children", func(t *testing.T) {
		children := collectFolderNodes(t, tree.Children("folder-a"))
		requireUniqueFolderUIDs(t, children)
		require.LessOrEqual(t, len(children), 2)
	})
}

func collectFolderNodes(t *testing.T, seq func(yield func(FolderNode) bool)) []FolderNode {
	t.Helper()
	done := make(chan []FolderNode, 1)
	go func() {
		const limit = 8
		out := make([]FolderNode, 0, limit)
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
		t.Fatal("folder tree walk did not finish")
		return nil
	}
}

func requireUniqueFolderUIDs(t *testing.T, nodes []FolderNode) {
	t.Helper()
	seen := make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		if _, ok := seen[node.UID]; ok {
			t.Fatalf("walk yielded folder %q more than once: %+v", node.UID, nodes)
		}
		seen[node.UID] = struct{}{}
	}
}
