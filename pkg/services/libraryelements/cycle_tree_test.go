package libraryelements

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/folder"
)

func TestInheritedScopesStopOnFolderCycle(t *testing.T) {
	tree := folder.NewFolderTree([]*folder.Folder{
		{UID: "folder-a", Title: "Folder A", ParentUID: "folder-b"},
		{UID: "folder-b", Title: "Folder B", ParentUID: "folder-a"},
	})

	got := make(chan []string, 1)
	go func() {
		got <- getInheritedScopesFromTree("folder-a", tree)
	}()

	select {
	case scopes := <-got:
		require.LessOrEqual(t, len(scopes), 2)
	case <-time.After(time.Second):
		t.Fatal("getInheritedScopesFromTree did not return for a folder cycle")
	}
}

func TestInheritedScopesOfAcyclicFolder(t *testing.T) {
	tree := folder.NewFolderTree([]*folder.Folder{
		{UID: "root", Title: "Root"},
		{UID: "child", Title: "Child", ParentUID: "root"},
	})
	scopes := getInheritedScopesFromTree("child", tree)
	require.NotEmpty(t, scopes)
	require.LessOrEqual(t, len(scopes), 2)
}
