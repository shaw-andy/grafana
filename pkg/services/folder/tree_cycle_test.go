package folder

import "testing"

func TestFolderTreeWalksStopOnCycle(t *testing.T) {
	cases := []struct {
		name    string
		folders []*Folder
		start   string
		bound   int
	}{
		{
			name: "mutual parents",
			folders: []*Folder{
				{UID: "folder-a", Title: "Folder A", ParentUID: "folder-b"},
				{UID: "folder-b", Title: "Folder B", ParentUID: "folder-a"},
			},
			start: "folder-a",
			bound: 2,
		},
		{
			name: "folder parent is itself",
			folders: []*Folder{
				{UID: "folder-a", Title: "Folder A", ParentUID: "folder-a"},
			},
			start: "folder-a",
			bound: 1,
		},
		{
			name: "three folder cycle",
			folders: []*Folder{
				{UID: "folder-a", Title: "Folder A", ParentUID: "folder-b"},
				{UID: "folder-b", Title: "Folder B", ParentUID: "folder-c"},
				{UID: "folder-c", Title: "Folder C", ParentUID: "folder-a"},
			},
			start: "folder-b",
			bound: 3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := NewFolderTree(tc.folders)
			if got := countTreeYields(tc.bound, tree.Ancestors(tc.start)); got > tc.bound {
				t.Fatalf("Ancestors yielded %d folders from %s, want at most %d", got, tc.start, tc.bound)
			}
			if got := countTreeYields(tc.bound, tree.Children(tc.start)); got > tc.bound {
				t.Fatalf("Children yielded %d folders from %s, want at most %d", got, tc.start, tc.bound)
			}
		})
	}
}

func TestAcyclicFolderTreeWalks(t *testing.T) {
	tree := NewFolderTree([]*Folder{
		{UID: "root", Title: "Root"},
		{UID: "child", Title: "Child", ParentUID: "root"},
	})
	if got := countTreeYields(5, tree.Ancestors("child")); got != 2 {
		// child -> root -> general
		t.Fatalf("Ancestors(child) = %d yields, want 2", got)
	}
	if got := countTreeYields(5, tree.Children("child")); got != 0 {
		t.Fatalf("Children(child) = %d yields, want 0", got)
	}
}

func countTreeYields(limit int, seq func(func(FolderNode) bool)) int {
	n := 0
	seq(func(FolderNode) bool {
		n++
		return n <= limit
	})
	return n
}
