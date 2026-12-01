package rbac

import (
	"errors"
	"fmt"
	"iter"

	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
)

var errFolderCycle = errors.New("folder tree contains a cycle")

func newFolderTree(folders []store.Folder) folderTree {
	t := folderTree{
		Index: make(map[string]int, len(folders)),
		Nodes: make([]folderNode, 0, len(folders)),
	}

	for _, f := range folders {
		t.Insert(f.UID, f.ParentUID)
	}

	return t
}

type folderTree struct {
	// All nodes for the folderTree.
	Nodes []folderNode
	// Index is a map of folderNode UID to its positons in Nodes.
	Index map[string]int
}

type folderNode struct {
	// UID is the uniqiue identifier for folderNode
	UID string
	// Parent is the position into folderTree nodes for parent, we store -1 for nodes that don't have a parent.
	Parent int
	// Children is positons into folderTree nodes for all children.
	Children []int
}

func (t *folderTree) Insert(uid string, parentUID *string) int {
	parent := -1
	if parentUID != nil {
		// find parent
		i, ok := t.Index[*parentUID]
		if !ok {
			// insert parent if it don't exists yet
			i = t.Insert(*parentUID, nil)
		}
		parent = i
	}

	i, ok := t.Index[uid]
	if !ok {
		// this node does not exist yet so we add it to the index and append the new node
		i = len(t.Nodes)
		t.Index[uid] = i
		t.Nodes = append(t.Nodes, folderNode{
			UID:    uid,
			Parent: parent,
		})
	} else {
		// if a node is added as a parent node first, its parent will not be set, so we make sure to do it now
		t.Nodes[i].Parent = parent
	}

	if parent != -1 {
		// update parent to include the index of new child node
		t.Nodes[parent].Children = append(t.Nodes[parent].Children, i)
	}

	return i
}

// Ancestors returns an iterator that yields ancestors for uid.
// Iteration stops early if the parent chain contains a cycle; use walkAncestors to detect that.
func (t *folderTree) Ancestors(uid string) iter.Seq[folderNode] {
	return func(yield func(folderNode) bool) {
		_ = t.walkAncestors(uid, yield)
	}
}

// walkAncestors calls yield for each ancestor of uid, starting with its parent.
// Parent links are stored data and may form a cycle, so a repeated folder returns errFolderCycle.
func (t *folderTree) walkAncestors(uid string, yield func(folderNode) bool) error {
	current, ok := t.Index[uid]
	if !ok {
		return nil
	}

	visited := map[int]struct{}{current: {}}
	for current = t.Nodes[current].Parent; current != -1; current = t.Nodes[current].Parent {
		if _, seen := visited[current]; seen {
			return fmt.Errorf("%w: folder %s", errFolderCycle, t.Nodes[current].UID)
		}
		visited[current] = struct{}{}
		if !yield(t.Nodes[current]) {
			return nil
		}
	}
	return nil
}

// Children returns an iterator that yields all children for uid.
// Iteration stops early if uid is part of a cycle; use walkChildren to detect that.
func (t *folderTree) Children(uid string) iter.Seq[folderNode] {
	return func(yield func(folderNode) bool) {
		_ = t.walkChildren(uid, yield)
	}
}

// walkChildren calls yield for each descendant of uid, breadth first.
// Each folder is yielded at most once, and reaching uid again returns errFolderCycle.
func (t *folderTree) walkChildren(uid string, yield func(folderNode) bool) error {
	start, ok := t.Index[uid]
	if !ok {
		return nil
	}

	visited := map[int]struct{}{start: {}}
	queue := t.childrenOf(start, nil)
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if current == start {
			return fmt.Errorf("%w: folder %s", errFolderCycle, uid)
		}
		if _, seen := visited[current]; seen {
			continue
		}
		visited[current] = struct{}{}
		if !yield(t.Nodes[current]) {
			return nil
		}
		queue = t.childrenOf(current, queue)
	}
	return nil
}

// childrenOf appends the children of node i to queue. Entries whose Parent no longer
// points at i are skipped, so a folder inserted twice cannot be reached through a stale parent.
func (t *folderTree) childrenOf(i int, queue []int) []int {
	for _, c := range t.Nodes[i].Children {
		if t.Nodes[c].Parent == i {
			queue = append(queue, c)
		}
	}
	return queue
}
