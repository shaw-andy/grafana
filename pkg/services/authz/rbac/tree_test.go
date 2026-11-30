package rbac

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
)

func Test_Tree(t *testing.T) {
	tree := newFolderTree([]store.Folder{
		{UID: "1"},
		{UID: "11", ParentUID: new("1")},
		{UID: "12", ParentUID: new("1")},
		{UID: "111", ParentUID: new("11")},
		{UID: "1111", ParentUID: new("111")},
		{UID: "121", ParentUID: new("12")},
		// not ordered insert to make sure patching works correctly
		{UID: "22", ParentUID: new("2")},
		{UID: "222", ParentUID: new("22")},
		{UID: "21", ParentUID: new("2")},
		{UID: "2"},
	})

	verify := func(t *testing.T, expected []string, visited map[string]bool) {
		assert.Len(t, visited, len(expected))
		for _, e := range expected {
			assert.True(t, visited[e], fmt.Sprintf("did not visit node: %s", e))
		}
	}

	t.Run("should iterate all children of folder 1", func(t *testing.T) {
		visited := map[string]bool{}
		for n := range tree.Children("1") {
			visited[n.UID] = true
		}

		expected := []string{"11", "111", "1111", "12", "121"}
		verify(t, expected, visited)
	})

	t.Run("should iterate all children of folder 2", func(t *testing.T) {
		visited := map[string]bool{}

		for n := range tree.Children("2") {
			visited[n.UID] = true
		}

		expected := []string{"21", "22", "222"}
		verify(t, expected, visited)
	})

	t.Run("should iterate all children of folder 111", func(t *testing.T) {
		visited := map[string]bool{}

		for n := range tree.Children("111") {
			visited[n.UID] = true
		}

		expected := []string{"1111"}
		verify(t, expected, visited)
	})

	t.Run("should iterate all children of folder 1111", func(t *testing.T) {
		visited := map[string]bool{}

		for n := range tree.Children("1111") {
			visited[n.UID] = true
		}

		expected := []string{}
		verify(t, expected, visited)
	})

	t.Run("should iterate all acestors of folder 1111", func(t *testing.T) {
		visited := map[string]bool{}

		for n := range tree.Ancestors("1111") {
			visited[n.UID] = true
		}

		expected := []string{"1", "11", "111"}
		verify(t, expected, visited)
	})

	t.Run("should iterate all acestors of folder 11", func(t *testing.T) {
		visited := map[string]bool{}
		for n := range tree.Ancestors("11") {
			visited[n.UID] = true
		}

		expected := []string{"1"}
		verify(t, expected, visited)
	})

	t.Run("should iterate all acestors of folder 222", func(t *testing.T) {
		visited := map[string]bool{}
		for n := range tree.Ancestors("222") {
			visited[n.UID] = true
		}

		expected := []string{"2", "22"}
		verify(t, expected, visited)
	})
}

func TestFolderTreeWalksStopOnCycle(t *testing.T) {
	tree := newFolderTree([]store.Folder{
		{UID: "a", ParentUID: new("b")},
		{UID: "b", ParentUID: new("a")},
	})
	bound := len(tree.Nodes)

	t.Run("ancestors", func(t *testing.T) {
		var got []string
		for node := range tree.Ancestors("a") {
			got = append(got, node.UID)
			if len(got) > bound {
				t.Fatalf("ancestor walk did not stop on a cycle, saw %v", got)
			}
		}
		require.NotEmpty(t, got)
		require.LessOrEqual(t, len(got), bound)
	})

	t.Run("children", func(t *testing.T) {
		var got []string
		for node := range tree.Children("a") {
			got = append(got, node.UID)
			if len(got) > bound {
				t.Fatalf("descendant walk did not stop on a cycle, saw %v", got)
			}
		}
		require.NotEmpty(t, got)
		require.LessOrEqual(t, len(got), bound)
	})

	t.Run("inherited permission check", func(t *testing.T) {
		svc := &Service{
			logger: log.New("rbac-cycle-test"),
			tracer: tracing.NewNoopTracerService(),
		}
		cyclic := tree
		done := make(chan struct{})
		var (
			allowed bool
			err     error
		)
		go func() {
			defer close(done)
			allowed, err = svc.checkInheritedPermissions(context.Background(), map[string]bool{}, &checkRequest{ParentFolder: "a"}, func(bool) (*folderTree, error) {
				return &cyclic, nil
			})
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("inherited permission check did not return for a cyclic folder tree")
		}
		require.NoError(t, err)
		require.False(t, allowed)
	})
}
