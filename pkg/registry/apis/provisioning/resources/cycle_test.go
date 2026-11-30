package resources

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// errWalkCap is returned by the test callback once a walk has visited more
// folders than the cyclic tree contains. A walk that only stops because of
// this error is still missing its own cycle check.
var errWalkCap = errors.New("folder walk exceeded the cycle bound")

func TestFolderTreeWalksStopOnCycle(t *testing.T) {
	tree := NewEmptyFolderTree()
	tree.Add(Folder{ID: "a", Title: "A"}, "b")
	tree.Add(Folder{ID: "b", Title: "B"}, "a")

	t.Run("dir path", func(t *testing.T) {
		mustReturn(t, func() {
			_, _ = tree.DirPath("a", "")
		})
	})

	t.Run("walk", func(t *testing.T) {
		var seen int
		var err error
		mustReturn(t, func() {
			err = tree.Walk(context.Background(), func(context.Context, Folder, string) error {
				seen++
				if seen > 2 {
					return errWalkCap
				}
				return nil
			})
		})
		require.Falsef(t, errors.Is(err, errWalkCap), "walk kept visiting folders until the test cap")
		require.LessOrEqual(t, seen, 2)
	})

	t.Run("remove", func(t *testing.T) {
		mustReturn(t, func() {
			tree.Remove("a")
		})
		// Collecting the cyclic subtree must finish before anything is deleted,
		// so a refusal leaves both folders and a completed delete removes both.
		require.Equal(t, tree.In("a"), tree.In("b"))
	})
}

func mustReturn(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("folder tree operation did not return for a cyclic parent map")
	}
}
