package resources

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1beta1"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
)

// TestFolderTreeParentCycleWalksStayBounded fails while a parent cycle makes
// Remove, DirPath, or Walk grow without a bound. Those are the walks full sync
// and export use after folder parent ids are copied into the tree.
func TestFolderTreeParentCycleWalksStayBounded(t *testing.T) {
	if os.Getenv("GRAFANA_CYCLE_WORKER") == "1" {
		assertParentCycleWalksStayBounded(t)
		return
	}
	runBoundedChild(t, "TestFolderTreeParentCycleWalksStayBounded")
}

func assertParentCycleWalksStayBounded(t *testing.T) {
	t.Helper()

	acyclic := cyclicFolderList()
	acyclic.Items[0].Folder = ""
	acyclic.Items[1].Folder = "folder-a"
	plain := NewFolderTreeFromResourceList(acyclic)
	plain.Remove("folder-b")
	require.Equal(t, 2, plain.Count(), "removing one folder from an acyclic tree removes only that folder")

	tree := NewFolderTreeFromResourceList(cyclicFolderList())
	a, ok := tree.Get("folder-a")
	require.True(t, ok)
	require.Equal(t, "folder-b", a.ParentID)
	b, ok := tree.Get("folder-b")
	require.True(t, ok)
	require.Equal(t, "folder-a", b.ParentID)

	tree.Remove("folder-a")
	require.Equal(t, 1, tree.Count(), "a parent cycle must not keep Remove appending descendants")
	_, ok = tree.Get("folder-c")
	require.True(t, ok, "a folder outside the cycle must stay in the tree")
	_, ok = tree.Get("folder-a")
	require.False(t, ok)
	_, ok = tree.Get("folder-b")
	require.False(t, ok)

	walked := NewFolderTreeFromResourceList(cyclicFolderList())
	_, ok = walked.DirPath("folder-a", "")
	require.False(t, ok, "DirPath must stop when a parent id repeats instead of building an unbounded path")
	_, ok = walked.DirPath("folder-c", "")
	require.True(t, ok, "a folder outside the cycle still has a path")

	err := walked.Walk(context.Background(), func(context.Context, Folder, string) error {
		return nil
	})
	require.Error(t, err)
	require.True(t, isParentCycleError(err), "Walk error = %v", err)
}

func cyclicFolderList() *provisioning.ResourceList {
	return &provisioning.ResourceList{
		Items: []provisioning.ResourceListItem{
			{Group: folders.GROUP, Name: "folder-a", Title: "Folder A", Path: "a/", Folder: "folder-b"},
			{Group: folders.GROUP, Name: "folder-b", Title: "Folder B", Path: "b/", Folder: "folder-a"},
			{Group: folders.GROUP, Name: "folder-c", Title: "Folder C", Path: "c/", Folder: ""},
		},
	}
}

func isParentCycleError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "cycle") || strings.Contains(msg, "cyclic")
}

func runBoundedChild(t *testing.T, testName string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+testName+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "GRAFANA_CYCLE_WORKER=1")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	done := make(chan error, 1)
	require.NoError(t, cmd.Start())
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("parent-cycle walk did not stay bounded:\n%s\n%v", output.String(), err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("parent-cycle walk still running after 5s (unbounded parent walk):\n%s", output.String())
	}
}
