package export

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// TestExportFolderPathWalkStaysBoundedOnParentCycle covers the export path
// walk. ExportFolders loads folders with AddUnstructured and checkFolderPathCollisions
// walks parents to build paths. The same walk is what EnsureFolderTreeExists uses
// before it writes anything to the repository.
func TestExportFolderPathWalkStaysBoundedOnParentCycle(t *testing.T) {
	if os.Getenv("GRAFANA_CYCLE_WORKER") == "1" {
		assertExportFolderPathWalkStaysBounded(t)
		return
	}
	runBoundedChild(t, "TestExportFolderPathWalkStaysBoundedOnParentCycle")
}

func assertExportFolderPathWalkStaysBounded(t *testing.T) {
	t.Helper()

	tree := resources.NewEmptyFolderTree()
	require.NoError(t, tree.AddUnstructured(unmanagedFolder("folder-a", "Folder A", "folder-b")))
	require.NoError(t, tree.AddUnstructured(unmanagedFolder("folder-b", "Folder B", "folder-a")))
	require.NoError(t, tree.AddUnstructured(unmanagedFolder("folder-c", "Folder C", "")))

	err := checkFolderPathCollisions(context.Background(), tree)
	require.Error(t, err)
	require.True(t, isParentCycleError(err), "checkFolderPathCollisions error = %v", err)

	repo := &recordingRepo{}
	manager := resources.NewFolderManager(repo, nil, resources.NewEmptyFolderTree(), resources.FolderKind)
	writes := 0
	err = manager.EnsureFolderTreeExists(context.Background(), tree, resources.EnsureFolderTreeExistsOptions{
		OnFolder: func(resources.Folder, bool, time.Time, error) error {
			writes++
			return nil
		},
	})
	require.Error(t, err)
	require.True(t, isParentCycleError(err), "EnsureFolderTreeExists error = %v", err)
	require.Zero(t, writes, "a parent cycle must be rejected before any folder is written")
	require.Zero(t, repo.writes, "a parent cycle must be rejected before the repository is changed")
}

func unmanagedFolder(name, title, parent string) *unstructured.Unstructured {
	annotations := map[string]interface{}{}
	if parent != "" {
		annotations[utils.AnnoKeyFolder] = parent
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": map[string]interface{}{
			"name":        name,
			"annotations": annotations,
		},
		"spec": map[string]interface{}{
			"title": title,
		},
	}}
}

func isParentCycleError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "cycle") || strings.Contains(msg, "cyclic")
}

type recordingRepo struct {
	repository.ReaderWriter
	writes int
}

func (r *recordingRepo) Read(context.Context, string, string) (*repository.FileInfo, error) {
	return nil, repository.ErrFileNotFound
}

func (r *recordingRepo) Create(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}

func (r *recordingRepo) Update(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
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
			t.Fatalf("export folder path walk did not stay bounded:\n%s\n%v", output.String(), err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("export folder path walk still running after 5s (unbounded parent walk):\n%s", output.String())
	}
}
