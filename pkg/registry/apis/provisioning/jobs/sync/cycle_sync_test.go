package sync

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8testing "k8s.io/client-go/testing"

	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1beta1"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// TestFullSyncFolderRemovalStaysBoundedOnParentCycle is the delete-job full
// sync path: Compare copies Grafana folder parent ids into the tree, then a
// folder deleted from git is removed from that tree. A parent cycle must not
// keep that removal appending descendants.
func TestFullSyncFolderRemovalStaysBoundedOnParentCycle(t *testing.T) {
	if os.Getenv("GRAFANA_CYCLE_WORKER") == "1" {
		assertFullSyncFolderRemovalStaysBounded(t)
		return
	}
	runBoundedChild(t, "TestFullSyncFolderRemovalStaysBoundedOnParentCycle")
}

func assertFullSyncFolderRemovalStaysBounded(t *testing.T) {
	t.Helper()

	listed := &provisioning.ResourceList{
		Items: []provisioning.ResourceListItem{
			{
				Group:    folders.GROUP,
				Resource: resources.FolderResource.Resource,
				Name:     "folder-a",
				Title:    "Folder A",
				Path:     "a/",
				Folder:   "folder-b",
			},
			{
				Group:    folders.GROUP,
				Resource: resources.FolderResource.Resource,
				Name:     "folder-b",
				Title:    "Folder B",
				Path:     "b/",
				Folder:   "folder-a",
			},
		},
	}
	repoResources := &cycleRepositoryResources{list: listed}
	// Git still has folder B. Folder A's directory was deleted, which is what
	// an empty-ref delete job leaves behind before it runs a full sync.
	repo := cycleTreeReader{entries: []repository.FileTreeEntry{{
		Path: "b",
		Blob: false,
	}}}

	changes, _, _, err := Compare(context.Background(), repo, repoResources, "", true)
	require.NoError(t, err)
	require.NotNil(t, repoResources.tree, "full sync must seed the folder tree from the listed parent ids")

	var deletion *ResourceFileChange
	for i := range changes {
		if changes[i].Action == repository.FileActionDeleted && changes[i].Existing != nil && changes[i].Existing.Name == "folder-a" {
			deletion = &changes[i]
			break
		}
	}
	require.NotNil(t, deletion, "missing git directory must be applied as a folder deletion, got %#v", changes)

	a, ok := repoResources.tree.Get("folder-a")
	require.True(t, ok)
	require.Equal(t, "folder-b", a.ParentID)
	b, ok := repoResources.tree.Get("folder-b")
	require.True(t, ok)
	require.Equal(t, "folder-a", b.ParentID)

	scheme := runtime.NewScheme()
	require.NoError(t, metav1.AddMetaToScheme(scheme))
	listGVK := schema.GroupVersionKind{
		Group:   resources.FolderResource.Group,
		Version: resources.FolderResource.Version,
		Kind:    "FolderList",
	}
	scheme.AddKnownTypeWithName(listGVK, &metav1.PartialObjectMetadataList{})
	scheme.AddKnownTypeWithName(schema.GroupVersionKind{
		Group:   resources.FolderResource.Group,
		Version: resources.FolderResource.Version,
		Kind:    "Folder",
	}, &metav1.PartialObjectMetadata{})
	fakeClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		resources.FolderResource: listGVK.Kind,
	})
	fakeClient.PrependReactor("delete", resources.FolderResource.Resource, func(k8testing.Action) (bool, runtime.Object, error) {
		return true, nil, nil
	})

	progress := &cycleProgress{}
	applyChange(
		context.Background(),
		*deletion,
		cycleClients{client: fakeClient.Resource(resources.FolderResource)},
		"",
		repoResources,
		progress,
		tracing.NewNoopTracerService(),
		quotas.NewInMemoryQuotaTracker(0, 0),
		true,
		nil,
	)
	require.Equal(t, 1, progress.records, "folder deletion must finish recording a result")
	require.Equal(t, 0, repoResources.tree.Count(), "removing one side of a parent cycle must remove each folder once")
}

type cycleTreeReader struct {
	repository.Reader
	entries []repository.FileTreeEntry
}

func (r cycleTreeReader) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return r.entries, nil
}

type cycleRepositoryResources struct {
	resources.RepositoryResources
	list *provisioning.ResourceList
	tree resources.FolderTree
}

func (r *cycleRepositoryResources) List(context.Context) (*provisioning.ResourceList, error) {
	return r.list, nil
}

func (r *cycleRepositoryResources) SetTree(tree resources.FolderTree) {
	r.tree = tree
}

func (r *cycleRepositoryResources) RemoveFolderFromTree(folderID string) {
	r.tree.Remove(folderID)
}

type cycleClients struct {
	resources.ResourceClients
	client dynamic.ResourceInterface
}

func (c cycleClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.client, schema.GroupVersionKind{
		Group:   resources.FolderResource.Group,
		Version: resources.FolderResource.Version,
		Kind:    "Folder",
	}, nil
}

type cycleProgress struct {
	jobs.JobProgressRecorder
	records int
}

func (p *cycleProgress) HasDirPathFailedCreation(string) bool { return false }
func (p *cycleProgress) HasDirPathFailedDeletion(string) bool { return false }
func (p *cycleProgress) Record(context.Context, jobs.JobResourceResult) {
	p.records++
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
			t.Fatalf("full sync folder removal did not stay bounded:\n%s\n%v", output.String(), err)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("full sync folder removal still running after 5s (unbounded parent walk):\n%s", output.String())
	}
}
