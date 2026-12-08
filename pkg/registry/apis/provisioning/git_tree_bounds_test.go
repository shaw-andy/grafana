package provisioning

import (
	"context"
	"fmt"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioningapi "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/sync"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// These tests drive the files API and the sync compare through the real git
// reader. The entry cap itself is specified in the git repository tests; here
// the product paths must not return a tree or a diff larger than the quota
// configured on the repository.
func TestListFolderFilesHonorsRepositoryQuota(t *testing.T) {
	const quota = 10
	repo := serveBlobRepo(t, quota*4, quota)
	files, err := (&filesConnector{}).listFolderFiles(context.Background(), "", "main", repo)
	if err == nil {
		require.NotNil(t, files)
		require.LessOrEqual(t, len(files.Items), quota, "files API listed %d paths, quota is %d", len(files.Items), quota)
		return
	}
	require.Nil(t, files)
}

func TestSyncCompareAllowsATreeWithinQuota(t *testing.T) {
	const quota = 10
	repo := serveBlobRepo(t, quota, quota)
	current := &resources.MockRepositoryResources{}
	current.On("List", mock.Anything).Return(&provisioningapi.ResourceList{}, nil)
	current.On("SetTree", mock.Anything).Return()

	changes, _, _, err := sync.Compare(context.Background(), repo, current, "main", false)
	require.NoError(t, err)
	require.Len(t, changes, quota)
}

func TestSyncCompareHonorsRepositoryQuotaBeforeApplying(t *testing.T) {
	const quota = 10
	repo := serveBlobRepo(t, quota*4, quota)
	current := &resources.MockRepositoryResources{}
	current.On("List", mock.Anything).Return(&provisioningapi.ResourceList{}, nil)
	current.On("SetTree", mock.Anything).Return()

	changes, _, _, err := sync.Compare(context.Background(), repo, current, "main", false)
	if err == nil {
		require.LessOrEqual(t, len(changes), quota, "sync compare produced %d changes, quota is %d", len(changes), quota)
		return
	}
	require.Empty(t, changes)
}

func serveBlobRepo(t *testing.T, blobCount int, quota int64) git.GitRepository {
	t.Helper()
	work, bare := buildBlobRepo(t, blobCount)
	url := startBlobHTTP(t, bare)

	cfg := &provisioningapi.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "repo", Namespace: "default"},
		Spec: provisioningapi.RepositorySpec{
			Type: provisioningapi.GitRepositoryType,
			Sync: provisioningapi.SyncOptions{Enabled: true},
		},
		Status: provisioningapi.RepositoryStatus{
			Quota: provisioningapi.QuotaStatus{MaxResourcesPerRepository: quota},
		},
	}
	repo, err := git.NewRepository(context.Background(), cfg, git.RepositoryConfig{
		URL:    url,
		Branch: "main",
	}, nil, nil)
	require.NoError(t, err)
	// One-byte blobs stay under the file-size cap the sync worker installs.
	repo.WithMaxFileSize(1)
	_ = work
	return repo
}

func buildBlobRepo(t *testing.T, blobCount int) (work, bare string) {
	t.Helper()
	root := t.TempDir()
	bare = filepath.Join(root, "project.git")
	work = filepath.Join(root, "work")
	runGit(t, "", "init", "--bare", "-b", "main", bare)
	runGit(t, bare, "config", "uploadpack.allowFilter", "true")
	runGit(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	runGit(t, "", "clone", bare, work)
	runGit(t, work, "config", "user.email", "dev@example.com")
	runGit(t, work, "config", "user.name", "Dev")
	// JSON so sync compare treats every blob as a resource. Plain text is
	// ignored by the differ and would hide an uncapped tree.
	require.NoError(t, os.WriteFile(filepath.Join(work, "seed.json"), []byte("{}"), 0o644))
	runGit(t, work, "add", "seed.json")
	runGit(t, work, "commit", "-m", "seed")
	for i := 0; i < blobCount-1; i++ {
		require.NoError(t, os.WriteFile(filepath.Join(work, fmt.Sprintf("f%05d.json", i)), []byte("{}"), 0o644))
	}
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "add files")
	runGit(t, work, "push", "origin", "main")
	return work, bare
}

func startBlobHTTP(t *testing.T, bare string) string {
	t.Helper()
	handler := &cgi.Handler{
		Path: "/usr/lib/git-core/git-http-backend",
		Env: []string{
			"GIT_PROJECT_ROOT=" + filepath.Dir(bare),
			"GIT_HTTP_EXPORT_ALL=1",
		},
		InheritEnv: []string{"PATH"},
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL + "/project.git"
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git %v: %s", args, out)
}
