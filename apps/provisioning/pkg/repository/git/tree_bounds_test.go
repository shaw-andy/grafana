package git

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

// maxMaterializedGitEntries is the most git tree entries, or commit-diff
// paths, a Git Sync read may copy into the Grafana process. It is the same
// bound the GitHub pull-request file listing already enforces (maxPRFiles).
// A repository quota smaller than this bound is the tighter limit.
// ReadTree and CompareFiles must stay inside the limit, and must stop
// reading the git response before the rest of the tree or diff is buffered.
const maxMaterializedGitEntries = 1000

func TestReadTreeAllowsATreeAtTheHardCap(t *testing.T) {
	repo, srv := serveRepoWithBlobs(t, maxMaterializedGitEntries, 0, false)
	srv.reset()
	entries, err := repo.ReadTree(context.Background(), "main")
	require.NoError(t, err)
	require.Len(t, entries, maxMaterializedGitEntries)
}

func TestReadTreeRejectsAnOverCapTreeBeforeBufferingIt(t *testing.T) {
	allowedRepo, allowedSrv := serveRepoWithBlobs(t, maxMaterializedGitEntries, 0, false)
	allowedSrv.reset()
	allowed, err := allowedRepo.ReadTree(context.Background(), "main")
	require.NoError(t, err)
	require.Len(t, allowed, maxMaterializedGitEntries)
	allowedBytes := allowedSrv.bytes.Load()
	require.Greater(t, allowedBytes, int64(0))

	// Each blob is one byte, under any file-size cap. Names are incompressible
	// so the pack grows with the entry count. The file-size cap must not be
	// treated as a substitute for the entry cap.
	overRepo, overSrv := serveRepoWithBlobs(t, maxMaterializedGitEntries*4, 1, true)
	overSrv.reset()
	entries, err := overRepo.ReadTree(context.Background(), "main")
	assertBoundedListing(t, entries, err, maxMaterializedGitEntries)
	assertStoppedReading(t, overSrv.bytes.Load(), allowedBytes)
}

func TestReadTreeHonorsAQuotaTighterThanTheHardCap(t *testing.T) {
	const quota = 10
	allowedRepo, allowedSrv := serveRepoWithBlobs(t, quota, 0, false)
	// Quota is stored on the repository. Sync consults it only after ReadTree
	// has already returned.
	allowedRepo.Config().Status.Quota.MaxResourcesPerRepository = quota
	allowedSrv.reset()
	allowed, err := allowedRepo.ReadTree(context.Background(), "main")
	require.NoError(t, err)
	require.Len(t, allowed, quota)
	allowedBytes := allowedSrv.bytes.Load()

	overRepo, overSrv := serveRepoWithBlobs(t, maxMaterializedGitEntries*4, 1, true)
	overRepo.Config().Status.Quota.MaxResourcesPerRepository = quota
	overSrv.reset()
	entries, err := overRepo.ReadTree(context.Background(), "main")
	assertBoundedListing(t, entries, err, quota)
	assertStoppedReading(t, overSrv.bytes.Load(), allowedBytes)
}

func TestCompareFilesAllowsADiffAtTheHardCap(t *testing.T) {
	repo, srv := serveRepoWithBlobs(t, maxMaterializedGitEntries, 0, false)
	base, head := parentAndHead(t, srv.work)
	srv.reset()
	changes, err := repo.CompareFiles(context.Background(), base, head)
	require.NoError(t, err)
	require.NotEmpty(t, changes)
	require.LessOrEqual(t, len(changes), maxMaterializedGitEntries)
}

func TestCompareFilesRejectsAnOverCapDiffBeforeBufferingIt(t *testing.T) {
	allowedRepo, allowedSrv := serveRepoWithBlobs(t, maxMaterializedGitEntries, 0, false)
	allowedBase, allowedHead := parentAndHead(t, allowedSrv.work)
	allowedSrv.reset()
	allowed, err := allowedRepo.CompareFiles(context.Background(), allowedBase, allowedHead)
	require.NoError(t, err)
	require.NotEmpty(t, allowed)
	require.LessOrEqual(t, len(allowed), maxMaterializedGitEntries)
	allowedBytes := allowedSrv.bytes.Load()

	overRepo, overSrv := serveRepoWithBlobs(t, maxMaterializedGitEntries*4, 1, true)
	overBase, overHead := parentAndHead(t, overSrv.work)
	overSrv.reset()
	changes, err := overRepo.CompareFiles(context.Background(), overBase, overHead)
	assertBoundedChanges(t, changes, err, maxMaterializedGitEntries)
	assertStoppedReading(t, overSrv.bytes.Load(), allowedBytes)
}

func TestCompareFilesHonorsAQuotaTighterThanTheHardCap(t *testing.T) {
	const quota = 10
	allowedRepo, allowedSrv := serveRepoWithBlobs(t, quota, 0, false)
	allowedRepo.Config().Status.Quota.MaxResourcesPerRepository = quota
	allowedBase, allowedHead := parentAndHead(t, allowedSrv.work)
	allowedSrv.reset()
	allowed, err := allowedRepo.CompareFiles(context.Background(), allowedBase, allowedHead)
	require.NoError(t, err)
	require.NotEmpty(t, allowed)
	require.LessOrEqual(t, len(allowed), quota)
	allowedBytes := allowedSrv.bytes.Load()

	overRepo, overSrv := serveRepoWithBlobs(t, maxMaterializedGitEntries*4, 1, true)
	overRepo.Config().Status.Quota.MaxResourcesPerRepository = quota
	overBase, overHead := parentAndHead(t, overSrv.work)
	overSrv.reset()
	changes, err := overRepo.CompareFiles(context.Background(), overBase, overHead)
	assertBoundedChanges(t, changes, err, quota)
	assertStoppedReading(t, overSrv.bytes.Load(), allowedBytes)
}

func assertBoundedListing(t *testing.T, entries []repository.FileTreeEntry, err error, cap int) {
	t.Helper()
	if err == nil {
		require.LessOrEqual(t, len(entries), cap, "listing returned %d entries, cap is %d", len(entries), cap)
		return
	}
	require.Empty(t, entries, "a refused listing must not also return the tree it loaded")
}

func assertBoundedChanges(t *testing.T, changes []repository.VersionedFileChange, err error, cap int) {
	t.Helper()
	if err == nil {
		require.LessOrEqual(t, len(changes), cap, "compare returned %d paths, cap is %d", len(changes), cap)
		return
	}
	require.Empty(t, changes, "a refused compare must not also return the diff it loaded")
}

func assertStoppedReading(t *testing.T, got, allowed int64) {
	t.Helper()
	// The oversized pack is megabytes. A client that stops at the cap, plus
	// the kernel socket buffer the server can write before it notices, stays
	// within a quarter megabyte of the at-cap read. Reading the pack through
	// does not.
	const socketSlack = 256 * 1024
	limit := allowed + socketSlack
	require.LessOrEqualf(t, got, limit,
		"git response was %d bytes; the at-cap read was %d bytes (limit %d). The full tree or diff was buffered",
		got, allowed, limit)
}

type gitHTTPServer struct {
	url   string
	work  string
	bytes atomic.Int64
}

func (s *gitHTTPServer) reset() {
	s.bytes.Store(0)
}

// serveRepoWithBlobs builds a repository whose main branch has blobCount
// one-byte files, serves it over smart HTTP, and returns a client aimed at
// it. maxFileSize is applied with WithMaxFileSize when positive.
func serveRepoWithBlobs(t *testing.T, blobCount int, maxFileSize int64, fatNames bool) (GitRepository, *gitHTTPServer) {
	t.Helper()
	work, bare := buildRepo(t, blobCount, fatNames)
	srv := startGitHTTP(t, bare, work)

	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "repo", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitRepositoryType,
			Sync: provisioning.SyncOptions{Enabled: true},
		},
	}
	repo, err := NewRepository(context.Background(), cfg, RepositoryConfig{
		URL:    srv.url,
		Branch: "main",
	}, nil, nil)
	require.NoError(t, err)
	if maxFileSize > 0 {
		repo.WithMaxFileSize(maxFileSize)
	}
	return repo, srv
}

func buildRepo(t *testing.T, blobCount int, fatNames bool) (work, bare string) {
	t.Helper()
	root := t.TempDir()
	bare = filepath.Join(root, "project.git")
	work = filepath.Join(root, "work")
	git(t, "", "init", "--bare", "-b", "main", bare)
	// nanogit fetches trees with protocol v2 `filter blob:none` and asks for
	// objects by hash. Both are off unless the repository opts in.
	git(t, bare, "config", "uploadpack.allowFilter", "true")
	git(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	git(t, "", "clone", bare, work)
	git(t, work, "config", "user.email", "dev@example.com")
	git(t, work, "config", "user.name", "Dev")

	// Parent commit so CompareFiles has a real base ref. The seed file remains
	// on the head commit, so the head tree contains exactly blobCount blobs.
	require.GreaterOrEqual(t, blobCount, 1)
	require.NoError(t, os.WriteFile(filepath.Join(work, "seed.txt"), []byte("s"), 0o644))
	git(t, work, "add", "seed.txt")
	git(t, work, "commit", "-m", "seed")

	for i := 0; i < blobCount-1; i++ {
		name := filepath.Join(work, blobFileName(i, fatNames))
		require.NoError(t, os.WriteFile(name, []byte("x"), 0o644))
	}
	git(t, work, "add", ".")
	git(t, work, "commit", "-m", "add files")
	git(t, work, "push", "origin", "main")
	return work, bare
}

func blobFileName(i int, fat bool) string {
	if !fat {
		return fmt.Sprintf("f%05d.txt", i)
	}
	// Distinct hashes so the names do not collapse under zlib. 255 is the
	// largest name Linux will store, and a few thousand of them make a
	// tree object much larger than the socket buffer.
	var name = fmt.Sprintf("f%05d-", i)
	for n := 0; n < 6; n++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("tree-entry-%d-%d", i, n)))
		name += fmt.Sprintf("%x", sum[:])
	}
	name += ".txt"
	if len(name) > 255 {
		name = name[:255]
	}
	return name
}

func parentAndHead(t *testing.T, work string) (string, string) {
	t.Helper()
	base := git(t, work, "rev-parse", "HEAD~1")
	head := git(t, work, "rev-parse", "HEAD")
	return trimHash(base), trimHash(head)
}

func trimHash(out string) string {
	for len(out) > 0 && (out[len(out)-1] == '\n' || out[len(out)-1] == '\r') {
		out = out[:len(out)-1]
	}
	return out
}

func startGitHTTP(t *testing.T, bare, work string) *gitHTTPServer {
	t.Helper()
	srv := &gitHTTPServer{work: work}
	root := filepath.Dir(bare)
	handler := &cgi.Handler{
		Path: "/usr/lib/git-core/git-http-backend",
		Env: []string{
			"GIT_PROJECT_ROOT=" + root,
			"GIT_HTTP_EXPORT_ALL=1",
		},
		InheritEnv: []string{"PATH"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(&countingResponseWriter{ResponseWriter: w, n: &srv.bytes}, r)
	}))
	t.Cleanup(server.Close)
	srv.url = server.URL + "/project.git"
	return srv
}

type countingResponseWriter struct {
	http.ResponseWriter
	n *atomic.Int64
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.n.Add(int64(n))
	return n, err
}

func (w *countingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git %v: %s", args, out)
	return string(out)
}
