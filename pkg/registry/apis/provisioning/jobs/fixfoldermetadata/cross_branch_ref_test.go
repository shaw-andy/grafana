package fixfoldermetadata

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
)

// placeholderGitToken is an obvious test placeholder, not a real credential.
const placeholderGitToken = "placeholder-token"

const (
	configuredBranch = "main"
	requestedBranch  = "folder-metadata"
)

// TestStagedReadTreeListsTheBranchItWillCommit checks the security property of
// staged Git reads: a tree read made while a writer is open on a branch must
// list that same branch. The folder-metadata job, and any other staged caller,
// decides creates and keep-file deletes from this listing and then commits
// them with the writer.
func TestStagedReadTreeListsTheBranchItWillCommit(t *testing.T) {
	ctx := context.Background()
	repo := newDivergedGitRepository(t, ctx)

	staged, err := repo.Stage(ctx, repository.StageOptions{
		Ref:  requestedBranch,
		Mode: repository.StageModeCommitOnlyOnce,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, staged.Remove(context.Background()))
	})

	entries, err := staged.ReadTree(ctx, requestedBranch)
	require.NoError(t, err)

	paths := treePaths(entries)
	require.Contains(t, paths, "only-on-feature/marker.txt", "staged read must list the branch the writer will commit to")
	require.NotContains(t, paths, "only-on-main/marker.txt", "staged read must not list the configured branch when another branch was requested")
	require.Contains(t, paths, "keep-only/.keep")
	require.NotContains(t, paths, "keep-only/_folder.json")
	require.NotContains(t, paths, "removed-on-feature/dashboard.json")
}

// TestFixFolderMetadataOnRequestedBranchDoesNotApplyConfiguredBranch runs the
// folder-metadata job the same way the jobs API does after it has authorized
// the caller's ref: branch workflow allows the ref, then the worker stages
// that ref and lists the tree. The commit on the requested branch must follow
// that branch's own tree. A keep-only folder must not disappear because the
// configured branch already has metadata for it, and a folder removed on the
// requested branch must not be written back from the configured branch.
func TestFixFolderMetadataOnRequestedBranchDoesNotApplyConfiguredBranch(t *testing.T) {
	ctx := context.Background()
	repo := newDivergedGitRepository(t, ctx)
	cfg := repo.Config()

	spec := provisioning.JobSpec{
		Action:     provisioning.JobActionFixFolderMetadata,
		Repository: cfg.GetName(),
		FixFolderMetadata: &provisioning.FixFolderMetadataJobOptions{
			Ref: requestedBranch,
		},
	}
	// Same gate validateWriteAccess applies to this action before the job is queued.
	require.NoError(t, repository.IsWriteAllowed(cfg, spec.FixFolderMetadata.Ref))

	before := treePaths(mustReadTree(t, ctx, repo, requestedBranch))
	require.Contains(t, before, "keep-only/.keep")
	require.NotContains(t, before, "removed-on-feature/dashboard.json")
	require.NotContains(t, before, "removed-on-feature/_folder.json")

	worker := NewWorker(newFolderClientFactory(t))
	job := provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "fix-folders", Namespace: cfg.GetNamespace()},
		Spec:       spec,
	}
	err := worker.Process(ctx, repo, job, discardProgress{})
	require.NoError(t, err)

	after := treePaths(mustReadTree(t, ctx, repo, requestedBranch))
	// The requested branch's keep-only folder had no metadata of its own.
	// Replacing its keep file is fine only when metadata is written on that
	// same branch. Deleting the keep file because the configured branch
	// already had metadata removes the folder.
	require.Truef(t, after["keep-only/_folder.json"] || after["keep-only/.keep"],
		"keep-only folder must still exist on %s after the job, tree: %v", requestedBranch, pathList(after))
	require.NotContains(t, after, "removed-on-feature/_folder.json",
		"folder removed on the requested branch must not be restored from the configured branch")
	require.NotContains(t, after, "removed-on-feature/dashboard.json")
	require.Contains(t, after, "only-on-feature/marker.txt")
	require.NotContains(t, after, "only-on-main")
	require.NotContains(t, after, "only-on-main/_folder.json")

	// The configured branch is not the branch the job was authorized to change.
	mainAfter := treePaths(mustReadTree(t, ctx, repo, configuredBranch))
	require.Contains(t, mainAfter, "keep-only/_folder.json")
	require.Contains(t, mainAfter, "removed-on-feature/dashboard.json")
	require.NotContains(t, mainAfter, "only-on-feature/marker.txt")
}

func mustReadTree(t *testing.T, ctx context.Context, repo repository.Reader, ref string) []repository.FileTreeEntry {
	t.Helper()
	entries, err := repo.ReadTree(ctx, ref)
	require.NoError(t, err)
	return entries
}

func treePaths(entries []repository.FileTreeEntry) map[string]bool {
	paths := make(map[string]bool, len(entries))
	for _, entry := range entries {
		paths[strings.TrimSuffix(entry.Path, "/")] = true
		paths[entry.Path] = true
	}
	return paths
}

func pathList(paths map[string]bool) []string {
	out := make([]string, 0, len(paths))
	for path := range paths {
		out = append(out, path)
	}
	return out
}

func newDivergedGitRepository(t *testing.T, ctx context.Context) git.GitRepository {
	t.Helper()
	root := t.TempDir()
	bare := filepath.Join(root, "repo.git")
	work := filepath.Join(root, "work")

	gitRun(t, root, "init", "--bare", "-b", configuredBranch, bare)
	gitRun(t, bare, "config", "http.receivepack", "true")
	// nanogit fetches with a protocol v2 blob filter. Git only accepts that
	// argument when the repository advertises the filter capability.
	gitRun(t, bare, "config", "uploadpack.allowFilter", "true")
	gitRun(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")

	gitRun(t, root, "init", "-b", configuredBranch, work)
	gitRun(t, work, "config", "user.email", "test@example.com")
	gitRun(t, work, "config", "user.name", "Test")

	writeFile(t, filepath.Join(work, "keep-only", ".keep"), "")
	writeFile(t, filepath.Join(work, "only-on-feature", "marker.txt"), "feature\n")
	gitRun(t, work, "add", ".")
	gitRun(t, work, "commit", "-m", "feature baseline")
	gitRun(t, work, "branch", requestedBranch)

	removeAll(t, filepath.Join(work, "only-on-feature"))
	// The configured branch already has folder metadata and still carries the
	// legacy keep file. The requested branch has only the keep file.
	writeFile(t, filepath.Join(work, "keep-only", "_folder.json"), "{}\n")
	writeFile(t, filepath.Join(work, "keep-only", "dashboard.json"), "{}\n")
	writeFile(t, filepath.Join(work, "removed-on-feature", "dashboard.json"), "{}\n")
	writeFile(t, filepath.Join(work, "only-on-main", "marker.txt"), "main\n")
	gitRun(t, work, "add", "-A")
	gitRun(t, work, "commit", "-m", "configured branch")

	gitRun(t, work, "remote", "add", "origin", bare)
	gitRun(t, work, "push", "origin", configuredBranch, requestedBranch)

	server := newGitSmartHTTPServer(t, root)
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "sync-repo", Namespace: "org-1"},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.GitRepositoryType,
			Title:     "Sync",
			Workflows: []provisioning.Workflow{provisioning.BranchWorkflow},
			Git: &provisioning.GitRepositoryConfig{
				URL:    server.URL + "/repo",
				Branch: configuredBranch,
			},
		},
	}
	gitRepo, err := git.NewRepository(ctx, cfg, git.RepositoryConfig{
		URL:       server.URL + "/repo",
		Branch:    configuredBranch,
		TokenUser: "git",
		Token:     common.NewSecretValue(placeholderGitToken),
	}, nil, nil)
	require.NoError(t, err)
	return gitRepo
}

func newGitSmartHTTPServer(t *testing.T, projectRoot string) *httptest.Server {
	t.Helper()
	backend, err := exec.LookPath("git")
	require.NoError(t, err)
	// git-http-backend lives next to the git binary's exec path.
	httpBackend := filepath.Join(gitExecPath(t), "git-http-backend")
	if _, err := os.Stat(httpBackend); err != nil {
		t.Fatalf("git http backend: %v", err)
	}
	_ = backend

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "git" || pass != placeholderGitToken {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		cmd := exec.Command(httpBackend)
		cmd.Env = append(os.Environ(),
			"GIT_PROJECT_ROOT="+projectRoot,
			"GIT_HTTP_EXPORT_ALL=1",
			"PATH_INFO="+r.URL.Path,
			"REQUEST_METHOD="+r.Method,
			"QUERY_STRING="+r.URL.RawQuery,
			"CONTENT_TYPE="+r.Header.Get("Content-Type"),
			"CONTENT_LENGTH="+strconv.Itoa(len(body)),
			"REMOTE_USER="+user,
			"REMOTE_ADDR=127.0.0.1",
			"SERVER_PROTOCOL=HTTP/1.1",
			"GIT_PROTOCOL="+r.Header.Get("Git-Protocol"),
		)
		cmd.Stdin = bytes.NewReader(body)
		out, err := cmd.Output()
		if err != nil {
			msg := err.Error()
			if exit, ok := err.(*exec.ExitError); ok {
				msg = msg + ": " + string(exit.Stderr)
			}
			msg = r.Method + " " + r.URL.RequestURI() + ": " + msg
			http.Error(w, msg, http.StatusBadGateway)
			return
		}
		writeCGIResponse(w, out)
	}))
	t.Cleanup(server.Close)
	return server
}

func gitExecPath(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "--exec-path").Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}

func writeCGIResponse(w http.ResponseWriter, raw []byte) {
	sep := []byte("\r\n\r\n")
	idx := bytes.Index(raw, sep)
	hdrLen := len(sep)
	if idx < 0 {
		sep = []byte("\n\n")
		idx = bytes.Index(raw, sep)
		hdrLen = len(sep)
	}
	if idx < 0 {
		http.Error(w, "git http backend returned no CGI header", http.StatusBadGateway)
		return
	}

	status := http.StatusOK
	for _, line := range bytes.Split(raw[:idx], []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		name, value, found := strings.Cut(string(line), ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.EqualFold(name, "Status") {
			if code, err := strconv.Atoi(strings.Fields(value)[0]); err == nil {
				status = code
			}
			continue
		}
		w.Header().Add(strings.TrimSpace(name), value)
	}
	w.WriteHeader(status)
	_, _ = w.Write(raw[idx+hdrLen:])
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o644))
}

func removeAll(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.RemoveAll(path))
}

type discardProgress struct{}

func (discardProgress) Started() time.Time                                       { return time.Now() }
func (discardProgress) Record(context.Context, jobs.JobResourceResult)           {}
func (discardProgress) RecordDryRun(context.Context, jobs.JobResourceResult)     {}
func (discardProgress) ResetResults(bool)                                        {}
func (discardProgress) SetFinalMessage(context.Context, string)                  {}
func (discardProgress) SetMessage(context.Context, string)                       {}
func (discardProgress) SetTotal(context.Context, int)                            {}
func (discardProgress) SetVariance(string)                                       {}
func (discardProgress) Variance() string                                         { return "" }
func (discardProgress) TooManyErrors() error                                     { return nil }
func (discardProgress) StrictMaxErrors(int)                                      {}
func (discardProgress) SetRefURLs(context.Context, *provisioning.RepositoryURLs) {}
func (discardProgress) Complete(context.Context, error) provisioning.JobStatus {
	return provisioning.JobStatus{}
}
func (discardProgress) ResultReasons() []string                { return nil }
func (discardProgress) HasDirPathFailedCreation(string) bool   { return false }
func (discardProgress) HasDirPathFailedDeletion(string) bool   { return false }
func (discardProgress) HasChildPathFailedCreation(string) bool { return false }
func (discardProgress) HasChildPathFailedUpdate(string) bool   { return false }
