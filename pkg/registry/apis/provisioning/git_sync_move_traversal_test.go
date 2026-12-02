package provisioning

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	"github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// Git Sync is configured with a subdirectory and the branch workflow. These tests
// drive a files POST (originalPath query parameter, destination in the URL) through
// parseRequestOptions and DualReadWriter into a real git repository. Ignored files
// outside that subdirectory must still be in place afterward, on the configured
// branch and on the branch named by the caller.
//
// The inner access checker denies every folder. Writes still use the files API's
// editor role fallback, so an Editor is not granted the ignored folder itself.

const (
	gitSyncPrefix      = "grafana/team-a"
	outsideNotes       = "other/notes.txt"
	siblingHidden      = "grafana/team-a-secret/hidden.txt"
	besideFile         = "grafana/other/beside.txt"
	insideFile         = "grafana/team-a/keep/inside.txt"
	outsideNotesBody   = "outside-tree\n"
	siblingHiddenBody  = "sibling-prefix\n"
	besideFileBody     = "one-level-up\n"
	insideFileBody     = "inside-tree\n"
	gitSyncPlaceholder = "placeholder"
)

func TestGitSyncDirectoryMoveDoesNotEscapeConfiguredSubdirectory(t *testing.T) {
	gitDir, repoURL := serveGitRepository(t)
	repo := newPrefixedGitRepository(t, repoURL)
	access := filesWriteAccess()
	dual := newMoveDualWriter(t, repo, access, nil)
	editor := requesterContext(identity.RoleEditor)
	viewer := requesterContext(identity.RoleViewer)
	connector := &filesConnector{}

	err := postDirectoryMove(t, connector, repo, dual, editor, "kept/", "keep/", "branch-ok")
	require.NoError(t, err)
	require.True(t, gitBlobExists(t, gitDir, "branch-ok", "grafana/team-a/kept/inside.txt"))
	require.False(t, gitBlobExists(t, gitDir, "branch-ok", insideFile))
	require.Equal(t, insideFileBody, gitBlob(t, gitDir, "branch-ok", "grafana/team-a/kept/inside.txt"))
	requireMainTreeUntouched(t, gitDir)

	attacks := []struct {
		name     string
		original string
		dest     string
		ref      string
		rawQuery string
	}{
		{
			name:     "parent directory",
			original: "../../other/",
			dest:     "stolen/",
			ref:      "branch-other",
		},
		{
			name:     "sibling whose name shares the configured prefix",
			original: "../team-a-secret/",
			dest:     "stolen-prefix/",
			ref:      "branch-prefix",
		},
		{
			name:     "one directory above the configured path",
			original: "../other/",
			dest:     "stolen-one/",
			ref:      "branch-one",
		},
		{
			name:     "parent segments after a safe segment",
			original: "foo/../../../other/",
			dest:     "stolen-mid/",
			ref:      "branch-mid",
		},
		{
			name:     "percent-encoded parent segments",
			dest:     "stolen-enc/",
			ref:      "branch-enc",
			rawQuery: "originalPath=%2e%2e%2f%2e%2e%2fother%2f&ref=branch-enc&message=move",
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			moveErr := postDirectoryMove(t, connector, repo, dual, editor, tc.dest, tc.original, tc.ref, tc.rawQuery)
			requireIgnoredTreeIntact(t, gitDir, tc.ref, map[string]string{
				outsideNotes:  outsideNotesBody,
				siblingHidden: siblingHiddenBody,
				besideFile:    besideFileBody,
			}, []string{
				gitSyncPrefix + "/" + strings.TrimSuffix(tc.dest, "/") + "/notes.txt",
				gitSyncPrefix + "/" + strings.TrimSuffix(tc.dest, "/") + "/hidden.txt",
				gitSyncPrefix + "/" + strings.TrimSuffix(tc.dest, "/") + "/beside.txt",
			})
			require.Error(t, moveErr)
			requireMainTreeUntouched(t, gitDir)
		})
	}

	t.Run("configured branch", func(t *testing.T) {
		moveErr := postDirectoryMove(t, connector, repo, dual, editor, "stolen-main/", "../../other/", "main")
		require.Error(t, moveErr)
		requireMainTreeUntouched(t, gitDir)
		require.False(t, gitBlobExists(t, gitDir, "main", gitSyncPrefix+"/stolen-main/notes.txt"))
	})

	t.Run("viewer", func(t *testing.T) {
		moveErr := postDirectoryMove(t, connector, repo, dual, viewer, "stolen-viewer/", "../../other/", "branch-viewer")
		require.Error(t, moveErr)
		requireIgnoredTreeIntact(t, gitDir, "branch-viewer", map[string]string{
			outsideNotes: outsideNotesBody,
		}, []string{gitSyncPrefix + "/stolen-viewer/notes.txt"})
		requireMainTreeUntouched(t, gitDir)
	})

	t.Run("file move", func(t *testing.T) {
		parser := newParser(t, repo)
		fileDual := newMoveDualWriter(t, repo, access, parser)
		req := moveRequest("stolen/notes.json", "../../other/notes.txt", "branch-file", "")
		opts, parseErr := connector.parseRequestOptions(req, repo.Config().Name, repo)
		var moveErr error
		if parseErr != nil {
			moveErr = parseErr
		} else {
			_, moveErr = fileDual.MoveResource(editor, opts)
		}
		require.Error(t, moveErr)
		requireIgnoredTreeIntact(t, gitDir, "branch-file", map[string]string{
			outsideNotes: outsideNotesBody,
		}, []string{gitSyncPrefix + "/stolen/notes.json"})
		requireMainTreeUntouched(t, gitDir)
	})
}

func TestGitMoveAndDeleteHelpersStayInsideConfiguredSubdirectory(t *testing.T) {
	gitDir, repoURL := serveGitRepository(t)
	repo := newPrefixedGitRepository(t, repoURL)
	ctx := context.Background()

	t.Run("directory move", func(t *testing.T) {
		err := repo.Move(ctx, "../../other/", "stolen/", "helper-move-dir", "move")
		require.Error(t, err)
		requireIgnoredTreeIntact(t, gitDir, "helper-move-dir", map[string]string{
			outsideNotes: outsideNotesBody,
		}, []string{gitSyncPrefix + "/stolen/notes.txt"})
	})

	t.Run("file move", func(t *testing.T) {
		err := repo.Move(ctx, "../../other/notes.txt", "stolen/notes.txt", "helper-move-file", "move")
		require.Error(t, err)
		requireIgnoredTreeIntact(t, gitDir, "helper-move-file", map[string]string{
			outsideNotes: outsideNotesBody,
		}, []string{gitSyncPrefix + "/stolen/notes.txt"})
	})

	t.Run("directory delete", func(t *testing.T) {
		err := repo.Delete(ctx, "../../other/", "helper-delete-dir", "delete")
		require.Error(t, err)
		requireIgnoredTreeIntact(t, gitDir, "helper-delete-dir", map[string]string{
			outsideNotes: outsideNotesBody,
		}, nil)
	})

	t.Run("file delete", func(t *testing.T) {
		err := repo.Delete(ctx, "../../other/notes.txt", "helper-delete-file", "delete")
		require.Error(t, err)
		requireIgnoredTreeIntact(t, gitDir, "helper-delete-file", map[string]string{
			outsideNotes: outsideNotesBody,
		}, nil)
	})

	t.Run("sibling directory delete", func(t *testing.T) {
		err := repo.Delete(ctx, "../team-a-secret/", "helper-delete-sibling", "delete")
		require.Error(t, err)
		requireIgnoredTreeIntact(t, gitDir, "helper-delete-sibling", map[string]string{
			siblingHidden: siblingHiddenBody,
		}, nil)
	})
}

func postDirectoryMove(t *testing.T, connector *filesConnector, repo git.GitRepository, dual *resources.DualReadWriter, ctx context.Context, dest, original, ref string, rawQuery ...string) error {
	t.Helper()
	query := ""
	if len(rawQuery) > 0 {
		query = rawQuery[0]
	}
	req := moveRequest(dest, original, ref, query)
	opts, err := connector.parseRequestOptions(req, repo.Config().Name, repo)
	if err != nil {
		return err
	}
	_, err = dual.MoveResource(ctx, opts)
	return err
}

func moveRequest(dest, original, ref, rawQuery string) *http.Request {
	if rawQuery == "" {
		req := httptest.NewRequest(http.MethodPost, "http://git.example/my-repo/files/"+dest, nil)
		q := req.URL.Query()
		q.Set("originalPath", original)
		q.Set("ref", ref)
		q.Set("message", "move")
		req.URL.RawQuery = q.Encode()
		return req
	}
	return httptest.NewRequest(http.MethodPost, "http://git.example/my-repo/files/"+dest+"?"+rawQuery, nil)
}

func newMoveDualWriter(t *testing.T, repo git.GitRepository, access auth.AccessChecker, parser resources.Parser) *resources.DualReadWriter {
	t.Helper()
	if parser == nil {
		parser = rejectingParser{}
	}
	folders := resources.NewFolderManager(repo, nil, nil, schema.GroupVersionKind{
		Group:   "folder.grafana.app",
		Version: "v1beta1",
		Kind:    "Folder",
	}, resources.WithFolderMetadataEnabled(true))
	authorizer := resources.NewAuthorizer(repo.Config(), repo, access, stubResourceClients{}, true)
	return resources.NewDualReadWriter(repo, parser, folders, authorizer, true)
}

func newParser(t *testing.T, repo git.GitRepository) resources.Parser {
	t.Helper()
	parser, err := resources.NewParserFactory(stubClientFactory{}, true).GetParser(context.Background(), repo)
	require.NoError(t, err)
	return parser
}

func filesWriteAccess() auth.AccessChecker {
	return auth.NewVerbAwareAccessChecker(
		auth.NewSessionAccessChecker(denyAll{}).WithFallbackRole(identity.RoleViewer),
		auth.NewSessionAccessChecker(denyAll{}).WithFallbackRole(identity.RoleEditor),
	)
}

func requesterContext(role identity.RoleType) context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		OrgID:     1,
		OrgRole:   role,
		Namespace: "default",
	})
}

func newPrefixedGitRepository(t *testing.T, repoURL string) git.GitRepository {
	t.Helper()
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "my-repo", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Title:     "git",
			Type:      provisioning.GitRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.BranchWorkflow},
			Git: &provisioning.GitRepositoryConfig{
				URL:    repoURL,
				Branch: "main",
				Path:   gitSyncPrefix,
			},
		},
	}
	repo, err := git.NewRepository(context.Background(), cfg, git.RepositoryConfig{
		URL:           repoURL,
		Branch:        "main",
		Path:          gitSyncPrefix,
		TokenUser:     "git",
		Token:         v0alpha1.RawSecureValue(gitSyncPlaceholder),
		SkipGitSuffix: true,
	}, nil, nil)
	require.NoError(t, err)
	return repo
}

type denyAll struct{}

func (denyAll) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: false}, nil
}

type rejectingParser struct{}

func (rejectingParser) Parse(context.Context, *repository.FileInfo) (*resources.ParsedResource, error) {
	return nil, os.ErrInvalid
}

type stubClientFactory struct{}

func (stubClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return stubResourceClients{}, nil
}

type stubResourceClients struct{}

func (stubResourceClients) ForKind(context.Context, schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	return nil, schema.GroupVersionResource{}, os.ErrInvalid
}

func (stubResourceClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return nil, schema.GroupVersionKind{}, os.ErrInvalid
}

func (stubResourceClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return nil, schema.GroupVersionKind{Group: "folder.grafana.app", Version: "v1beta1", Kind: "Folder"}, nil
}

func (stubResourceClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return nil, os.ErrInvalid
}

func (stubResourceClients) SupportedResources() []resources.SupportedResource {
	return nil
}

func requireMainTreeUntouched(t *testing.T, gitDir string) {
	t.Helper()
	requireIgnoredTreeIntact(t, gitDir, "main", map[string]string{
		outsideNotes:  outsideNotesBody,
		siblingHidden: siblingHiddenBody,
		besideFile:    besideFileBody,
		insideFile:    insideFileBody,
	}, []string{
		gitSyncPrefix + "/stolen/notes.txt",
		gitSyncPrefix + "/stolen-prefix/hidden.txt",
		gitSyncPrefix + "/stolen-one/beside.txt",
		gitSyncPrefix + "/stolen-mid/notes.txt",
		gitSyncPrefix + "/stolen-enc/notes.txt",
		gitSyncPrefix + "/stolen-main/notes.txt",
		gitSyncPrefix + "/stolen-viewer/notes.txt",
		gitSyncPrefix + "/stolen/notes.json",
	})
}

func requireIgnoredTreeIntact(t *testing.T, gitDir, ref string, keep map[string]string, absent []string) {
	t.Helper()
	if !gitRefExists(t, gitDir, ref) {
		return
	}
	for path, body := range keep {
		require.Truef(t, gitBlobExists(t, gitDir, ref, path), "ref %s lost %s", ref, path)
		require.Equal(t, body, gitBlob(t, gitDir, ref, path))
	}
	for _, path := range absent {
		require.Falsef(t, gitBlobExists(t, gitDir, ref, path), "ref %s contains %s", ref, path)
	}
}

func gitRefExists(t *testing.T, gitDir, ref string) bool {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", gitDir, "rev-parse", "--verify", "--quiet", "refs/heads/"+ref)
	return cmd.Run() == nil
}

func gitBlobExists(t *testing.T, gitDir, ref, path string) bool {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", gitDir, "cat-file", "-e", ref+":"+path)
	return cmd.Run() == nil
}

func gitBlob(t *testing.T, gitDir, ref, path string) string {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", gitDir, "cat-file", "-p", ref+":"+path)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "cat-file %s:%s: %s", ref, path, out)
	return string(out)
}

func serveGitRepository(t *testing.T) (gitDir string, repoURL string) {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	gitDir = filepath.Join(root, "repo.git")
	require.NoError(t, os.MkdirAll(filepath.Join(work, "grafana", "team-a", "keep"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(work, "grafana", "team-a-secret"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(work, "grafana", "other"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(work, "other"), 0o755))
	writeFile(t, filepath.Join(work, insideFile), insideFileBody)
	writeFile(t, filepath.Join(work, siblingHidden), siblingHiddenBody)
	writeFile(t, filepath.Join(work, besideFile), besideFileBody)
	writeFile(t, filepath.Join(work, outsideNotes), outsideNotesBody)

	gitRun(t, work, "init", "-b", "main")
	gitRun(t, work, "add", ".")
	gitRun(t, work, "commit", "-m", "seed")
	gitRun(t, root, "clone", "--bare", work, gitDir)
	gitRun(t, gitDir, "config", "http.receivepack", "true")
	gitRun(t, gitDir, "config", "http.uploadpack", "true")
	// nanogit asks upload-pack for a blobless filter. This git build only
	// advertises that capability when it is turned on for the repository.
	gitRun(t, gitDir, "config", "uploadpack.allowFilter", "true")
	gitRun(t, gitDir, "config", "uploadpack.allowAnySHA1InWant", "true")

	backend := &gitHTTPBackend{root: root, bin: filepath.Join(gitExecPath(t), "git-http-backend")}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http.Server{Handler: backend}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })
	return gitDir, "http://" + ln.Addr().String() + "/repo.git"
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
}

func gitExecPath(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "--exec-path").Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git %s\n%s", strings.Join(args, " "), out)
}

// gitHTTPBackend is git's smart HTTP CGI (git-http-backend) from the git
// version installed beside this test. nanogit speaks that protocol.
type gitHTTPBackend struct {
	root string
	bin  string
}

func (g *gitHTTPBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cmd := exec.Command(g.bin)
	cmd.Env = gitBackendEnv(r, g.root, len(body))
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		http.Error(w, stderr.String(), http.StatusBadGateway)
		return
	}
	writeCGI(w, stdout.Bytes())
}

func gitBackendEnv(r *http.Request, root string, contentLength int) []string {
	env := make([]string, 0, len(os.Environ())+8)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_DIR=") || strings.HasPrefix(kv, "GIT_WORK_TREE=") || strings.HasPrefix(kv, "GIT_PROTOCOL=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_PROJECT_ROOT="+root,
		"GIT_HTTP_EXPORT_ALL=1",
		"REQUEST_METHOD="+r.Method,
		"PATH_INFO="+r.URL.Path,
		"QUERY_STRING="+r.URL.RawQuery,
		"CONTENT_TYPE="+r.Header.Get("Content-Type"),
		"CONTENT_LENGTH="+itoa(contentLength),
		"GIT_PROTOCOL="+r.Header.Get("Git-Protocol"),
		"REMOTE_ADDR="+r.RemoteAddr,
	)
}

func writeCGI(w http.ResponseWriter, raw []byte) {
	headerEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	sep := 4
	if headerEnd < 0 {
		headerEnd = bytes.Index(raw, []byte("\n\n"))
		sep = 2
	}
	if headerEnd < 0 {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	status := http.StatusOK
	for _, line := range bytes.Split(raw[:headerEnd], []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		value = bytes.TrimSpace(value)
		if bytes.EqualFold(name, []byte("Status")) {
			if code, _, _ := parseStatus(string(value)); code > 0 {
				status = code
			}
			continue
		}
		w.Header().Add(string(name), string(value))
	}
	w.WriteHeader(status)
	_, _ = w.Write(raw[headerEnd+sep:])
}

func parseStatus(value string) (int, string, bool) {
	code := 0
	i := 0
	for i < len(value) && value[i] >= '0' && value[i] <= '9' {
		code = code*10 + int(value[i]-'0')
		i++
	}
	if code < 100 || code > 599 {
		return 0, "", false
	}
	return code, strings.TrimSpace(value[i:]), true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
