package controller

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	listers "github.com/grafana/grafana/apps/provisioning/pkg/generated/listers/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	gitrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/informer"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	headDashboardMarker     = "intended-head-dashboard"
	attackerDashboardMarker = "untrusted-branch-dashboard"
	dashboardFile           = "dashboard.json"
)

// TestEmptyGitBranchSyncDoesNotImportAttackerBranch is the security property for
// generic Git Sync: when an administrator saves a repository with no branch, the
// branch that is stored and later synced must be the remote HEAD. A collaborator
// who can only create branches must not be able to choose the synced contents by
// pushing a branch named "main" or a name that sorts first.
func TestEmptyGitBranchSyncDoesNotImportAttackerBranch(t *testing.T) {
	cfg := setting.NewCfg()
	repoRoot := filepath.Join("..", "..", "..", "..", "..")
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: repoRoot,
		Config:   filepath.Join(repoRoot, "conf", "defaults.ini"),
	}))
	require.True(t, cfg.ProvisioningEnabled, "shipped [provisioning] enabled")
	require.Empty(t, cfg.ProvisioningRepositoryTypes, "shipped repository_types is empty, so generic git is selected by the operator default")

	t.Run("alphabetical branch is not the remote default", func(t *testing.T) {
		assertEmptyBranchSyncsHead(t, "develop", "0")
	})
	t.Run("created main branch is not the remote default", func(t *testing.T) {
		assertEmptyBranchSyncsHead(t, "develop", "main")
	})
}

func assertEmptyBranchSyncsHead(t *testing.T, headBranch, attackerBranch string) {
	t.Helper()

	remoteURL := serveGitRepo(t, headBranch, attackerBranch)

	repoObj := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync",
			Namespace:  "default",
			Generation: 1,
		},
		Spec: provisioning.RepositorySpec{
			Title: "Git sync",
			Type:  provisioning.GitRepositoryType,
			Git: &provisioning.GitRepositoryConfig{
				URL:    remoteURL,
				Branch: "",
			},
			Sync: provisioning.SyncOptions{
				Enabled:         true,
				Target:          provisioning.SyncTargetTypeFolder,
				IntervalSeconds: 60,
			},
		},
	}

	// Admission allows an empty branch. The controller is what fills it in.
	require.Empty(t, gitrepo.Validate(context.Background(), repoObj, false))

	factory := newGitFactory(t)
	persisted, synced := reconcileAndSync(t, factory, repoObj)

	if persisted == "" {
		require.NotContains(t, string(synced), attackerDashboardMarker)
		require.Empty(t, synced, "leaving the branch unset must not import repository files")
		return
	}

	require.NotContains(t, string(synced), attackerDashboardMarker)
	require.Contains(t, string(synced), headDashboardMarker)
	require.Equal(t, headBranch, persisted)
}

func reconcileAndSync(t *testing.T, factory repository.Factory, repoObj *provisioning.Repository) (string, []byte) {
	t.Helper()

	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	require.NoError(t, indexer.Add(repoObj))
	repoGetter := informer.NewCachedRepositoryGetter(listers.NewRepositoryLister(indexer))

	patcher := &capturePatcher{}
	jobQueue := &recordingJobs{}
	reg := prometheus.NewRegistry()
	rc := &RepositoryController{
		repos:            repoGetter,
		quotaGetter:      quotas.NewFixedQuotaGetter(provisioning.QuotaStatus{}),
		quotaChecker:     NewRepositoryQuotaChecker(repoGetter),
		healthChecker:    NewRepositoryHealthChecker(patcher, repository.NewTester(), nopHealthMetrics{}),
		statusPatcher:    patcher,
		repoFactory:      factory,
		jobs:             jobQueue,
		logger:           logging.DefaultLogger,
		tracer:           tracing.InitializeTracerForTest(),
		reconcileMetrics: registerReconcileErrorMetrics(reg),
	}

	_, err := rc.process(repoObj.Namespace + "/" + repoObj.Name)
	persisted := persistedBranch(patcher)
	if err != nil {
		require.Empty(t, persisted, "a failed reconcile must not save a guessed branch: %v", err)
		require.Empty(t, jobQueue.inserted)
		require.ErrorContains(t, err, "default branch")
		return "", nil
	}

	if persisted == "" {
		require.Empty(t, jobQueue.inserted, "sync must not run while the branch is unset")
		return "", nil
	}

	stored := repoObj.DeepCopy()
	stored.SetBranch(persisted)
	ctx := logging.Context(context.Background(), logging.DefaultLogger)
	built, err := factory.Build(ctx, stored)
	require.NoError(t, err)

	require.NotEmpty(t, jobQueue.inserted, "a saved branch is synced")
	require.Equal(t, provisioning.JobActionPull, jobQueue.inserted[0].Action)

	// The pull job reads this ref and then the tree at that ref. jobs/sync.Sync
	// does the same LatestRef call; the controller package cannot import that
	// package without a cycle, so the read happens here on the repository the
	// job was queued against.
	versioned, ok := built.(repository.Versioned)
	require.True(t, ok)
	currentRef, err := versioned.LatestRef(ctx)
	require.NoError(t, err)
	reader := built.(repository.Reader)
	entries, err := reader.ReadTree(ctx, currentRef)
	require.NoError(t, err)
	var sawDashboard bool
	for _, entry := range entries {
		if entry.Path == dashboardFile && entry.Blob {
			sawDashboard = true
			break
		}
	}
	require.True(t, sawDashboard, "sync ref %s did not include %s", currentRef, dashboardFile)
	info, err := reader.Read(ctx, dashboardFile, currentRef)
	require.NoError(t, err)
	return persisted, info.Data
}

func persistedBranch(patcher *capturePatcher) string {
	op, ok := patcher.findPatchOp("/spec/git/branch")
	if !ok {
		return ""
	}
	branch, _ := op["value"].(string)
	return branch
}

func newGitFactory(t *testing.T) repository.Factory {
	t.Helper()
	extra := gitrepo.Extra(
		func(*provisioning.Repository) repository.SecureValues { return emptySecureValues{} },
		true,
		nil,
		nil,
	)
	factory, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{provisioning.GitRepositoryType: {}},
		[]repository.Extra{extra},
		noop.NewTracerProvider().Tracer("git-sync-test"),
	)
	require.NoError(t, err)
	return factory
}

type emptySecureValues struct{}

func (emptySecureValues) Token(context.Context) (common.RawSecureValue, error) { return "", nil }
func (emptySecureValues) WebhookSecret(context.Context) (common.RawSecureValue, error) {
	return "", nil
}
func (emptySecureValues) CommitSigningKey(context.Context) (common.RawSecureValue, error) {
	return "", nil
}

type nopHealthMetrics struct{}

func (nopHealthMetrics) RecordHealthCheck(string, string, float64) {}

type recordingJobs struct {
	inserted []provisioning.JobSpec
}

func (r *recordingJobs) Insert(_ context.Context, _ string, spec provisioning.JobSpec) (*provisioning.Job, error) {
	r.inserted = append(r.inserted, spec)
	return &provisioning.Job{ObjectMeta: metav1.ObjectMeta{Name: "pull"}}, nil
}
func (r *recordingJobs) CleanupQueue(context.Context, string, string) (int, error) { return 0, nil }
func (r *recordingJobs) Claim(context.Context, string, string, string) (*provisioning.Job, func(), error) {
	return nil, nil, nil
}
func (r *recordingJobs) Complete(context.Context, *provisioning.Job) error { return nil }
func (r *recordingJobs) Update(context.Context, *provisioning.Job) (*provisioning.Job, error) {
	return nil, nil
}
func (r *recordingJobs) RenewLease(context.Context, *provisioning.Job) error { return nil }
func (r *recordingJobs) Get(context.Context, string, string) (*provisioning.Job, error) {
	return nil, nil
}
func (r *recordingJobs) ListExpiredJobs(context.Context, time.Time, int) ([]*provisioning.Job, error) {
	return nil, nil
}

func serveGitRepo(t *testing.T, headBranch, attackerBranch string) string {
	t.Helper()

	root := t.TempDir()
	bare := filepath.Join(root, "fixture.git")
	work := filepath.Join(root, "work")
	gitRun(t, "", "init", "--bare", bare)
	gitRun(t, bare, "config", "uploadpack.allowFilter", "true")
	gitRun(t, bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	gitRun(t, "", "init", "-b", headBranch, work)
	gitRun(t, work, "config", "user.email", "dev@example.com")
	gitRun(t, work, "config", "user.name", "Dev")
	writeDashboard(t, work, headDashboardMarker)
	gitRun(t, work, "add", dashboardFile)
	gitRun(t, work, "commit", "-m", "head")
	gitRun(t, work, "remote", "add", "origin", bare)
	gitRun(t, work, "push", "origin", headBranch)
	gitRun(t, work, "checkout", "-b", attackerBranch)
	writeDashboard(t, work, attackerDashboardMarker)
	gitRun(t, work, "add", dashboardFile)
	gitRun(t, work, "commit", "-m", "attacker")
	gitRun(t, work, "push", "origin", attackerBranch)
	gitRun(t, bare, "symbolic-ref", "HEAD", "refs/heads/"+headBranch)

	symref := gitRun(t, "", "ls-remote", "--symref", bare, "HEAD")
	require.Contains(t, symref, "ref: refs/heads/"+headBranch+"\tHEAD")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveGitHTTP(t, w, r, root)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/fixture.git"
}

func writeDashboard(t *testing.T, dir, title string) {
	t.Helper()
	body := fmt.Sprintf(`{"apiVersion":"dashboard.grafana.app/v1","kind":"Dashboard","metadata":{"name":"overview"},"spec":{"title":"%s"}}`, title)
	require.NoError(t, os.WriteFile(filepath.Join(dir, dashboardFile), []byte(body), 0o644))
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %s: %s", strings.Join(args, " "), out)
	return string(out)
}

func serveGitHTTP(t *testing.T, w http.ResponseWriter, r *http.Request, projectRoot string) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	cmd := exec.Command("/usr/lib/git-core/git-http-backend")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GIT_PROJECT_ROOT=" + projectRoot,
		"GIT_HTTP_EXPORT_ALL=1",
		"REQUEST_METHOD=" + r.Method,
		"QUERY_STRING=" + r.URL.RawQuery,
		"PATH_INFO=" + r.URL.Path,
		"PATH_TRANSLATED=" + filepath.Join(projectRoot, r.URL.Path),
		"CONTENT_TYPE=" + r.Header.Get("Content-Type"),
		"HTTP_GIT_PROTOCOL=" + r.Header.Get("Git-Protocol"),
		fmt.Sprintf("CONTENT_LENGTH=%d", len(body)),
		"SERVER_PROTOCOL=HTTP/1.1",
		"REMOTE_ADDR=127.0.0.1",
	}
	cmd.Stdin = bytes.NewReader(body)
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if exit, ok := err.(*exec.ExitError); ok {
			stderr = string(exit.Stderr)
		}
		t.Errorf("git-http-backend: %v %s", err, stderr)
		http.Error(w, "git http backend failed", http.StatusBadGateway)
		return
	}

	status, header, payload, err := parseCGI(out)
	if err != nil {
		n := len(out)
		if n > 300 {
			n = 300
		}
		t.Errorf("parse git http response for %s %s: %v body=%q", r.Method, r.URL.RequestURI(), err, out[:n])
		http.Error(w, "bad git http response", http.StatusBadGateway)
		return
	}
	for key, values := range header {
		if strings.EqualFold(key, "Status") {
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func parseCGI(out []byte) (int, http.Header, []byte, error) {
	crlf := bytes.Index(out, []byte("\r\n\r\n"))
	lf := bytes.Index(out, []byte("\n\n"))
	var idx, sepLen int
	switch {
	case crlf >= 0 && (lf < 0 || crlf <= lf):
		idx, sepLen = crlf, 4
	case lf >= 0:
		idx, sepLen = lf, 2
	default:
		n := len(out)
		if n > 180 {
			n = 180
		}
		return 0, nil, nil, fmt.Errorf("missing header terminator: %q", out[:n])
	}

	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(append(out[:idx], '\n', '\n'))))
	mimeHeader, err := reader.ReadMIMEHeader()
	if err != nil {
		return 0, nil, nil, err
	}
	header := http.Header(mimeHeader)
	status := http.StatusOK
	if raw := header.Get("Status"); raw != "" {
		if _, err := fmt.Sscanf(raw, "%d", &status); err != nil {
			return 0, nil, nil, fmt.Errorf("status %q: %w", raw, err)
		}
	}
	return status, header, out[idx+sepLen:], nil
}
