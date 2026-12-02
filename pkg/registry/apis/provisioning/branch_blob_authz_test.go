package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/client-go/dynamic"
	dynfake "k8s.io/client-go/dynamic/fake"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	dashboard "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

const (
	branchBlobRepoName   = "git-sync-repo"
	branchBlobNamespace  = "default"
	branchBlobConfigured = "main"
	branchBlobFeature    = "feature"
	branchBlobPath       = "team/item.json"
	branchBlobMovedPath  = "team/moved.json"
	allowedDashboard     = "allowed-dashboard"
	restrictedDashboard  = "restricted-dashboard"
	replacementDashboard = "replacement-dashboard"
)

// TestGitSyncBranchWriteAuthorizesTheBlobItChanges guards file writes that name
// a branch other than the repository's configured branch.
//
// Delete and move load a blob, authorize that resource, and then commit on the
// ref from the request. The resource that was authorized has to be the resource
// stored on the ref that is modified. Reading the same configured-branch path
// again, after the check, still fails these tests when the feature-branch blob
// is a different resource: the assertion is the committed tree, not which ref
// was read.
func TestGitSyncBranchWriteAuthorizesTheBlobItChanges(t *testing.T) {
	allowed := dashboardFile(t, allowedDashboard, "Allowed")
	allowedEdited := dashboardFile(t, allowedDashboard, "Allowed, edited on the branch")
	restricted := dashboardFile(t, restrictedDashboard, "Restricted")
	replacement := dashboardFile(t, replacementDashboard, "Replacement")

	// Permissions mirror a dashboard UID grant (dashboards:uid:<name>) with no
	// folder-wide grant: only the named resources are allowed.
	permit := map[string]sets.Set[string]{
		utils.VerbDelete: sets.New(allowedDashboard),
		utils.VerbUpdate: sets.New(allowedDashboard),
		utils.VerbCreate: sets.New(allowedDashboard, replacementDashboard),
	}

	t.Run("delete refuses a diverged feature-branch file", func(t *testing.T) {
		f := newBranchBlobFixture(t, permit, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
			branchBlobFeature:    {branchBlobPath: restricted},
		})
		before := f.repo.snapshot()

		err := f.request(http.MethodDelete, branchBlobPath, "ref="+branchBlobFeature, nil)
		require.Error(t, err, "delete must not commit a feature-branch file that is a different resource from the one authorized")
		require.Equal(t, before, f.repo.snapshot())
		f.requireGrafanaObject(t, allowedDashboard)
	})

	t.Run("delete with skipDryRun still refuses a diverged feature-branch file", func(t *testing.T) {
		f := newBranchBlobFixture(t, permit, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
			branchBlobFeature:    {branchBlobPath: restricted},
		})
		before := f.repo.snapshot()

		err := f.request(http.MethodDelete, branchBlobPath, "ref="+branchBlobFeature+"&skipDryRun=true", nil)
		require.Error(t, err, "skipDryRun must not commit a feature-branch file that is a different resource from the one authorized")
		require.Equal(t, before, f.repo.snapshot())
	})

	t.Run("move refuses to take the feature-branch file", func(t *testing.T) {
		f := newBranchBlobFixture(t, permit, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
			branchBlobFeature:    {branchBlobPath: restricted},
		})
		before := f.repo.snapshot()

		query := "ref=" + branchBlobFeature + "&originalPath=" + branchBlobPath
		err := f.request(http.MethodPost, branchBlobMovedPath, query, nil)
		require.Error(t, err, "move must not commit the feature-branch file when it is a different resource from the one authorized")
		require.Equal(t, before, f.repo.snapshot())
		f.requireGrafanaObject(t, allowedDashboard)
	})

	t.Run("move with a request body refuses to remove the feature-branch file", func(t *testing.T) {
		f := newBranchBlobFixture(t, permit, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
			branchBlobFeature:    {branchBlobPath: restricted},
		})
		before := f.repo.snapshot()

		query := "ref=" + branchBlobFeature + "&originalPath=" + branchBlobPath
		err := f.request(http.MethodPost, branchBlobMovedPath, query, replacement)
		require.Error(t, err, "move must not remove the feature-branch file when replacing it with an authorized body")
		require.Equal(t, before, f.repo.snapshot())
	})

	t.Run("delete is allowed when the feature-branch file is the same resource", func(t *testing.T) {
		f := newBranchBlobFixture(t, permit, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
			branchBlobFeature:    {branchBlobPath: allowedEdited},
		})

		err := f.request(http.MethodDelete, branchBlobPath, "ref="+branchBlobFeature, nil)
		require.NoError(t, err)
		_, stillThere := f.repo.readPublished(branchBlobFeature, branchBlobPath)
		require.False(t, stillThere, "the feature-branch copy of the authorized dashboard should be deleted")
		got, ok := f.repo.readPublished(branchBlobConfigured, branchBlobPath)
		require.True(t, ok)
		require.Equal(t, allowed, got)
		f.requireGrafanaObject(t, allowedDashboard)
	})

	t.Run("delete is allowed when the branch does not exist yet", func(t *testing.T) {
		f := newBranchBlobFixture(t, permit, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
		})

		err := f.request(http.MethodDelete, branchBlobPath, "ref=new-topic", nil)
		require.NoError(t, err)
		_, stillThere := f.repo.readPublished("new-topic", branchBlobPath)
		require.False(t, stillThere, "a branch created from the configured commit should lose the authorized file")
		got, ok := f.repo.readPublished(branchBlobConfigured, branchBlobPath)
		require.True(t, ok)
		require.Equal(t, allowed, got)
	})

	t.Run("delete denied for the configured-branch resource does not change the feature branch", func(t *testing.T) {
		deny := map[string]sets.Set[string]{
			utils.VerbDelete: sets.New[string](),
			utils.VerbUpdate: sets.New[string](),
			utils.VerbCreate: sets.New[string](),
		}
		f := newBranchBlobFixture(t, deny, map[string]map[string][]byte{
			branchBlobConfigured: {branchBlobPath: allowed},
			branchBlobFeature:    {branchBlobPath: restricted},
		})
		before := f.repo.snapshot()

		err := f.request(http.MethodDelete, branchBlobPath, "ref="+branchBlobFeature, nil)
		require.Error(t, err)
		require.Equal(t, before, f.repo.snapshot())
	})
}

type branchBlobFixture struct {
	repo      *memGit
	grafana   dynamic.ResourceInterface
	connector *filesConnector
}

func newBranchBlobFixture(t *testing.T, allow map[string]sets.Set[string], files map[string]map[string][]byte) *branchBlobFixture {
	t.Helper()

	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: branchBlobRepoName, Namespace: branchBlobNamespace},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  provisioning.GitRepositoryType,
			Workflows: []provisioning.Workflow{
				provisioning.BranchWorkflow,
			},
			Sync: provisioning.SyncOptions{Enabled: true},
			Git:  &provisioning.GitRepositoryConfig{Branch: branchBlobConfigured},
		},
		Status: provisioning.RepositoryStatus{
			Health: provisioning.HealthStatus{Healthy: true},
		},
	}

	gvr := schema.GroupVersionResource{
		Group:    dashboard.GROUP,
		Version:  "v0alpha1",
		Resource: "dashboards",
	}
	existing := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashboard.GROUP + "/v0alpha1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":      allowedDashboard,
			"namespace": branchBlobNamespace,
			"annotations": map[string]any{
				utils.AnnoKeyManagerKind:     string(utils.ManagerKindRepo),
				utils.AnnoKeyManagerIdentity: branchBlobRepoName,
			},
		},
		"spec": map[string]any{"title": "Allowed"},
	}}
	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClient(scheme, existing)
	grafana := &dryRunResource{ResourceInterface: dyn.Resource(gvr).Namespace(branchBlobNamespace)}
	clients := &branchBlobClients{gvr: gvr, grafana: grafana}
	repo := newMemGit(cfg, files)
	checker := &uidAccess{allow: allow}

	connector := NewFilesConnector(
		&healthyRepoGetter{repo: repo},
		resources.NewParserFactory(clients, false),
		clients,
		checker,
		false,
		0,
	)

	return &branchBlobFixture{repo: repo, grafana: grafana, connector: connector}
}

// request issues a files subresource call. query is the raw query string.
func (f *branchBlobFixture) request(method, path, query string, body []byte) error {
	target := fmt.Sprintf("/%s/files/%s", branchBlobRepoName, path)
	if query != "" {
		target += "?" + query
	}
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	var req *http.Request
	if reader != nil {
		req = httptest.NewRequest(method, target, reader)
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	ctx := logging.Context(context.Background(), logging.DefaultLogger)
	ctx = identity.WithRequester(ctx, &identity.StaticRequester{
		UserID:  7,
		OrgID:   1,
		OrgRole: identity.RoleViewer,
		Login:   "dash-editor",
	})
	responder := &captureResponder{}
	f.connector.handleRequest(ctx, branchBlobRepoName, req, responder, logging.DefaultLogger)
	return responder.err
}

func (f *branchBlobFixture) requireGrafanaObject(t *testing.T, name string) {
	t.Helper()
	_, err := f.grafana.Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err, "Grafana copy of %s must stay in place for a non-configured ref", name)
}

func dashboardFile(t *testing.T, name, title string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"apiVersion": dashboard.GROUP + "/v0alpha1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": map[string]any{
			"title": title,
		},
	})
	require.NoError(t, err)
	return raw
}

// uidAccess allows a verb only for the resource names in allow. This is the
// dashboards:uid:<name> branch of RBAC when folder inheritance does not grant
// the verb: pkg/services/authz/rbac/service.go checkPermissionWithMapping.
type uidAccess struct {
	allow map[string]sets.Set[string]
}

func (u *uidAccess) Check(_ context.Context, req authlib.CheckRequest, _ string) error {
	names := u.allow[req.Verb]
	if names != nil && names.Has(req.Name) {
		return nil
	}
	return apierrors.NewForbidden(
		schema.GroupResource{Group: req.Group, Resource: req.Resource},
		req.Name,
		fmt.Errorf("permission denied"),
	)
}

func (u *uidAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker { return u }

type captureResponder struct {
	err error
}

func (c *captureResponder) Object(int, runtime.Object) {}

func (c *captureResponder) Error(err error) { c.err = err }

// healthyRepoGetter applies the same health gate as APIBuilder.GetHealthyRepository.
type healthyRepoGetter struct {
	repo repository.Repository
}

func (g *healthyRepoGetter) GetRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

func (g *healthyRepoGetter) GetHealthyRepository(context.Context, string) (repository.Repository, error) {
	if !g.repo.Config().Status.Health.Healthy {
		return nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Code:    http.StatusFailedDependency,
			Message: "The repository configuration is not healthy",
		}}
	}
	return g.repo, nil
}

type branchBlobClients struct {
	gvr     schema.GroupVersionResource
	grafana dynamic.ResourceInterface
}

func (c *branchBlobClients) Clients(context.Context, string) (resources.ResourceClients, error) {
	return c, nil
}

func (c *branchBlobClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	gvr := c.gvr
	gvr.Group = gvk.Group
	gvr.Version = gvk.Version
	return c.grafana, gvr, nil
}

func (c *branchBlobClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.grafana, schema.GroupVersionKind{Group: c.gvr.Group, Version: c.gvr.Version, Kind: "Dashboard"}, nil
}

func (c *branchBlobClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.grafana, resources.FolderKind, nil
}

func (c *branchBlobClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return c.grafana, nil
}

func (c *branchBlobClients) SupportedResources() []resources.SupportedResource {
	return []resources.SupportedResource{{
		GroupKind:    resources.DashboardKind.GroupKind(),
		Capabilities: sets.New(resources.CapabilityFolder),
	}}
}

// dryRunResource drops apiserver dry-run writes. A real apiserver does not
// persist Create/Update/Delete when DryRun is set; the client-go fake does.
type dryRunResource struct {
	dynamic.ResourceInterface
}

func (r *dryRunResource) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, subresources ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) > 0 {
		return obj, nil
	}
	return r.ResourceInterface.Create(ctx, obj, opts, subresources...)
}

func (r *dryRunResource) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, subresources ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) > 0 {
		return obj, nil
	}
	return r.ResourceInterface.Update(ctx, obj, opts, subresources...)
}

func (r *dryRunResource) Delete(ctx context.Context, name string, opts metav1.DeleteOptions, subresources ...string) error {
	if len(opts.DryRun) > 0 {
		return nil
	}
	return r.ResourceInterface.Delete(ctx, name, opts, subresources...)
}

// memGit is an in-memory git repository.
//
// Empty ref reads and writes resolve to the configured branch, matching
// gitRepository.resolveRefToHash. Delete on a missing branch copies the
// configured branch first, matching gitRepository.ensureBranchExists, and then
// removes the blob from that branch, matching stagedWriter.DeleteBlob plus
// commitAndPush. Stage copies the named branch's tree (or the configured tree
// when the branch is new) and publishes it only on Push, matching
// NewStagedWriter plus stagedGitRepository.Push with StageModeCommitOnlyOnce.
type memGit struct {
	cfg      *provisioning.Repository
	mu       sync.Mutex
	branches map[string]map[string][]byte
}

func newMemGit(cfg *provisioning.Repository, files map[string]map[string][]byte) *memGit {
	branches := make(map[string]map[string][]byte, len(files))
	for ref, tree := range files {
		branches[ref] = copyTree(tree)
	}
	if _, ok := branches[cfg.Branch()]; !ok {
		branches[cfg.Branch()] = map[string][]byte{}
	}
	return &memGit{cfg: cfg, branches: branches}
}

func (m *memGit) Config() *provisioning.Repository { return m.cfg }

func (m *memGit) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{Success: true, Code: http.StatusOK}, nil
}

func (m *memGit) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	resolved, err := m.lookup(ref)
	if err != nil {
		return nil, err
	}
	data, ok := m.branches[resolved][path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: bytes.Clone(data)}, nil
}

func (m *memGit) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}

func (m *memGit) Create(ctx context.Context, path, ref string, data []byte, message string) error {
	return m.write(path, ref, data, false)
}

func (m *memGit) Update(ctx context.Context, path, ref string, data []byte, message string) error {
	return m.write(path, ref, data, true)
}

func (m *memGit) Write(ctx context.Context, path, ref string, data []byte, message string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	resolved, err := m.ensure(ref)
	if err != nil {
		return err
	}
	m.branches[resolved][path] = bytes.Clone(data)
	return nil
}

func (m *memGit) Delete(_ context.Context, path, ref, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	resolved, err := m.ensure(ref)
	if err != nil {
		return err
	}
	return m.deletePath(m.branches[resolved], path)
}

func (m *memGit) Move(_ context.Context, oldPath, newPath, ref, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	resolved, err := m.ensure(ref)
	if err != nil {
		return err
	}
	return movePath(m.branches[resolved], oldPath, newPath)
}

func (m *memGit) Stage(_ context.Context, opts repository.StageOptions) (repository.StagedRepository, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ref := opts.Ref
	if ref == "" {
		ref = m.cfg.Branch()
	}
	if _, ok := m.branches[ref]; !ok {
		// ensureBranchExists publishes the new ref at the configured commit
		// before the staged commit is pushed.
		m.branches[ref] = copyTree(m.branches[m.cfg.Branch()])
	}
	return &memStage{
		parent: m,
		ref:    ref,
		tree:   copyTree(m.branches[ref]),
		opts:   opts,
	}, nil
}

func (m *memGit) write(path, ref string, data []byte, update bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	resolved, err := m.ensure(ref)
	if err != nil {
		return err
	}
	_, exists := m.branches[resolved][path]
	if update && !exists {
		return repository.ErrFileNotFound
	}
	if !update && exists {
		return repository.ErrFileAlreadyExists
	}
	m.branches[resolved][path] = bytes.Clone(data)
	return nil
}

func (m *memGit) lookup(ref string) (string, error) {
	if ref == "" {
		ref = m.cfg.Branch()
	}
	if _, ok := m.branches[ref]; !ok {
		return "", repository.ErrRefNotFound
	}
	return ref, nil
}

func (m *memGit) ensure(ref string) (string, error) {
	if ref == "" {
		ref = m.cfg.Branch()
	}
	if _, ok := m.branches[ref]; ok {
		return ref, nil
	}
	m.branches[ref] = copyTree(m.branches[m.cfg.Branch()])
	return ref, nil
}

func (m *memGit) deletePath(tree map[string][]byte, path string) error {
	if _, ok := tree[path]; !ok {
		return repository.ErrFileNotFound
	}
	delete(tree, path)
	return nil
}

func (m *memGit) snapshot() map[string]map[string][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]map[string][]byte, len(m.branches))
	for ref, tree := range m.branches {
		out[ref] = copyTree(tree)
	}
	return out
}

func (m *memGit) readPublished(ref, path string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.branches[ref][path]
	if !ok {
		return nil, false
	}
	return bytes.Clone(data), true
}

type memStage struct {
	parent *memGit
	ref    string
	tree   map[string][]byte
	opts   repository.StageOptions
	mu     sync.Mutex
}

func (s *memStage) Config() *provisioning.Repository { return s.parent.Config() }

func (s *memStage) Test(ctx context.Context) (*provisioning.TestResults, error) {
	return s.parent.Test(ctx)
}

func (s *memStage) Read(ctx context.Context, path, ref string) (*repository.FileInfo, error) {
	if !s.refSupported(ref) {
		return nil, fmt.Errorf("ref is not supported for staged repository")
	}
	// Staged reads go to the published repository, not the uncommitted index.
	return s.parent.Read(ctx, path, ref)
}

func (s *memStage) ReadTree(ctx context.Context, ref string) ([]repository.FileTreeEntry, error) {
	if !s.refSupported(ref) {
		return nil, fmt.Errorf("ref is not supported for staged repository")
	}
	return s.parent.ReadTree(ctx, ref)
}

func (s *memStage) Create(_ context.Context, path, ref string, data []byte, _ string) error {
	if !s.refSupported(ref) {
		return fmt.Errorf("ref is not supported for staged repository")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tree[path]; ok {
		return repository.ErrFileAlreadyExists
	}
	s.tree[path] = bytes.Clone(data)
	return nil
}

func (s *memStage) Update(_ context.Context, path, ref string, data []byte, _ string) error {
	if !s.refSupported(ref) {
		return fmt.Errorf("ref is not supported for staged repository")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tree[path]; !ok {
		return repository.ErrFileNotFound
	}
	s.tree[path] = bytes.Clone(data)
	return nil
}

func (s *memStage) Write(ctx context.Context, path, ref string, data []byte, message string) error {
	if !s.refSupported(ref) {
		return fmt.Errorf("ref is not supported for staged repository")
	}
	if _, ok := s.tree[path]; ok {
		return s.Update(ctx, path, ref, data, message)
	}
	return s.Create(ctx, path, ref, data, message)
}

func (s *memStage) Delete(_ context.Context, path, ref, _ string) error {
	if !s.refSupported(ref) {
		return fmt.Errorf("ref is not supported for staged repository")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tree[path]; !ok {
		return repository.ErrFileNotFound
	}
	delete(s.tree, path)
	return nil
}

func (s *memStage) Move(_ context.Context, oldPath, newPath, ref, _ string) error {
	if !s.refSupported(ref) {
		return fmt.Errorf("ref is not supported for staged repository")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return movePath(s.tree, oldPath, newPath)
}

func (s *memStage) Push(context.Context) error {
	s.mu.Lock()
	tree := copyTree(s.tree)
	s.mu.Unlock()
	s.parent.mu.Lock()
	defer s.parent.mu.Unlock()
	s.parent.branches[s.ref] = tree
	return nil
}

func (s *memStage) Remove(context.Context) error { return nil }

func (s *memStage) refSupported(ref string) bool {
	if ref == "" || ref == s.parent.cfg.Branch() || ref == s.ref {
		return true
	}
	return false
}

func movePath(tree map[string][]byte, oldPath, newPath string) error {
	data, ok := tree[oldPath]
	if !ok {
		return repository.ErrFileNotFound
	}
	if _, exists := tree[newPath]; exists {
		return repository.ErrFileAlreadyExists
	}
	tree[newPath] = data
	delete(tree, oldPath)
	return nil
}

func copyTree(in map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(in))
	for path, data := range in {
		out[path] = bytes.Clone(data)
	}
	return out
}

var (
	_ repository.Repository          = (*memGit)(nil)
	_ repository.ReaderWriter        = (*memGit)(nil)
	_ repository.StageableRepository = (*memGit)(nil)
	_ repository.StagedRepository    = (*memStage)(nil)
	_ resources.ClientFactory        = (*branchBlobClients)(nil)
	_ resources.ResourceClients      = (*branchBlobClients)(nil)
	_ auth.AccessChecker             = (*uidAccess)(nil)
	_ rest.Responder                 = (*captureResponder)(nil)
)
