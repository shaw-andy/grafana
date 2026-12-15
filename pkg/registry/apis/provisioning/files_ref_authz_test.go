package provisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/nanogit/protocol/hash"
)

const (
	refAuthzRepoName = "git-sync-repo"
	refAuthzBranch   = "main"
	refAuthzDevelop  = "develop"
	// Full commit that is not the configured branch tip. git.IsValidRef accepts it and
	// gitRepository.resolveRefToHash treats a parseable hex hash as that commit.
	refAuthzCommit = "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3"

	publishedReadme   = "published-readme-body"
	unpublishedReadme = "unpublished-readme-body"
	commitOnlyReadme  = "unpublished-commit-only-body"

	publishedNested   = "published-nested-readme"
	unpublishedNested = "unpublished-nested-readme"

	publishedDashTitle   = "published-dashboard-title"
	unpublishedDashTitle = "unpublished-dashboard-title"
	unpublishedYAMLTitle = "unpublished-yaml-dashboard-title"

	publishedFolderUID = "folder-published-uid"
	secretFolderUID    = "folder-secret-uid"

	developOnlyPath = "secret-only.md"
	developOnlyBody = "unpublished-secret-only-body"
	developBlobHash = "develop-secret-blob"
)

// TestFilesRefAuthorization is the security spec for Git Sync file reads.
//
// A caller who may read the configured branch must not receive paths, blob hashes,
// markdown, or dashboard bodies from any other branch or commit. A caller who may
// read another branch must still be refused when the folder that actually contains
// those bytes is a folder they cannot read, and a commit hash requires permission
// to read repository history. Reads of the configured branch keep working.
func TestFilesRefAuthorization(t *testing.T) {
	store := newRefAuthzRepo(t, provisioning.GitRepositoryType)
	githubStore := newRefAuthzRepo(t, provisioning.GitHubRepositoryType)

	t.Run("session viewer", func(t *testing.T) {
		h := newRefAuthzHarness(t, store, sessionFilesAccess(viewerRefGrants()))
		ctx := refAuthzContext(identity.RoleViewer)
		assertConfiguredBranchReadable(t, h, ctx)
		t.Run("develop", func(t *testing.T) { assertOtherRefHidden(t, h, ctx, refAuthzDevelop) })
		t.Run("commit", func(t *testing.T) { assertOtherRefHidden(t, h, ctx, refAuthzCommit) })
		t.Run("nested", func(t *testing.T) { assertNestedRefHidden(t, h, ctx, refAuthzDevelop) })
	})

	t.Run("session viewer github repository", func(t *testing.T) {
		h := newRefAuthzHarness(t, githubStore, sessionFilesAccess(viewerRefGrants()))
		ctx := refAuthzContext(identity.RoleViewer)
		assertConfiguredBranchReadable(t, h, ctx)
		t.Run("develop", func(t *testing.T) { assertOtherRefHidden(t, h, ctx, refAuthzDevelop) })
	})

	t.Run("viewer whose folder grants match the configured branch", func(t *testing.T) {
		h := newRefAuthzHarness(t, store, newStrictRefAccess(viewerRefGrants()))
		ctx := refAuthzContext(identity.RoleViewer)
		assertConfiguredBranchReadable(t, h, ctx)
		t.Run("develop", func(t *testing.T) { assertOtherRefHidden(t, h, ctx, refAuthzDevelop) })
		t.Run("commit", func(t *testing.T) { assertOtherRefHidden(t, h, ctx, refAuthzCommit) })
		t.Run("nested", func(t *testing.T) { assertNestedRefHidden(t, h, ctx, refAuthzDevelop) })
	})

	t.Run("editor may read another branch in a folder they can read", func(t *testing.T) {
		h := newRefAuthzHarness(t, store, newStrictRefAccess(editorRefGrants()))
		ctx := refAuthzContext(identity.RoleEditor)
		resp := h.get(t, ctx, fileURL("README.md", refAuthzDevelop))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), unpublishedReadme)

		resp = h.get(t, ctx, fileURL("dash.json", refAuthzDevelop))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), unpublishedDashTitle)

		resp = h.get(t, ctx, fileURL("", refAuthzDevelop))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), developOnlyPath)
	})

	t.Run("editor cannot read a commit or a folder they cannot read on that ref", func(t *testing.T) {
		h := newRefAuthzHarness(t, store, newStrictRefAccess(editorRefGrants()))
		ctx := refAuthzContext(identity.RoleEditor)
		t.Run("commit", func(t *testing.T) { assertOtherRefHidden(t, h, ctx, refAuthzCommit) })
		t.Run("nested", func(t *testing.T) { assertNestedRefHidden(t, h, ctx, refAuthzDevelop) })
	})

	t.Run("admin with history access may read a commit in a folder they can read", func(t *testing.T) {
		h := newRefAuthzHarness(t, store, newStrictRefAccess(adminRefGrants()))
		ctx := refAuthzContext(identity.RoleAdmin)
		resp := h.get(t, ctx, fileURL("README.md", refAuthzCommit))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), commitOnlyReadme)

		resp = h.get(t, ctx, fileURL("", refAuthzCommit))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), "commit-only.md")
	})
}

func assertConfiguredBranchReadable(t *testing.T, h *refAuthzHarness, ctx context.Context) {
	t.Helper()
	for _, ref := range []string{"", refAuthzBranch} {
		resp := h.get(t, ctx, fileURL("", ref))
		require.NoError(t, resp.err)
		body := refAuthzBody(t, resp.object)
		require.Contains(t, body, "README.md")
		require.NotContains(t, body, developOnlyPath)
		require.NotContains(t, body, developBlobHash)

		resp = h.get(t, ctx, fileURL("README.md", ref))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), publishedReadme)
		require.NotContains(t, refAuthzBody(t, resp.object), unpublishedReadme)

		resp = h.get(t, ctx, fileURL("dash.json", ref))
		require.NoError(t, resp.err)
		require.Contains(t, refAuthzBody(t, resp.object), publishedDashTitle)
		require.NotContains(t, refAuthzBody(t, resp.object), unpublishedDashTitle)
	}
}

func assertOtherRefHidden(t *testing.T, h *refAuthzHarness, ctx context.Context, ref string) {
	t.Helper()
	t.Run("list", func(t *testing.T) {
		requireHidden(t, h.get(t, ctx, fileURL("", ref)), developOnlyPath, developBlobHash, "commit-only.md", unpublishedReadme, commitOnlyReadme)
	})
	t.Run("readme", func(t *testing.T) {
		requireHidden(t, h.get(t, ctx, fileURL("README.md", ref)), unpublishedReadme, commitOnlyReadme)
	})
	t.Run("dashboard json", func(t *testing.T) {
		requireHidden(t, h.get(t, ctx, fileURL("dash.json", ref)), unpublishedDashTitle)
	})
	t.Run("dashboard yaml", func(t *testing.T) {
		requireHidden(t, h.get(t, ctx, fileURL("dash.yaml", ref)), unpublishedYAMLTitle)
	})
}

func assertNestedRefHidden(t *testing.T, h *refAuthzHarness, ctx context.Context, ref string) {
	t.Helper()
	t.Run("readme", func(t *testing.T) {
		requireHidden(t, h.get(t, ctx, fileURL("team/README.md", ref)), unpublishedNested)
	})
	t.Run("dashboard", func(t *testing.T) {
		requireHidden(t, h.get(t, ctx, fileURL("team/dash.json", ref)), unpublishedDashTitle)
	})
}

func requireHidden(t *testing.T, resp *fakeResponder, markers ...string) {
	t.Helper()
	body := ""
	if resp.object != nil {
		body = refAuthzBody(t, resp.object)
	}
	for _, marker := range markers {
		require.NotContains(t, body, marker)
	}
}

func fileURL(path, ref string) string {
	u := "/" + refAuthzRepoName + "/files"
	if path != "" {
		u += "/" + path
	}
	if ref != "" {
		u += "?ref=" + ref
	}
	return u
}

func refAuthzBody(t *testing.T, obj runtime.Object) string {
	t.Helper()
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	return string(raw)
}

func refAuthzContext(role identity.RoleType) context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "user-7",
		OrgID:     1,
		OrgRole:   role,
		Namespace: "default",
		Login:     "viewer",
	})
}

type refAuthzHarness struct {
	connector *filesConnector
}

func newStrictRefAccess(g refGrants) auth.AccessChecker {
	return strictRefAccess{grants: g}
}

func newRefAuthzHarness(t *testing.T, repo repository.ReaderWriter, access auth.AccessChecker) *refAuthzHarness {
	t.Helper()
	clients := &refAuthzClients{}
	connector := NewFilesConnector(
		&fakeRepoGetter{repo: repo},
		resources.NewParserFactory(clients, true),
		clients,
		access,
		true,
		0,
	)
	return &refAuthzHarness{connector: connector}
}

func (h *refAuthzHarness) get(t *testing.T, ctx context.Context, rawURL string) *fakeResponder {
	t.Helper()
	responder := &fakeResponder{}
	handler, err := h.connector.Connect(ctx, refAuthzRepoName, nil, responder)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return responder
}

// refGrants is the caller's provisioning and folder read grants.
// Branch reads of a non-default ref require jobs:create or repositories:write,
// which is the refs subresource gate. Commit hashes require repositories:write,
// which is the history subresource gate.
type refGrants struct {
	repoRead    bool
	repoWrite   bool
	jobsCreate  bool
	readFolders map[string]bool
}

func viewerRefGrants() refGrants {
	return refGrants{
		repoRead: true,
		readFolders: map[string]bool{
			refAuthzRepoName:   true,
			publishedFolderUID: true,
		},
	}
}

func editorRefGrants() refGrants {
	g := viewerRefGrants()
	g.jobsCreate = true
	return g
}

func adminRefGrants() refGrants {
	g := editorRefGrants()
	g.repoWrite = true
	return g
}

func grantsAllow(g refGrants, req authlib.CheckRequest, folder string) bool {
	switch {
	case req.Group == provisioning.GROUP && req.Resource == provisioning.RepositoryResourceInfo.GetName():
		switch req.Verb {
		case utils.VerbGet, utils.VerbList, utils.VerbWatch:
			return g.repoRead
		case utils.VerbUpdate, utils.VerbPatch:
			return g.repoWrite
		default:
			return false
		}
	case req.Group == provisioning.GROUP && req.Resource == provisioning.JobResourceInfo.GetName():
		return req.Verb == utils.VerbCreate && g.jobsCreate
	case req.Group == resources.FolderResource.Group && req.Resource == resources.FolderResource.Resource && isReadVerb(req.Verb):
		return g.readFolders[folder] || g.readFolders[req.Name]
	case req.Group == resources.DashboardResource.Group && req.Resource == resources.DashboardResource.Resource && isReadVerb(req.Verb):
		return g.readFolders[folder]
	default:
		return false
	}
}

func isReadVerb(verb string) bool {
	switch verb {
	case utils.VerbGet, utils.VerbList, utils.VerbWatch:
		return true
	default:
		return false
	}
}

// strictRefAccess enforces grants directly. It is the access checker the files
// connector calls, so a later check of a different folder or a history-only
// verb is decided by the same grants.
type strictRefAccess struct {
	grants refGrants
}

func (s strictRefAccess) Check(_ context.Context, req authlib.CheckRequest, folder string) error {
	if grantsAllow(s.grants, req, folder) {
		return nil
	}
	return apierrors.NewForbidden(
		schema.GroupResource{Group: req.Group, Resource: req.Resource},
		req.Name,
		fmt.Errorf("permission denied"),
	)
}

func (s strictRefAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker { return s }

// sessionFilesAccess is the production files-subresource checker: read verbs fall
// back to Viewer and write verbs fall back to Editor.
func sessionFilesAccess(g refGrants) auth.AccessChecker {
	base := auth.NewSessionAccessChecker(grantInner{grants: g})
	return auth.NewVerbAwareAccessChecker(
		base.WithFallbackRole(identity.RoleViewer),
		base.WithFallbackRole(identity.RoleEditor),
	)
}

type grantInner struct {
	grants refGrants
}

func (g grantInner) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: grantsAllow(g.grants, req, folder)}, nil
}

// refAuthzRepo is a git-shaped reader. Empty ref and the configured branch name
// address the synced branch. A hex hash addresses that commit. Any other ref is
// refs/heads/<name>, matching gitRepository.resolveRefToHash.
type refAuthzRepo struct {
	t      *testing.T
	cfg    *provisioning.Repository
	files  map[string]map[string][]byte
	hashes map[string]map[string]string
}

func newRefAuthzRepo(t *testing.T, repoType provisioning.RepositoryType) *refAuthzRepo {
	t.Helper()
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: refAuthzRepoName, Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  repoType,
			Sync:  provisioning.SyncOptions{Enabled: true, Target: provisioning.SyncTargetTypeFolder},
		},
	}
	switch repoType {
	case provisioning.GitHubRepositoryType:
		cfg.Spec.GitHub = &provisioning.GitHubRepositoryConfig{URL: "https://github.com/example/repo", Branch: refAuthzBranch}
	default:
		cfg.Spec.Git = &provisioning.GitRepositoryConfig{URL: "https://git.example.test/org/repo.git", Branch: refAuthzBranch}
	}

	repo := &refAuthzRepo{
		t:      t,
		cfg:    cfg,
		files:  map[string]map[string][]byte{},
		hashes: map[string]map[string]string{},
	}
	commitKey := canonicalRef(refAuthzBranch, refAuthzCommit)
	developKey := canonicalRef(refAuthzBranch, refAuthzDevelop)

	repo.put(refAuthzBranch, "README.md", publishedReadme, "main-readme-hash")
	repo.put(refAuthzBranch, "dash.json", dashboardJSON("dash-uid", publishedDashTitle), "main-dash-hash")
	repo.put(refAuthzBranch, "dash.yaml", dashboardYAML("dash-yaml", publishedDashTitle), "main-yaml-hash")
	repo.put(refAuthzBranch, "team/_folder.json", folderManifest(publishedFolderUID, "Team"), "main-folder-hash")
	repo.put(refAuthzBranch, "team/README.md", publishedNested, "main-nested-hash")
	repo.put(refAuthzBranch, "team/dash.json", dashboardJSON("team-dash", publishedDashTitle), "main-team-dash-hash")

	repo.put(developKey, "README.md", unpublishedReadme, "develop-readme-hash")
	repo.put(developKey, "dash.json", dashboardJSON("dash-uid", unpublishedDashTitle), "develop-dash-hash")
	repo.put(developKey, "dash.yaml", dashboardYAML("dash-yaml", unpublishedYAMLTitle), "develop-yaml-hash")
	repo.put(developKey, "team/_folder.json", folderManifest(secretFolderUID, "Secret Team"), "develop-folder-hash")
	repo.put(developKey, "team/README.md", unpublishedNested, "develop-nested-hash")
	repo.put(developKey, "team/dash.json", dashboardJSON("team-dash", unpublishedDashTitle), developBlobHash)
	repo.put(developKey, developOnlyPath, developOnlyBody, developBlobHash)

	repo.put(commitKey, "README.md", commitOnlyReadme, "commit-readme-hash")
	repo.put(commitKey, "dash.json", dashboardJSON("dash-uid", unpublishedDashTitle), "commit-dash-hash")
	repo.put(commitKey, "dash.yaml", dashboardYAML("dash-yaml", unpublishedYAMLTitle), "commit-yaml-hash")
	repo.put(commitKey, "commit-only.md", commitOnlyReadme, "commit-only-hash")
	return repo
}

func (r *refAuthzRepo) put(ref, path, body, blobHash string) {
	if r.files[ref] == nil {
		r.files[ref] = map[string][]byte{}
		r.hashes[ref] = map[string]string{}
	}
	r.files[ref][path] = []byte(body)
	r.hashes[ref][path] = blobHash
}

func canonicalRef(branch, ref string) string {
	if ref == "" || ref == branch {
		return branch
	}
	parsed, err := hash.FromHex(ref)
	if err == nil && parsed != hash.Zero {
		return parsed.String()
	}
	return "refs/heads/" + ref
}

func (r *refAuthzRepo) Config() *provisioning.Repository { return r.cfg }

func (r *refAuthzRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{Success: true, Code: http.StatusOK}, nil
}

func (r *refAuthzRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	key := canonicalRef(r.cfg.Branch(), ref)
	body, ok := r.files[key][path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: append([]byte(nil), body...), Hash: r.hashes[key][path]}, nil
}

func (r *refAuthzRepo) ReadTree(_ context.Context, ref string) ([]repository.FileTreeEntry, error) {
	key := canonicalRef(r.cfg.Branch(), ref)
	entries := make([]repository.FileTreeEntry, 0, len(r.files[key]))
	for path, body := range r.files[key] {
		entries = append(entries, repository.FileTreeEntry{
			Path: path,
			Size: int64(len(body)),
			Hash: r.hashes[key][path],
			Blob: true,
		})
	}
	return entries, nil
}

func (r *refAuthzRepo) Create(context.Context, string, string, []byte, string) error {
	r.t.Fatalf("file read wrote a repository path")
	return nil
}

func (r *refAuthzRepo) Update(context.Context, string, string, []byte, string) error {
	r.t.Fatalf("file read updated a repository path")
	return nil
}

func (r *refAuthzRepo) Write(context.Context, string, string, []byte, string) error {
	r.t.Fatalf("file read wrote a repository path")
	return nil
}

func (r *refAuthzRepo) Delete(context.Context, string, string, string) error {
	r.t.Fatalf("file read deleted a repository path")
	return nil
}

func (r *refAuthzRepo) Move(context.Context, string, string, string, string) error {
	r.t.Fatalf("file read moved a repository path")
	return nil
}

func dashboardJSON(name, title string) string {
	return fmt.Sprintf(`{"apiVersion":"dashboard.grafana.app/v1","kind":"Dashboard","metadata":{"name":"%s"},"spec":{"title":"%s"}}`, name, title)
}

func dashboardYAML(name, title string) string {
	return fmt.Sprintf("apiVersion: dashboard.grafana.app/v1\nkind: Dashboard\nmetadata:\n  name: %s\nspec:\n  title: %s\n", name, title)
}

func folderManifest(uid, title string) string {
	return fmt.Sprintf(`{"kind":"Folder","apiVersion":"folder.grafana.app/v1beta1","metadata":{"name":"%s"},"spec":{"title":"%s"}}`, uid, title)
}

// refAuthzClients satisfies the parser and dual-writer client factory. Dry-run
// creates echo the parsed object so an authorized read returns the file body.
type refAuthzClients struct{}

func (refAuthzClients) Clients(context.Context, string) (resources.ResourceClients, error) {
	return refAuthzClients{}, nil
}

func (refAuthzClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	gvr := schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: strings.ToLower(gvk.Kind) + "s"}
	if gvk.Kind == "Dashboard" {
		gvr = resources.DashboardResource
	}
	if gvk.Kind == "Folder" {
		gvr = resources.FolderResource
	}
	return refAuthzResource{}, gvr, nil
}

func (refAuthzClients) ForResource(_ context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return refAuthzResource{}, schema.GroupVersionKind{Group: gvr.Group, Version: gvr.Version, Kind: gvr.Resource}, nil
}

func (refAuthzClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return refAuthzResource{}, resources.FolderKind, nil
}

func (refAuthzClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return refAuthzResource{}, nil
}

func (refAuthzClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

type refAuthzResource struct{}

func (refAuthzResource) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj, nil
}

func (refAuthzResource) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj, nil
}

func (refAuthzResource) UpdateStatus(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return obj, nil
}

func (refAuthzResource) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return nil
}

func (refAuthzResource) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return nil
}

func (refAuthzResource) Get(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "objects"}, "")
}

func (refAuthzResource) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (refAuthzResource) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return watch.NewFake(), nil
}

func (refAuthzResource) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return &unstructured.Unstructured{}, nil
}

func (refAuthzResource) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return &unstructured.Unstructured{}, nil
}

func (refAuthzResource) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return &unstructured.Unstructured{}, nil
}
