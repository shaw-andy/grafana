package provisioning

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/dynamic"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
)

const (
	savedFolderRepoName   = "git-sync"
	savedFolderVictimName = "victim-dash"
	savedFolderNamespace  = "default"
	savedFolderAttacker   = "attacker"
)

// TestGitSyncFilesSubresourceAllowsSignedInCaller locks the route gate the file
// write passes through: any signed-in caller is admitted, and the per-dashboard
// folder check happens later inside the files connector.
func TestGitSyncFilesSubresourceAllowsSignedInCaller(t *testing.T) {
	ctx := identity.WithRequester(context.Background(), savedFolderCaller())
	decision, _, err := (&APIBuilder{}).GetAuthorizer().Authorize(ctx, authorizer.AttributesRecord{
		Verb:        "create",
		Resource:    provisioning.RepositoryResourceInfo.GetName(),
		Subresource: "files",
		Name:        savedFolderRepoName,
		Namespace:   savedFolderNamespace,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
}

// TestGitSyncFileWritesKeepTheSavedFolder verifies that a caller who can edit
// one folder of a synced repository cannot create, update, delete, or move a
// file onto a dashboard that the same repository stores in a folder they
// cannot edit. skipDryRun skips schema admission only. The saved dashboard is
// left untouched, and the repository is not modified, when the check fails.
func TestGitSyncFileWritesKeepTheSavedFolder(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		dest       string
		orig       string
		skipDryRun bool
		// seed is the repository path that already contains the victim file.
		// Empty means the caller is creating that path.
		seed string
		body string
	}{
		{
			name:       "create with skipDryRun",
			method:     http.MethodPost,
			dest:       "editable/victim.json",
			skipDryRun: true,
			body:       savedFolderDashboardFile("hijacked"),
		},
		{
			name:       "update with skipDryRun",
			method:     http.MethodPut,
			dest:       "editable/victim.json",
			skipDryRun: true,
			seed:       "editable/victim.json",
			body:       savedFolderDashboardFile("hijacked"),
		},
		{
			name:       "delete",
			method:     http.MethodDelete,
			dest:       "editable/victim.json",
			skipDryRun: false,
			seed:       "editable/victim.json",
		},
		{
			name:       "delete with skipDryRun",
			method:     http.MethodDelete,
			dest:       "editable/victim.json",
			skipDryRun: true,
			seed:       "editable/victim.json",
		},
		{
			name:       "move with skipDryRun",
			method:     http.MethodPost,
			dest:       "editable/moved.json",
			orig:       "editable/victim.json",
			skipDryRun: true,
			seed:       "editable/victim.json",
			body:       savedFolderDashboardFile("hijacked"),
		},
		{
			name:       "move that renames the dashboard",
			method:     http.MethodPost,
			dest:       "editable/moved.json",
			orig:       "editable/victim.json",
			skipDryRun: false,
			seed:       "editable/victim.json",
			body:       savedFolderDashboardFileNamed("brand-new", "hijacked"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newSavedFolderHarness(t, true, false)
			if tc.seed != "" {
				h.repo.files[tc.seed] = []byte(savedFolderDashboardFile("secret"))
			}
			h.do(t, tc.method, tc.dest, tc.orig, tc.skipDryRun, tc.body)
			h.requireRefused(t)
		})
	}

	t.Run("dry run still refuses a create into another folder", func(t *testing.T) {
		h := newSavedFolderHarness(t, true, false)
		h.do(t, http.MethodPost, "editable/victim.json", "", false, savedFolderDashboardFile("hijacked"))
		h.requireRefused(t)
	})
}

// TestGitSyncFileWriteBindsTheCheckedDashboard refuses a write when the
// dashboard looked up for the folder check is not the dashboard written
// afterwards. A second lookup must not be allowed to retarget the mutation
// at a folder the caller cannot edit, and a refusal must not leave a file
// behind.
func TestGitSyncFileWriteBindsTheCheckedDashboard(t *testing.T) {
	// The saved dashboard starts in the folder the caller can edit. The second
	// read of that name observes a folder the caller cannot edit. The write may
	// succeed only for the version that was authorized.
	h := newSavedFolderHarness(t, false, true)
	h.repo.files["editable/victim.json"] = []byte(savedFolderDashboardFile("secret"))
	h.do(t, http.MethodPut, "editable/victim.json", "", true, savedFolderDashboardFile("hijacked"))

	if h.responder.err != nil {
		require.Empty(t, h.repo.writes, "repository mutation landed before the request was refused")
		require.Empty(t, h.dash.applied, "grafana mutation landed before the request was refused")
		return
	}

	require.NotEmpty(t, h.dash.applied)
	for _, applied := range h.dash.applied {
		require.Equal(t, h.editableID, applied.prevFolder, "write applied to a folder that was not the one authorized for this resource version")
		require.Equal(t, "1", applied.prevRV, "write applied to a later lookup of the same name")
	}
}

type savedFolderHarness struct {
	repo         *savedFolderRepo
	dash         *savedFolderDashboards
	responder    *savedFolderResponder
	connector    *filesConnector
	ctx          context.Context
	editableID   string
	restrictedID string
}

func newSavedFolderHarness(t *testing.T, savedInRestricted, divergeOnSecondGet bool) *savedFolderHarness {
	t.Helper()

	editable := resources.ParseFolder("editable/", savedFolderRepoName)
	restricted := resources.ParseFolder("restricted/", savedFolderRepoName)
	diverged := "diverged-folder"
	initialFolder := editable.ID
	if savedInRestricted {
		initialFolder = restricted.ID
	}

	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: savedFolderRepoName, Namespace: savedFolderNamespace},
		Spec: provisioning.RepositorySpec{
			Title:     "Git Sync",
			Type:      provisioning.GitRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Sync:      provisioning.SyncOptions{Enabled: true},
			Git:       &provisioning.GitRepositoryConfig{Branch: "main"},
		},
	}
	repo := &savedFolderRepo{cfg: cfg, files: map[string][]byte{}}
	dash := newSavedFolderDashboards(initialFolder, diverged, divergeOnSecondGet)
	folders := &savedFolderFolders{editableID: editable.ID, repoName: savedFolderRepoName}

	perms := make([]accesscontrol.Permission, 0, 3)
	for _, action := range []string{"dashboards:create", "dashboards:write", "dashboards:delete"} {
		perms = append(perms, accesscontrol.Permission{
			Action:     action,
			Scope:      "folders:uid:" + editable.ID,
			Kind:       "folders",
			Attribute:  "uid",
			Identifier: editable.ID,
		})
	}
	authzSvc := rbac.NewTestService(savedFolderAttacker, perms, []store.Folder{
		{UID: editable.ID},
		{UID: restricted.ID},
		{UID: diverged},
	})
	channel := &inprocgrpc.Channel{}
	// Same service credential the in-process authz server installs before
	// rbac.Service.Check reads the namespace. The caller's own identity is the
	// subject on the request, not this credential.
	authenticate := func(ctx context.Context) (context.Context, error) {
		ctx = types.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "*",
				Permissions: []string{"authz.grafana.app/userpermissions:get"},
			},
		}))
		return ctx, nil
	}
	authInterceptor := grpcAuth.UnaryServerInterceptor(authenticate)
	channel.WithServerUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return authInterceptor(ctx, req, info, handler)
	})
	authzv1.RegisterAuthzServiceServer(channel, authzSvc)
	accessClient := authzlib.NewClient(channel)

	// Session users have no access token. The authn hook stamps the service's
	// delegated permissions so the authz client will consult user RBAC.
	caller := savedFolderCaller()
	caller.AccessTokenClaims = identity.ServiceIdentityClaims
	session := auth.NewSessionAccessChecker(accessClient)
	filesAccess := auth.NewVerbAwareAccessChecker(
		session.WithFallbackRole(identity.RoleViewer),
		session.WithFallbackRole(identity.RoleEditor),
	)

	clients := &savedFolderClients{dash: dash, folders: folders}
	connector := NewFilesConnector(
		&savedFolderGetter{repo: repo},
		resources.NewParserFactory(clients, false),
		clients,
		filesAccess,
		false,
		0,
	)

	return &savedFolderHarness{
		repo:         repo,
		dash:         dash,
		responder:    &savedFolderResponder{},
		connector:    connector,
		ctx:          identity.WithRequester(context.Background(), caller),
		editableID:   editable.ID,
		restrictedID: restricted.ID,
	}
}

func (h *savedFolderHarness) do(t *testing.T, method, dest, orig string, skipDryRun bool, body string) {
	t.Helper()
	h.responder.err = nil
	h.responder.object = nil
	target := "/" + savedFolderRepoName + "/files/" + dest + "?message=edit"
	if skipDryRun {
		target += "&skipDryRun=true"
	}
	if orig != "" {
		target += "&originalPath=" + orig
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	handler, err := h.connector.Connect(h.ctx, savedFolderRepoName, nil, h.responder)
	require.NoError(t, err)
	handler.ServeHTTP(httptest.NewRecorder(), req)
}

func (h *savedFolderHarness) requireRefused(t *testing.T) {
	t.Helper()
	got := h.dash.current(savedFolderVictimName)
	require.NotNil(t, got, "saved dashboard was deleted")
	require.Equal(t, h.restrictedID, folderOf(got), "saved dashboard folder changed")
	require.Equal(t, "secret", titleOf(got), "saved dashboard content changed")
	require.Equal(t, "1", got.GetResourceVersion())
	require.Empty(t, h.repo.writes, "repository mutation landed before the request was refused")
	require.Empty(t, h.dash.applied, "grafana mutation landed before the request was refused")
	require.Error(t, h.responder.err, "write was admitted")
}

func savedFolderCaller() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    1,
		UserUID:   savedFolderAttacker,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: savedFolderNamespace,
	}
}

func savedFolderDashboardFile(title string) string {
	return savedFolderDashboardFileNamed(savedFolderVictimName, title)
}

func savedFolderDashboardFileNamed(name, title string) string {
	payload := map[string]any{
		"apiVersion": "dashboard.grafana.app/v1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":      name,
			"namespace": savedFolderNamespace,
		},
		"spec": map[string]any{"title": title},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

type savedFolderResponder struct {
	object runtime.Object
	err    error
}

func (r *savedFolderResponder) Object(_ int, obj runtime.Object) { r.object = obj }
func (r *savedFolderResponder) Error(err error)                  { r.err = err }

type savedFolderGetter struct{ repo repository.Repository }

func (g *savedFolderGetter) GetRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}
func (g *savedFolderGetter) GetHealthyRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

type savedFolderRepo struct {
	cfg    *provisioning.Repository
	mu     sync.Mutex
	files  map[string][]byte
	writes []string
}

func (r *savedFolderRepo) Config() *provisioning.Repository { return r.cfg }
func (r *savedFolderRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{}, nil
}
func (r *savedFolderRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.files[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	copied := append([]byte(nil), data...)
	return &repository.FileInfo{Path: path, Ref: ref, Data: copied, Hash: "hash"}, nil
}
func (r *savedFolderRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}
func (r *savedFolderRepo) Create(_ context.Context, path, ref string, data []byte, message string) error {
	return r.write("create", path, data)
}
func (r *savedFolderRepo) Update(_ context.Context, path, ref string, data []byte, message string) error {
	return r.write("update", path, data)
}
func (r *savedFolderRepo) Write(_ context.Context, path, ref string, data []byte, message string) error {
	return r.write("write", path, data)
}
func (r *savedFolderRepo) write(op, path string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, op+" "+path)
	r.files[path] = append([]byte(nil), data...)
	return nil
}
func (r *savedFolderRepo) Delete(_ context.Context, path, ref, message string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, "delete "+path)
	delete(r.files, path)
	return nil
}
func (r *savedFolderRepo) Move(_ context.Context, oldPath, newPath, ref, message string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, "move "+oldPath+" "+newPath)
	data, ok := r.files[oldPath]
	if !ok {
		return repository.ErrFileNotFound
	}
	delete(r.files, oldPath)
	r.files[newPath] = data
	return nil
}

type savedFolderMutation struct {
	prevFolder string
	prevRV     string
}

type savedFolderDashboards struct {
	dynamic.ResourceInterface
	mu              sync.Mutex
	objs            map[string]*unstructured.Unstructured
	gets            map[string]int
	divergeOnSecond bool
	divergedFolder  string
	applied         []savedFolderMutation
}

func newSavedFolderDashboards(folderID, divergedFolder string, divergeOnSecond bool) *savedFolderDashboards {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "dashboard.grafana.app/v1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":            savedFolderVictimName,
			"namespace":       savedFolderNamespace,
			"resourceVersion": "1",
		},
		"spec": map[string]any{"title": "secret"},
	}}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		panic(err)
	}
	meta.SetFolder(folderID)
	meta.SetManagerProperties(utils.ManagerProperties{
		Kind:     utils.ManagerKindRepo,
		Identity: savedFolderRepoName,
	})
	return &savedFolderDashboards{
		objs:            map[string]*unstructured.Unstructured{savedFolderVictimName: obj},
		gets:            map[string]int{},
		divergeOnSecond: divergeOnSecond,
		divergedFolder:  divergedFolder,
	}
}

func (d *savedFolderDashboards) current(name string) *unstructured.Unstructured {
	d.mu.Lock()
	defer d.mu.Unlock()
	obj := d.objs[name]
	if obj == nil {
		return nil
	}
	return obj.DeepCopy()
}

func (d *savedFolderDashboards) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gets[name]++
	if d.divergeOnSecond && d.gets[name] == 2 {
		if cur := d.objs[name]; cur != nil {
			next := cur.DeepCopy()
			meta, err := utils.MetaAccessor(next)
			if err != nil {
				return nil, err
			}
			meta.SetFolder(d.divergedFolder)
			next.SetResourceVersion("2")
			if err := unstructured.SetNestedField(next.Object, "diverged", "spec", "title"); err != nil {
				return nil, err
			}
			d.objs[name] = next
		}
	}
	obj := d.objs[name]
	if obj == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    resources.DashboardResource.Group,
			Resource: resources.DashboardResource.Resource,
		}, name)
	}
	return obj.DeepCopy(), nil
}

func (d *savedFolderDashboards) Create(_ context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) > 0 {
		return obj.DeepCopy(), nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applied = append(d.applied, savedFolderMutation{prevFolder: "", prevRV: ""})
	d.objs[obj.GetName()] = obj.DeepCopy()
	return obj.DeepCopy(), nil
}

func (d *savedFolderDashboards) Update(_ context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) > 0 {
		return obj.DeepCopy(), nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cur := d.objs[obj.GetName()]
	if cur == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    resources.DashboardResource.Group,
			Resource: resources.DashboardResource.Resource,
		}, obj.GetName())
	}
	if obj.GetResourceVersion() != cur.GetResourceVersion() {
		return nil, apierrors.NewConflict(schema.GroupResource{
			Group:    resources.DashboardResource.Group,
			Resource: resources.DashboardResource.Resource,
		}, obj.GetName(), nil)
	}
	d.applied = append(d.applied, savedFolderMutation{
		prevFolder: folderOf(cur),
		prevRV:     cur.GetResourceVersion(),
	})
	stored := obj.DeepCopy()
	d.objs[obj.GetName()] = stored
	return stored.DeepCopy(), nil
}

func (d *savedFolderDashboards) Delete(_ context.Context, name string, opts metav1.DeleteOptions, _ ...string) error {
	if len(opts.DryRun) > 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cur := d.objs[name]
	if cur == nil {
		return apierrors.NewNotFound(schema.GroupResource{
			Group:    resources.DashboardResource.Group,
			Resource: resources.DashboardResource.Resource,
		}, name)
	}
	d.applied = append(d.applied, savedFolderMutation{
		prevFolder: folderOf(cur),
		prevRV:     cur.GetResourceVersion(),
	})
	delete(d.objs, name)
	return nil
}

type savedFolderFolders struct {
	dynamic.ResourceInterface
	editableID string
	repoName   string
}

func (f *savedFolderFolders) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if name != f.editableID {
		return nil, apierrors.NewNotFound(schema.GroupResource{
			Group:    resources.FolderResource.Group,
			Resource: resources.FolderResource.Resource,
		}, name)
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": resources.FolderKind.GroupVersion().String(),
		"kind":       resources.FolderKind.Kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": savedFolderNamespace,
		},
		"spec": map[string]any{"title": "editable"},
	}}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, err
	}
	meta.SetManagerProperties(utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: f.repoName})
	meta.SetSourceProperties(utils.SourceProperties{Path: "editable"})
	return obj, nil
}

func (f *savedFolderFolders) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj, nil
}

func (f *savedFolderFolders) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj, nil
}

type savedFolderClients struct {
	dash    dynamic.ResourceInterface
	folders dynamic.ResourceInterface
}

func (c *savedFolderClients) Clients(context.Context, string) (resources.ResourceClients, error) {
	return c, nil
}
func (c *savedFolderClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	switch gvk.GroupKind() {
	case resources.DashboardKind.GroupKind():
		return c.dash, resources.DashboardResource, nil
	case resources.FolderKind.GroupKind():
		return c.folders, resources.FolderResource, nil
	default:
		return nil, schema.GroupVersionResource{}, apierrors.NewBadRequest("unsupported kind")
	}
}
func (c *savedFolderClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return nil, schema.GroupVersionKind{}, apierrors.NewBadRequest("unsupported resource")
}
func (c *savedFolderClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.folders, resources.FolderKind, nil
}
func (c *savedFolderClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return nil, apierrors.NewBadRequest("no user client")
}
func (c *savedFolderClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

func folderOf(obj *unstructured.Unstructured) string {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return ""
	}
	return meta.GetFolder()
}

func titleOf(obj *unstructured.Unstructured) string {
	title, _, _ := unstructured.NestedString(obj.Object, "spec", "title")
	return title
}
