package provisioning

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
)

// These tests are the spec for a missing ownership check on Git Sync file moves.
// They are expected to fail while the vulnerability is present.
//
// A signed-in user who can edit one folder of a repository with the write workflow
// and sync enabled can name a file after a dashboard they cannot delete. With
// skipDryRun the file is committed before CheckResourceOwnership runs. A following
// move then deletes the previous name through the dynamic client as the provisioning
// identity and never calls CheckResourceOwnership (dualwriter.go moveFile).

const (
	ownershipRepoName   = "git-sync"
	ownershipRepoBranch = "main"
	ownershipNamespace  = "default"
	restrictedFolder    = "restricted-folder"
)

func TestFileSaveSkipDryRunDoesNotKeepUnownedName(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		h := newOwnershipHarness(t)
		victim := h.storeDashboard(t, ownershipDashboard{
			name: "victim-uid", uid: "victim-uid", folder: restrictedFolder,
		})

		rsp := h.do(t, http.MethodPost, "editable/plant.json", url.Values{"skipDryRun": []string{"true"}}, dashboardFile("victim-uid", "Planted"))

		require.Error(t, rsp.err, "saving a file under a dashboard the caller does not own must be refused")
		h.requireNoFile(t, "editable/plant.json")
		h.requireSameDashboard(t, victim)
	})

	t.Run("update", func(t *testing.T) {
		h := newOwnershipHarness(t)
		victim := h.storeDashboard(t, ownershipDashboard{
			name: "victim-uid", uid: "victim-uid", folder: restrictedFolder,
		})
		original := dashboardFile("owned-dash", "Owned")
		h.repo.writeFile("editable/owned.json", original)

		rsp := h.do(t, http.MethodPut, "editable/owned.json", url.Values{"skipDryRun": []string{"true"}}, dashboardFile("victim-uid", "Planted"))

		require.Error(t, rsp.err, "renaming a file onto a dashboard the caller does not own must be refused")
		require.Equal(t, string(original), string(h.repo.files["editable/owned.json"]), "refusing the save must leave the previous file bytes in place")
		h.requireSameDashboard(t, victim)
	})
}

func TestFileMoveDoesNotDeleteDashboardTheCallerDoesNotOwn(t *testing.T) {
	cases := []struct {
		name    string
		victim  ownershipDashboard
		plantAs string
	}{
		{
			name: "unmanaged dashboard outside the folder the caller can edit",
			victim: ownershipDashboard{
				name: "victim-uid", uid: "victim-object", folder: restrictedFolder,
			},
			plantAs: "victim-uid",
		},
		{
			name: "dashboard owned by another manager inside the folder the caller can edit",
			victim: ownershipDashboard{
				name: "foreign-uid", uid: "foreign-object", folder: "", // filled with the editable folder
				manager: &utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: "other-repo"},
			},
			plantAs: "foreign-uid",
		},
		{
			name: "dashboard owned by this repository but outside the folder the caller can edit",
			victim: ownershipDashboard{
				name: "elsewhere-uid", uid: "elsewhere-object", folder: restrictedFolder,
				manager: &utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: ownershipRepoName},
			},
			plantAs: "elsewhere-uid",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newOwnershipHarness(t)
			if tc.victim.folder == "" {
				tc.victim.folder = h.editableFolder
			}
			victim := h.storeDashboard(t, tc.victim)
			planted := dashboardFile(tc.plantAs, "Planted")
			h.repo.writeFile("editable/plant.json", planted)

			q := url.Values{}
			q.Set("skipDryRun", "true")
			q.Set("originalPath", "editable/plant.json")
			rsp := h.do(t, http.MethodPost, "editable/renamed.json", q, dashboardFile("attacker-new-name", "Renamed"))

			h.requireSameDashboard(t, victim)
			require.Equal(t, string(planted), string(h.repo.files["editable/plant.json"]), "refusing the move must not leave the planted file renamed")
			_, moved := h.repo.files["editable/renamed.json"]
			require.False(t, moved, "refusing the move must not create the destination file")
			require.Error(t, rsp.err, "the move must be refused")
			h.assertDeletesWereAuthorized(t)
		})
	}
}

func TestFileMoveDeleteUsesTheObjectThatWasChecked(t *testing.T) {
	h := newOwnershipHarness(t)
	// The first lookup belongs to this repository and sits in the folder the
	// caller can edit, so an ownership check of that lookup succeeds. Before
	// the delete is applied the object at that name is replaced. A delete
	// that does not pin the checked UID or resourceVersion removes the
	// replacement.
	h.storeDashboard(t, ownershipDashboard{
		name: "shared-name", uid: "checked-object", resourceVersion: "1", folder: h.editableFolder,
		manager: &utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: ownershipRepoName},
	})
	replacement := newOwnershipObject(ownershipDashboard{
		name: "shared-name", uid: "replacement-victim", resourceVersion: "2", folder: restrictedFolder,
	})
	h.dash.armReplacement(replacement)
	h.repo.writeFile("editable/plant.json", dashboardFile("shared-name", "Checked"))

	q := url.Values{}
	q.Set("skipDryRun", "true")
	q.Set("originalPath", "editable/plant.json")
	_ = h.do(t, http.MethodPost, "editable/renamed.json", q, dashboardFile("attacker-new-name", "Renamed"))

	got := h.dash.get("shared-name")
	require.NotNil(t, got, "the dashboard that replaced the checked object must still exist")
	require.Equal(t, "replacement-victim", string(got.GetUID()))
	for _, del := range h.dash.deleted {
		require.NotEqual(t, "replacement-victim", string(del.GetUID()), "delete removed the object that was not checked")
	}
}

func TestFileMoveRenamesDashboardTheCallerOwns(t *testing.T) {
	h := newOwnershipHarness(t)
	h.storeDashboard(t, ownershipDashboard{
		name: "my-dash", uid: "my-dash-object", folder: h.editableFolder,
		manager: &utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: ownershipRepoName},
	})
	h.repo.writeFile("editable/mine.json", dashboardFile("my-dash", "Mine"))

	q := url.Values{}
	q.Set("originalPath", "editable/mine.json")
	rsp := h.do(t, http.MethodPost, "editable/mine-renamed.json", q, dashboardFile("my-dash-renamed", "Mine renamed"))

	require.NoError(t, rsp.err)
	_, oldFile := h.repo.files["editable/mine.json"]
	require.False(t, oldFile)
	require.Contains(t, string(h.repo.files["editable/mine-renamed.json"]), "my-dash-renamed")
	require.Nil(t, h.dash.get("my-dash"), "the previous dashboard this repository owns in the authorized folder is removed")
	require.NotNil(t, h.dash.get("my-dash-renamed"))
	h.assertDeletesWereAuthorized(t)
}

type ownershipDashboard struct {
	name            string
	uid             string
	resourceVersion string
	folder          string
	manager         *utils.ManagerProperties
}

func newOwnershipObject(spec ownershipDashboard) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": resources.DashboardKind.GroupVersion().String(),
		"kind":       resources.DashboardKind.Kind,
		"spec":       map[string]any{"title": spec.name},
	}}
	obj.SetName(spec.name)
	obj.SetNamespace(ownershipNamespace)
	obj.SetUID(types.UID(spec.uid))
	rv := spec.resourceVersion
	if rv == "" {
		rv = "1"
	}
	obj.SetResourceVersion(rv)
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		panic(err)
	}
	meta.SetFolder(spec.folder)
	if spec.manager != nil {
		meta.SetManagerProperties(*spec.manager)
	}
	return obj
}

func dashboardFile(name, title string) []byte {
	return []byte(fmt.Sprintf(`{
  "apiVersion": %q,
  "kind": "Dashboard",
  "metadata": {"name": %q},
  "spec": {"title": %q}
}`, resources.DashboardKind.GroupVersion().String(), name, title))
}

type ownershipHarness struct {
	t              *testing.T
	ctx            context.Context
	repo           *ownershipRepo
	dash           *ownershipDashClient
	access         *folderEditorAccess
	connector      *filesConnector
	editableFolder string
}

func newOwnershipHarness(t *testing.T) *ownershipHarness {
	t.Helper()
	repoObj := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: ownershipRepoName, Namespace: ownershipNamespace},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  provisioning.GitRepositoryType,
			Git:   &provisioning.GitRepositoryConfig{Branch: ownershipRepoBranch},
			Workflows: []provisioning.Workflow{
				provisioning.WriteWorkflow,
			},
			Sync: provisioning.SyncOptions{
				Enabled: true,
				Target:  provisioning.SyncTargetTypeFolder,
			},
		},
	}
	editable := resources.ParseFolder("editable", ownershipRepoName)
	repo := newOwnershipRepo(repoObj)
	dash := newOwnershipDashClient()
	folders := &ownershipFolderClient{id: editable.ID, repoName: ownershipRepoName}
	clients := ownershipClients{dash: dash, folder: folders}
	access := &folderEditorAccess{allowed: map[string]bool{editable.ID: true}}
	user := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "folder-editor",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: ownershipNamespace,
		Login:     "folder-editor",
	}

	h := &ownershipHarness{
		t:              t,
		ctx:            identity.WithRequester(context.Background(), user),
		repo:           repo,
		dash:           dash,
		access:         access,
		editableFolder: editable.ID,
		connector: NewFilesConnector(
			&fakeRepoGetter{repo: repo},
			resources.NewParserFactory(clients, false),
			clients,
			access,
			false,
			0,
		),
	}
	return h
}

func (h *ownershipHarness) storeDashboard(t *testing.T, spec ownershipDashboard) *unstructured.Unstructured {
	t.Helper()
	obj := newOwnershipObject(spec)
	h.dash.put(obj)
	return obj.DeepCopy()
}

func (h *ownershipHarness) requireSameDashboard(t *testing.T, want *unstructured.Unstructured) {
	t.Helper()
	got := h.dash.get(want.GetName())
	require.NotNil(t, got, "dashboard %s must still exist", want.GetName())
	require.Equal(t, string(want.GetUID()), string(got.GetUID()))
	require.Equal(t, want.GetResourceVersion(), got.GetResourceVersion())
	require.Equal(t, want.GetAnnotations(), got.GetAnnotations())
}

func (h *ownershipHarness) requireNoFile(t *testing.T, path string) {
	t.Helper()
	_, ok := h.repo.files[path]
	require.False(t, ok, "file %s must not be stored after the request is refused", path)
}

func (h *ownershipHarness) assertDeletesWereAuthorized(t *testing.T) {
	t.Helper()
	for _, obj := range h.dash.deleted {
		folder := obj.GetAnnotations()[utils.AnnoKeyFolder]
		require.Truef(t, h.access.allowedDelete(obj.GetName(), folder),
			"deleted %s (uid %s) in folder %s; authorization was not for that object", obj.GetName(), obj.GetUID(), folder)
		meta, err := utils.MetaAccessor(obj)
		require.NoError(t, err)
		mgr, owned := meta.GetManagerProperties()
		require.Truef(t, owned && mgr.Kind == utils.ManagerKindRepo && mgr.Identity == ownershipRepoName,
			"deleted %s which repository %s does not own", obj.GetName(), ownershipRepoName)
	}
}

func (h *ownershipHarness) do(t *testing.T, method, path string, query url.Values, body []byte) *fakeResponder {
	t.Helper()
	responder := &fakeResponder{}
	handler, err := h.connector.Connect(h.ctx, ownershipRepoName, nil, responder)
	require.NoError(t, err)
	target := "/" + ownershipRepoName + "/files/" + path
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return responder
}

// folderEditorAccess allows dashboard writes only when the folder argument is
// one this user was granted. That is the decision in
// pkg/services/authz/rbac/service.go checkPermissionWithMapping (a direct
// dashboards:uid:<name> grant is absent, so the check falls through) and
// checkInheritedPermissions (folders:uid:<ParentFolder> allows the action).
// The caller of Check chooses ParentFolder; this user has no other grant.
type folderEditorAccess struct {
	mu      sync.Mutex
	allowed map[string]bool
	checks  []authlib.CheckRequest
	folders []string
}

func (a *folderEditorAccess) Check(_ context.Context, req authlib.CheckRequest, folder string) error {
	a.mu.Lock()
	a.checks = append(a.checks, req)
	a.folders = append(a.folders, folder)
	a.mu.Unlock()
	if a.allowed[folder] {
		return nil
	}
	return apierrors.NewForbidden(
		schema.GroupResource{Group: req.Group, Resource: req.Resource},
		req.Name,
		fmt.Errorf("no access to folder %s", folder),
	)
}

func (a *folderEditorAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker {
	return a
}

func (a *folderEditorAccess) allowedDelete(name, folder string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, req := range a.checks {
		if req.Verb == utils.VerbDelete && req.Name == name && a.folders[i] == folder && a.allowed[folder] {
			return true
		}
	}
	return false
}

type ownershipClients struct {
	dash   dynamic.ResourceInterface
	folder dynamic.ResourceInterface
}

func (c ownershipClients) Clients(context.Context, string) (resources.ResourceClients, error) {
	return c, nil
}

func (c ownershipClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	if gvk.Kind == resources.FolderKind.Kind {
		return c.folder, resources.FolderResource, nil
	}
	return c.dash, resources.DashboardResource, nil
}

func (c ownershipClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.dash, resources.DashboardKind, nil
}

func (c ownershipClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.folder, resources.FolderKind, nil
}

func (c ownershipClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return c.dash, nil
}

func (c ownershipClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

type ownershipRepo struct {
	cfg   *provisioning.Repository
	mu    sync.Mutex
	files map[string][]byte
}

func newOwnershipRepo(cfg *provisioning.Repository) *ownershipRepo {
	return &ownershipRepo{cfg: cfg, files: map[string][]byte{}}
}

func (r *ownershipRepo) Config() *provisioning.Repository { return r.cfg }

func (r *ownershipRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{Success: true}, nil
}

func (r *ownershipRepo) writeFile(path string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.files[path] = append([]byte(nil), data...)
}

func (r *ownershipRepo) Read(_ context.Context, path, _ string) (*repository.FileInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.files[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Data: append([]byte(nil), data...), Ref: ownershipRepoBranch}, nil
}

func (r *ownershipRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}

func (r *ownershipRepo) Create(_ context.Context, path, _ string, data []byte, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.files[path]; ok {
		return repository.ErrFileAlreadyExists
	}
	r.files[path] = append([]byte(nil), data...)
	return nil
}

func (r *ownershipRepo) Update(_ context.Context, path, _ string, data []byte, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.files[path]; !ok {
		return repository.ErrFileNotFound
	}
	r.files[path] = append([]byte(nil), data...)
	return nil
}

func (r *ownershipRepo) Write(ctx context.Context, path, ref string, data []byte, message string) error {
	if _, err := r.Read(ctx, path, ref); err != nil {
		return r.Create(ctx, path, ref, data, message)
	}
	return r.Update(ctx, path, ref, data, message)
}

func (r *ownershipRepo) Delete(_ context.Context, path, _, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.files[path]; !ok {
		return repository.ErrFileNotFound
	}
	delete(r.files, path)
	return nil
}

func (r *ownershipRepo) Move(_ context.Context, oldPath, newPath, _, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.files[oldPath]
	if !ok {
		return repository.ErrFileNotFound
	}
	if _, exists := r.files[newPath]; exists {
		return repository.ErrFileAlreadyExists
	}
	delete(r.files, oldPath)
	r.files[newPath] = data
	return nil
}

// ownershipDashClient is the dashboard apiserver the provisioning dynamic client
// writes to. Delete applies the two gates that actually run on that call:
// classic file-provisioned dashboards are rejected (dashboard validateDelete),
// and repo-managed dashboards are rejected unless the caller is the provisioning
// identity (apistore enforceManagerProperties). Unmanaged dashboards are not
// rejected by either gate. A delete with no UID or resourceVersion precondition
// first applies a queued replacement, so a check of an earlier object does not
// cover the object that is removed.
type ownershipDashClient struct {
	mu          sync.Mutex
	items       map[string]*unstructured.Unstructured
	replacement *unstructured.Unstructured
	deleted     []*unstructured.Unstructured
}

func newOwnershipDashClient() *ownershipDashClient {
	return &ownershipDashClient{items: map[string]*unstructured.Unstructured{}}
}

func (c *ownershipDashClient) put(obj *unstructured.Unstructured) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[obj.GetName()] = obj.DeepCopy()
}

func (c *ownershipDashClient) get(name string) *unstructured.Unstructured {
	c.mu.Lock()
	defer c.mu.Unlock()
	obj := c.items[name]
	if obj == nil {
		return nil
	}
	return obj.DeepCopy()
}

func (c *ownershipDashClient) armReplacement(obj *unstructured.Unstructured) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replacement = obj.DeepCopy()
}

func (c *ownershipDashClient) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	obj := c.items[name]
	if obj == nil {
		return nil, apierrors.NewNotFound(resources.DashboardResource.GroupResource(), name)
	}
	return obj.DeepCopy(), nil
}

func (c *ownershipDashClient) Create(_ context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if isDryRun(opts.DryRun) {
		return obj.DeepCopy(), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[obj.GetName()]; ok {
		return nil, apierrors.NewAlreadyExists(resources.DashboardResource.GroupResource(), obj.GetName())
	}
	stored := obj.DeepCopy()
	if stored.GetUID() == "" {
		stored.SetUID(types.UID(stored.GetName()))
	}
	if stored.GetResourceVersion() == "" {
		stored.SetResourceVersion("1")
	}
	c.items[stored.GetName()] = stored
	return stored.DeepCopy(), nil
}

func (c *ownershipDashClient) Update(_ context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if isDryRun(opts.DryRun) {
		return obj.DeepCopy(), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[obj.GetName()]; !ok {
		return nil, apierrors.NewNotFound(resources.DashboardResource.GroupResource(), obj.GetName())
	}
	stored := obj.DeepCopy()
	c.items[stored.GetName()] = stored
	return stored.DeepCopy(), nil
}

func (c *ownershipDashClient) Delete(ctx context.Context, name string, opts metav1.DeleteOptions, _ ...string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// The object at this name can change after a check and before the delete.
	// An unconditional delete observes the new object. A UID or resourceVersion
	// precondition observes it too and conflicts when it is not the one checked.
	if !pinsCheckedObject(opts.Preconditions) && c.replacement != nil && c.replacement.GetName() == name {
		c.items[name] = c.replacement
		c.replacement = nil
	}
	obj := c.items[name]
	if obj == nil {
		return apierrors.NewNotFound(resources.DashboardResource.GroupResource(), name)
	}
	if err := preconditionMatches(name, obj, opts.Preconditions); err != nil {
		return err
	}
	if err := dashboardDeleteAllowed(ctx, obj); err != nil {
		return err
	}
	c.deleted = append(c.deleted, obj.DeepCopy())
	delete(c.items, name)
	return nil
}

func (c *ownershipDashClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *ownershipDashClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("not implemented")
}

func (c *ownershipDashClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (c *ownershipDashClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *ownershipDashClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *ownershipDashClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *ownershipDashClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func isDryRun(values []string) bool {
	for _, v := range values {
		if v == metav1.DryRunAll {
			return true
		}
	}
	return false
}

func pinsCheckedObject(p *metav1.Preconditions) bool {
	return p != nil && (p.UID != nil || p.ResourceVersion != nil)
}

func preconditionMatches(name string, obj *unstructured.Unstructured, p *metav1.Preconditions) error {
	if p == nil {
		return nil
	}
	if p.UID != nil && *p.UID != obj.GetUID() {
		return apierrors.NewConflict(resources.DashboardResource.GroupResource(), name, fmt.Errorf("uid precondition %s != %s", *p.UID, obj.GetUID()))
	}
	if p.ResourceVersion != nil && *p.ResourceVersion != obj.GetResourceVersion() {
		return apierrors.NewConflict(resources.DashboardResource.GroupResource(), name, fmt.Errorf("resourceVersion precondition %s != %s", *p.ResourceVersion, obj.GetResourceVersion()))
	}
	return nil
}

// dashboardDeleteAllowed reproduces the gates on the dashboard delete the
// provisioning client performs. Classic file provisioning is rejected in
// pkg/registry/apis/dashboard/register.go validateDelete. Repo ownership is
// enforced in pkg/storage/unified/apistore/managed.go enforceManagerProperties:
// an empty manager kind is allowed, and ManagerKindRepo is allowed for the
// provisioning service identity. Neither gate stops an unmanaged dashboard or
// a dashboard owned by another repository when the caller is that identity.
func dashboardDeleteAllowed(ctx context.Context, obj *unstructured.Unstructured) error {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return err
	}
	mgr, managed := meta.GetManagerProperties()
	if managed && mgr.Kind == utils.ManagerKindClassicFP { //nolint:staticcheck
		return apierrors.NewBadRequest("provisioned dashboard cannot be deleted")
	}
	kind := obj.GetAnnotations()[utils.AnnoKeyManagerKind]
	if kind == "" {
		return nil
	}
	if utils.ParseManagerKindString(kind) == utils.ManagerKindRepo {
		requester, reqErr := identity.GetRequester(ctx)
		if reqErr == nil && identity.IsProvisioningServiceIdentity(requester) {
			return nil
		}
		return apierrors.NewForbidden(resources.DashboardResource.GroupResource(), obj.GetName(), fmt.Errorf("this resource is managed by a repository"))
	}
	return nil
}

// ownershipFolderClient returns the caller's editable folder already owned by
// this repository so EnsureFolderPathExist does not have to create it.
type ownershipFolderClient struct {
	id       string
	repoName string
}

func (f *ownershipFolderClient) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if name != f.id {
		return nil, apierrors.NewNotFound(resources.FolderResource.GroupResource(), name)
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": resources.FolderKind.GroupVersion().String(),
		"kind":       resources.FolderKind.Kind,
		"spec":       map[string]any{"title": "editable"},
	}}
	obj.SetName(f.id)
	obj.SetNamespace(ownershipNamespace)
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return nil, err
	}
	meta.SetFolder(f.repoName)
	meta.SetManagerProperties(utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: f.repoName})
	meta.SetSourceProperties(utils.SourceProperties{Path: "editable"})
	return obj, nil
}

func (f *ownershipFolderClient) Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("folder create is not part of this test")
}

func (f *ownershipFolderClient) Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("folder update is not part of this test")
}

func (f *ownershipFolderClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func (f *ownershipFolderClient) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return fmt.Errorf("not implemented")
}

func (f *ownershipFolderClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("not implemented")
}

func (f *ownershipFolderClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (f *ownershipFolderClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("not implemented")
}

func (f *ownershipFolderClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func (f *ownershipFolderClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

func (f *ownershipFolderClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}

var _ auth.AccessChecker = (*folderEditorAccess)(nil)
var _ resources.ClientFactory = ownershipClients{}
var _ repository.ReaderWriter = (*ownershipRepo)(nil)
var _ dynamic.ResourceInterface = (*ownershipDashClient)(nil)
