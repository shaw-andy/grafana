package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/client-go/dynamic"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/user"
)

const (
	moveRepoName       = "test-repo"
	moveSourcePath     = "source.json"
	moveDestPath       = "victim.json"
	moveSourceName     = "source-dash"
	moveVictimName     = "victim-dash"
	moveOriginalTitle  = "Original queries"
	moveReplacement    = "Replaced by move"
	moveAuthorizedRV   = "1"
	moveSwappedRV      = "9"
	moveAuthorizedUID  = "authorized-uid"
	moveSwappedUID     = "swapped-uid"
	moveRestrictedFold = "restricted-folder"
)

// TestFileMoveSkipDryRun_ExistingDashboardRequiresUpdate is the files API move
// described by the finding. A Viewer (below Editor) who holds dashboard delete
// on the source and dashboard create on the destination, and not dashboard
// update, posts skipDryRun=true with the name of a dashboard the repository
// already manages. The move must be refused, and neither the repository nor
// the stored dashboard may change.
func TestFileMoveSkipDryRun_ExistingDashboardRequiresUpdate(t *testing.T) {
	h := newMoveHarness(t, moveHarnessOptions{
		victimExists: true,
		allowUpdate:  false,
	})

	err := h.postMove(t, true)
	if err == nil {
		t.Fatalf("move onto an existing dashboard without dashboard update was stored: title=%q repoWrites=%d updates=%d deletes=%v checks=%v",
			h.store.title(t, moveVictimName), h.repo.writes, len(h.store.updates), h.store.deletes, h.access.verbs())
	}
	h.requireNoSideEffects(t)
	require.True(t, h.access.saw(utils.VerbUpdate, moveVictimName),
		"destination authorization must require update on the existing dashboard %q; checks=%v",
		moveVictimName, h.access.verbs())
	require.Equal(t, moveOriginalTitle, h.store.title(t, moveVictimName))
	require.Equal(t, moveAuthorizedRV, h.store.resourceVersion(moveVictimName))
	require.Equal(t, moveAuthorizedUID, h.store.uid(moveVictimName))
}

// TestFileMoveDryRun_ExistingDashboardRequiresUpdate keeps the ordinary save
// path (dry run enabled) requiring update once the destination object exists.
func TestFileMoveDryRun_ExistingDashboardRequiresUpdate(t *testing.T) {
	h := newMoveHarness(t, moveHarnessOptions{
		victimExists: true,
		allowUpdate:  false,
	})

	err := h.postMove(t, false)
	require.Error(t, err)
	h.requireNoSideEffects(t)
	require.True(t, h.access.saw(utils.VerbUpdate, moveVictimName), "checks=%v", h.access.verbs())
	require.Equal(t, moveOriginalTitle, h.store.title(t, moveVictimName))
}

// TestFileMoveSkipDryRun_CreateAllowedWhenDestinationMissing checks that a
// caller who may create, and may not update, can still move onto a name that
// is not already stored.
func TestFileMoveSkipDryRun_CreateAllowedWhenDestinationMissing(t *testing.T) {
	h := newMoveHarness(t, moveHarnessOptions{
		victimExists: false,
		allowUpdate:  false,
	})

	err := h.postMove(t, true)
	require.NoError(t, err)
	require.Equal(t, moveReplacement, h.store.title(t, moveVictimName))
	require.NotEmpty(t, h.repo.created)
}

// TestFileMoveSkipDryRun_UpdateUsesAuthorizedObject fails when a later read
// of the same name, after the update permission check, is what gets written.
// The object that was loaded for that check is the one the write must use.
func TestFileMoveSkipDryRun_UpdateUsesAuthorizedObject(t *testing.T) {
	h := newMoveHarness(t, moveHarnessOptions{
		victimExists:    true,
		allowUpdate:     true,
		swapAfterUpdate: true,
	})

	err := h.postMove(t, true)
	if len(h.store.updates) == 0 {
		require.Error(t, err)
		h.requireNoSideEffects(t)
		require.Equal(t, moveSwappedRV, h.store.resourceVersion(moveVictimName))
		require.NotEqual(t, moveReplacement, h.store.title(t, moveVictimName))
		return
	}

	require.NoError(t, err)
	require.Len(t, h.store.updates, 1)
	updated := h.store.updates[0]
	require.Equal(t, moveVictimName, updated.GetName(), "write must target the dashboard that was authorized")
	require.Equal(t, moveAuthorizedRV, updated.GetResourceVersion(),
		"write must use the resourceVersion loaded for the update check, not a later read of the same name")
	if h.access.saw(utils.VerbUpdate, moveVictimName) {
		require.Equal(t, moveAuthorizedUID, h.authorizedUID, "update check must observe the pre-swap object")
	}
	title, _, _ := unstructured.NestedString(updated.Object, "spec", "title")
	require.Equal(t, moveReplacement, title)
}

type moveHarnessOptions struct {
	victimExists    bool
	allowUpdate     bool
	swapAfterUpdate bool
}

type moveHarness struct {
	connector     *filesConnector
	repo          *moveRepo
	store         *moveStore
	access        *verbAccess
	authorizedUID string
}

func newMoveHarness(t *testing.T, opts moveHarnessOptions) *moveHarness {
	t.Helper()

	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: moveRepoName, Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.GitRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Git:       &provisioning.GitRepositoryConfig{Branch: "main"},
			Sync:      provisioning.SyncOptions{Enabled: true},
		},
	}
	repo := &moveRepo{
		cfg: cfg,
		files: map[string][]byte{
			moveSourcePath: dashboardFile(t, moveSourceName, "Source dashboard"),
		},
	}
	store := newMoveStore()
	if opts.victimExists {
		store.put(existingDashboard(t))
	}

	h := &moveHarness{repo: repo, store: store}
	clients := &moveClients{store: store}
	inner := &verbAccess{allow: map[string]bool{
		utils.VerbCreate: true,
		utils.VerbDelete: true,
		utils.VerbUpdate: opts.allowUpdate,
	}}
	if opts.swapAfterUpdate {
		inner.onUpdate = func(name string) {
			if name != moveVictimName {
				return
			}
			h.authorizedUID = store.uid(moveVictimName)
			store.swapVictim()
		}
	}
	h.access = inner

	// Writes on the files subresource use the editor fallback. A Viewer does
	// not satisfy that fallback, so only an explicit allow on the verb succeeds.
	viewer := auth.NewSessionAccessChecker(inner).WithFallbackRole(identity.RoleViewer)
	editor := auth.NewSessionAccessChecker(inner).WithFallbackRole(identity.RoleEditor)
	factory := moveClientFactory{clients: clients}
	h.connector = NewFilesConnector(
		moveRepoGetter{repo: repo},
		resources.NewParserFactory(factory, false),
		factory,
		auth.NewVerbAwareAccessChecker(viewer, editor),
		false,
		0,
	)
	return h
}

func (h *moveHarness) postMove(t *testing.T, skipDryRun bool) error {
	t.Helper()
	query := "/test-repo/files/" + moveDestPath + "?originalPath=" + moveSourcePath
	if skipDryRun {
		query += "&skipDryRun=true"
	}
	req := httptest.NewRequest(http.MethodPost, query, bytes.NewReader(dashboardFile(t, moveVictimName, moveReplacement)))
	ctx := identity.WithRequester(req.Context(), &user.SignedInUser{
		UserID:    7,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
	})
	responder := &captureResponder{}
	h.connector.handleRequest(ctx, moveRepoName, req.WithContext(ctx), responder, logging.DefaultLogger)
	return responder.err
}

func (h *moveHarness) requireNoSideEffects(t *testing.T) {
	t.Helper()
	require.Zero(t, h.repo.writes, "repository writes=%d deletes=%v creates=%v", h.repo.writes, h.repo.deleted, h.repo.created)
	require.Empty(t, h.store.updates)
	require.Empty(t, h.store.deletes)
	require.Empty(t, h.store.creates)
	_, stillThere := h.repo.files[moveSourcePath]
	require.True(t, stillThere, "source file must still be in the repository")
}

type captureResponder struct {
	err error
}

func (c *captureResponder) Object(int, runtime.Object) {}

func (c *captureResponder) Error(err error) { c.err = err }

type moveRepoGetter struct {
	repo repository.Repository
}

func (g moveRepoGetter) GetRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

func (g moveRepoGetter) GetHealthyRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

type moveRepo struct {
	cfg     *provisioning.Repository
	mu      sync.Mutex
	files   map[string][]byte
	writes  int
	deleted []string
	created []string
}

func (m *moveRepo) Config() *provisioning.Repository { return m.cfg }

func (m *moveRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{}, nil
}

func (m *moveRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: append([]byte(nil), data...)}, nil
}

func (m *moveRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}

func (m *moveRepo) Create(_ context.Context, path, _ string, data []byte, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	m.created = append(m.created, path)
	m.files[path] = append([]byte(nil), data...)
	return nil
}

func (m *moveRepo) Update(_ context.Context, path, _ string, data []byte, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	m.files[path] = append([]byte(nil), data...)
	return nil
}

func (m *moveRepo) Write(ctx context.Context, path, ref string, data []byte, message string) error {
	return m.Create(ctx, path, ref, data, message)
}

func (m *moveRepo) Delete(_ context.Context, path, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	m.deleted = append(m.deleted, path)
	delete(m.files, path)
	return nil
}

func (m *moveRepo) Move(_ context.Context, oldPath, newPath, _, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	m.files[newPath] = m.files[oldPath]
	delete(m.files, oldPath)
	return nil
}

type moveClientFactory struct {
	clients resources.ResourceClients
}

func (f moveClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return f.clients, nil
}

type moveClients struct {
	store *moveStore
}

func (c *moveClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	if gvk.Kind != resources.DashboardKind.Kind || gvk.Group != resources.DashboardKind.Group {
		return nil, schema.GroupVersionResource{}, apierrors.NewBadRequest("unsupported kind")
	}
	return c.store, resources.DashboardResource, nil
}

func (c *moveClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.store, resources.DashboardKind, nil
}

func (c *moveClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.store, resources.FolderKind, nil
}

func (c *moveClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return c.store, nil
}

func (c *moveClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

type verbAccess struct {
	mu       sync.Mutex
	allow    map[string]bool
	checks   []authlib.CheckRequest
	onUpdate func(name string)
}

func (v *verbAccess) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checks = append(v.checks, req)
	if req.Verb == utils.VerbUpdate && v.onUpdate != nil {
		v.onUpdate(req.Name)
	}
	return authlib.CheckResponse{Allowed: v.allow[req.Verb]}, nil
}

func (v *verbAccess) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, nil, apierrors.NewBadRequest("not used")
}

func (v *verbAccess) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, apierrors.NewBadRequest("not used")
}

func (v *verbAccess) saw(verb, name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, req := range v.checks {
		if req.Verb == verb && req.Name == name && req.Resource == resources.DashboardResource.Resource {
			return true
		}
	}
	return false
}

func (v *verbAccess) verbs() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]string, 0, len(v.checks))
	for _, req := range v.checks {
		out = append(out, req.Verb+":"+req.Resource+"/"+req.Name)
	}
	return out
}

type moveStore struct {
	mu      sync.Mutex
	byName  map[string]*unstructured.Unstructured
	updates []*unstructured.Unstructured
	creates []*unstructured.Unstructured
	deletes []string
}

func newMoveStore() *moveStore {
	return &moveStore{byName: map[string]*unstructured.Unstructured{}}
}

func (s *moveStore) put(obj *unstructured.Unstructured) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName[obj.GetName()] = obj.DeepCopy()
}

func (s *moveStore) swapVictim() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.byName[moveVictimName]
	if cur == nil {
		return
	}
	next := cur.DeepCopy()
	next.SetUID(moveSwappedUID)
	next.SetResourceVersion(moveSwappedRV)
	_ = unstructured.SetNestedField(next.Object, "Different dashboard", "spec", "title")
	s.byName[moveVictimName] = next
}

func (s *moveStore) title(t *testing.T, name string) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	obj := s.byName[name]
	require.NotNil(t, obj)
	title, _, err := unstructured.NestedString(obj.Object, "spec", "title")
	require.NoError(t, err)
	return title
}

func (s *moveStore) resourceVersion(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj := s.byName[name]
	if obj == nil {
		return ""
	}
	return obj.GetResourceVersion()
}

func (s *moveStore) uid(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj := s.byName[name]
	if obj == nil {
		return ""
	}
	return string(obj.GetUID())
}

func (s *moveStore) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj := s.byName[name]
	if obj == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: resources.DashboardResource.Group, Resource: resources.DashboardResource.Resource}, name)
	}
	return obj.DeepCopy(), nil
}

func (s *moveStore) Update(_ context.Context, obj *unstructured.Unstructured, options metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(options.DryRun) > 0 {
		return obj.DeepCopy(), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byName[obj.GetName()]; !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: resources.DashboardResource.Group, Resource: resources.DashboardResource.Resource}, obj.GetName())
	}
	cp := obj.DeepCopy()
	s.updates = append(s.updates, cp)
	s.byName[obj.GetName()] = cp
	return cp.DeepCopy(), nil
}

func (s *moveStore) Create(_ context.Context, obj *unstructured.Unstructured, options metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(options.DryRun) > 0 {
		return obj.DeepCopy(), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byName[obj.GetName()]; ok {
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{Group: resources.DashboardResource.Group, Resource: resources.DashboardResource.Resource}, obj.GetName())
	}
	cp := obj.DeepCopy()
	s.creates = append(s.creates, cp)
	s.byName[obj.GetName()] = cp
	return cp.DeepCopy(), nil
}

func (s *moveStore) Delete(_ context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes = append(s.deletes, name)
	delete(s.byName, name)
	return nil
}

func (s *moveStore) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("not used")
}

func (s *moveStore) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return apierrors.NewBadRequest("not used")
}

func (s *moveStore) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (s *moveStore) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, apierrors.NewBadRequest("not used")
}

func (s *moveStore) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("not used")
}

func (s *moveStore) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("not used")
}

func (s *moveStore) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("not used")
}

var _ dynamic.ResourceInterface = (*moveStore)(nil)
var _ rest.Responder = (*captureResponder)(nil)

func dashboardFile(t *testing.T, name, title string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"apiVersion": "dashboard.grafana.app/v0alpha1",
		"kind":       "Dashboard",
		"metadata":   map[string]any{"name": name},
		"spec":       map[string]any{"title": title},
	})
	require.NoError(t, err)
	return body
}

func existingDashboard(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON(dashboardFile(t, moveVictimName, moveOriginalTitle)))
	obj.SetNamespace("default")
	obj.SetUID(moveAuthorizedUID)
	obj.SetResourceVersion(moveAuthorizedRV)
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	meta.SetManagerProperties(utils.ManagerProperties{
		Kind:     utils.ManagerKindRepo,
		Identity: moveRepoName,
	})
	meta.SetFolder(moveRestrictedFold)
	return obj
}
