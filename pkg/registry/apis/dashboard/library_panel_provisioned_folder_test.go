package dashboard

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/admission"
	requestcontext "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/apiserver/builder"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

const (
	repoManagedFolderUID  = "git-managed-folder"
	repoManagerIdentity   = "customer-git"
	editableFolderUID     = "team-folder"
	libraryPanelNamespace = "default"
)

// Repository-managed folders are a trust boundary. The legacy library-element
// create and patch paths refuse them for every caller except the provisioning
// service. These tests pin the same refusal on the two writes that skip that
// path: admission (embedded unified storage, dual-writer mode 4/5, which
// returns the unified store and never calls CreateElement or
// PatchLibraryElement) and the standalone storage wrapper (which loads the
// folder and then discards it).
//
// The folder client returns the managed folder on the first read of the
// attacked uid and an unmanaged folder on every later read. A check that
// throws away the loaded folder and looks it up again would authorize a
// different object than the one the write stores.

func TestLibraryPanelRepositoryFolderFixtureIsRepoManaged(t *testing.T) {
	meta, err := utils.MetaAccessor(repoManagedFolder(repoManagedFolderUID))
	require.NoError(t, err)
	props, ok := meta.GetManagerProperties()
	require.True(t, ok, "a repository folder must carry a manager identity, matching convertUnstructuredToFolder")
	require.Equal(t, utils.ManagerKindRepo, props.Kind)
	require.Equal(t, repoManagerIdentity, props.Identity)
}

func TestLibraryPanelRepositoryFolder_AdmissionRejectsNonProvisioningWrites(t *testing.T) {
	editor := libraryPanelEditor()

	t.Run("embedded create", func(t *testing.T) {
		folders := newFlippingFolderHandler()
		err := admitLibraryPanel(t, false, folders, editorContext(editor), admission.Create, nil, libraryPanelObject("attacker-panel", repoManagedFolderUID))
		requireProvisionedFolderRejection(t, err)
		require.Equal(t, []folderGet{{name: repoManagedFolderUID, orgID: 1}}, folders.gets)
	})

	t.Run("embedded move", func(t *testing.T) {
		folders := newFlippingFolderHandler()
		oldPanel := libraryPanelObject("attacker-panel", editableFolderUID)
		moved := libraryPanelObject("attacker-panel", repoManagedFolderUID)
		err := admitLibraryPanel(t, false, folders, editorContext(editor), admission.Update, oldPanel, moved)
		requireProvisionedFolderRejection(t, err)
		require.Equal(t, []folderGet{{name: repoManagedFolderUID, orgID: 1}}, folders.gets)
	})

	t.Run("standalone create", func(t *testing.T) {
		folders := newFlippingFolderHandler()
		err := admitLibraryPanel(t, true, folders, editorContext(editor), admission.Create, nil, libraryPanelObject("attacker-panel", repoManagedFolderUID))
		requireProvisionedFolderRejection(t, err)
		require.Equal(t, []folderGet{{name: repoManagedFolderUID, orgID: 1}}, folders.gets)
	})

	t.Run("service identity is not the provisioning identity", func(t *testing.T) {
		folders := newFlippingFolderHandler()
		ctx, _ := identity.WithServiceIdentity(requestcontext.WithNamespace(context.Background(), libraryPanelNamespace), 1)
		err := admitLibraryPanel(t, false, folders, ctx, admission.Create, nil, libraryPanelObject("attacker-panel", repoManagedFolderUID))
		requireProvisionedFolderRejection(t, err)
	})

	t.Run("provisioning identity may create", func(t *testing.T) {
		folders := newStableFolderHandler(repoManagedFolder(repoManagedFolderUID))
		ctx := requestcontext.WithNamespace(context.Background(), libraryPanelNamespace)
		ctx, _, err := identity.WithProvisioningIdentity(ctx, libraryPanelNamespace)
		require.NoError(t, err)
		err = admitLibraryPanel(t, false, folders, ctx, admission.Create, nil, libraryPanelObject("synced-panel", repoManagedFolderUID))
		require.NoError(t, err)
	})

	t.Run("editor may create in an unmanaged folder", func(t *testing.T) {
		folders := newStableFolderHandler(unmanagedFolder(editableFolderUID))
		err := admitLibraryPanel(t, false, folders, editorContext(editor), admission.Create, nil, libraryPanelObject("team-panel", editableFolderUID))
		require.NoError(t, err)
	})
}

func TestLibraryPanelRepositoryFolder_StandaloneStorageRejectsBeforeWrite(t *testing.T) {
	editor := libraryPanelEditor()

	t.Run("create", func(t *testing.T) {
		folders := newFlippingFolderHandler()
		backend := &persistingLibraryPanelStore{}
		storage := libraryPanelStorage(t, folders, backend)
		panel := testLibraryPanel("attacker-panel", repoManagedFolderUID)

		created, err := storage.Create(editorContext(editor), panel, nil, &metav1.CreateOptions{})
		require.Nil(t, backend.created, "the panel must not be stored before the repository check refuses it")
		require.Nil(t, created)
		requireProvisionedFolderRejection(t, err)
		require.Equal(t, []folderGet{{name: repoManagedFolderUID, orgID: 1}}, folders.gets)
	})

	t.Run("move", func(t *testing.T) {
		folders := newFlippingFolderHandler()
		oldPanel := testLibraryPanel("attacker-panel", editableFolderUID)
		backend := &persistingLibraryPanelStore{object: oldPanel}
		storage := libraryPanelStorage(t, folders, backend)
		moved := testLibraryPanel("attacker-panel", repoManagedFolderUID)

		updated, _, err := storage.Update(editorContext(editor), oldPanel.GetName(), rest.DefaultUpdatedObjectInfo(moved), nil, nil, false, &metav1.UpdateOptions{})
		require.Nil(t, backend.updated, "the move must not be stored before the repository check refuses it")
		require.Nil(t, updated)
		requireProvisionedFolderRejection(t, err)
		require.Equal(t, []folderGet{{name: repoManagedFolderUID, orgID: 1}}, folders.gets)
		require.Equal(t, editableFolderUID, oldPanel.GetAnnotations()[utils.AnnoKeyFolder], "refusing the move must leave the stored folder unchanged")
	})

	t.Run("provisioning identity may create", func(t *testing.T) {
		folders := newStableFolderHandler(repoManagedFolder(repoManagedFolderUID))
		backend := &persistingLibraryPanelStore{}
		storage := libraryPanelStorage(t, folders, backend)
		ctx := requestcontext.WithNamespace(context.Background(), libraryPanelNamespace)
		ctx, _, err := identity.WithProvisioningIdentity(ctx, libraryPanelNamespace)
		require.NoError(t, err)

		created, err := storage.Create(ctx, testLibraryPanel("synced-panel", repoManagedFolderUID), nil, &metav1.CreateOptions{})
		require.NoError(t, err)
		_, folder, err := libraryPanelAuthorizationTarget(created)
		require.NoError(t, err)
		require.Equal(t, repoManagedFolderUID, folder)
		require.NotNil(t, backend.created)
	})

	t.Run("editor may create in an unmanaged folder", func(t *testing.T) {
		folders := newStableFolderHandler(unmanagedFolder(editableFolderUID))
		backend := &persistingLibraryPanelStore{}
		storage := libraryPanelStorage(t, folders, backend)

		created, err := storage.Create(editorContext(editor), testLibraryPanel("team-panel", editableFolderUID), nil, &metav1.CreateOptions{})
		require.NoError(t, err)
		_, folder, err := libraryPanelAuthorizationTarget(created)
		require.NoError(t, err)
		require.Equal(t, editableFolderUID, folder)
	})
}

func libraryPanelStorage(t *testing.T, folders client.K8sHandler, backend rest.StandardStorage) *libraryPanelAccessStorage {
	t.Helper()
	builder := libraryPanelFolderBuilder(folders)
	return newLibraryPanelAccessStorage(
		backend,
		func(context.Context, runtime.Object, string, string) error { return nil },
		func(context.Context, runtime.Object, runtime.Object, string) error { return nil },
		func(context.Context, string, string) error { return nil },
		builder.validateLibraryPanelFolder,
	)
}

func admitLibraryPanel(t *testing.T, standalone bool, folders client.K8sHandler, ctx context.Context, op admission.Operation, oldPanel, panel *dashv0.LibraryPanel) error {
	t.Helper()
	dashboardBuilder := libraryPanelFolderBuilder(folders)
	dashboardBuilder.isStandalone = standalone
	plugin := builder.NewAdmissionFromBuilders([]builder.APIGroupBuilder{dashboardBuilder})

	var object, oldObject runtime.Object
	switch op {
	case admission.Delete:
		oldObject = oldPanel
	case admission.Update:
		object = panel
		oldObject = oldPanel
	default:
		object = panel
	}
	name := "attacker-panel"
	if panel != nil && panel.Name != "" {
		name = panel.Name
	}
	return plugin.Validate(ctx, admission.NewAttributesRecord(
		object,
		oldObject,
		dashv0.LibraryPanelResourceInfo.GroupVersionKind(),
		libraryPanelNamespace,
		name,
		dashv0.LibraryPanelResourceInfo.GroupVersionResource(),
		"",
		op,
		nil,
		false,
		nil,
	), nil)
}

func libraryPanelFolderBuilder(folders client.K8sHandler) *DashboardsAPIBuilder {
	return &DashboardsAPIBuilder{
		accessClient: &recordingAccessClient{
			check: func(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
				return authlib.CheckResponse{Allowed: true, Zookie: authlib.NoopZookie{}}, nil
			},
		},
		folderClientProvider: &staticHandlerProvider{handler: folders},
	}
}

func requireProvisionedFolderRejection(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Truef(t,
		errors.Is(err, model.ErrLibraryElementProvisionedFolder) || strings.Contains(err.Error(), model.ErrLibraryElementProvisionedFolder.Error()),
		"got %v", err,
	)
}

func editorContext(editor identity.Requester) context.Context {
	return identity.WithRequester(requestcontext.WithNamespace(context.Background(), libraryPanelNamespace), editor)
}

func libraryPanelEditor() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "editor-user",
		OrgID:     1,
		OrgRole:   org.RoleEditor,
		Login:     "editor",
		Namespace: libraryPanelNamespace,
	}
}

func libraryPanelObject(name, folderUID string) *dashv0.LibraryPanel {
	panel := &dashv0.LibraryPanel{
		TypeMeta: metav1.TypeMeta{
			APIVersion: dashv0.LibraryPanelResourceInfo.GroupVersion().String(),
			Kind:       dashv0.LibraryPanelResourceInfo.GroupVersionKind().Kind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: libraryPanelNamespace,
		},
	}
	if folderUID != "" {
		panel.SetAnnotations(map[string]string{utils.AnnoKeyFolder: folderUID})
	}
	return panel
}

func repoManagedFolder(name string) *unstructured.Unstructured {
	folder := &unstructured.Unstructured{}
	folder.SetAPIVersion("folder.grafana.app/v1")
	folder.SetKind("Folder")
	folder.SetName(name)
	folder.SetNamespace(libraryPanelNamespace)
	folder.SetAnnotations(map[string]string{
		utils.AnnoKeyManagerKind:     string(utils.ManagerKindRepo),
		utils.AnnoKeyManagerIdentity: repoManagerIdentity,
	})
	return folder
}

func unmanagedFolder(name string) *unstructured.Unstructured {
	folder := &unstructured.Unstructured{}
	folder.SetAPIVersion("folder.grafana.app/v1")
	folder.SetKind("Folder")
	folder.SetName(name)
	folder.SetNamespace(libraryPanelNamespace)
	return folder
}

type folderGet struct {
	name  string
	orgID int64
}

// flippingFolderHandler serves the repository-managed folder once. A second
// read of the same uid returns an unmanaged folder, so a fix that looks the
// folder up again between the check and the write authorizes a different
// object and the test still fails.
type flippingFolderHandler struct {
	mu   sync.Mutex
	gets []folderGet
	seen map[string]int
}

func newFlippingFolderHandler() *flippingFolderHandler {
	return &flippingFolderHandler{seen: map[string]int{}}
}

func (h *flippingFolderHandler) Get(_ context.Context, name string, orgID int64, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gets = append(h.gets, folderGet{name: name, orgID: orgID})
	if orgID != 1 {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "folder.grafana.app", Resource: "folders"}, name)
	}
	h.seen[name]++
	if name == repoManagedFolderUID && h.seen[name] == 1 {
		return repoManagedFolder(name), nil
	}
	if name == repoManagedFolderUID {
		return unmanagedFolder(name), nil
	}
	return unmanagedFolder(name), nil
}

func (h *flippingFolderHandler) GetNamespace(int64) string { return libraryPanelNamespace }
func (h *flippingFolderHandler) Create(context.Context, *unstructured.Unstructured, int64, metav1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "create")
}
func (h *flippingFolderHandler) Update(context.Context, *unstructured.Unstructured, int64, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "update")
}
func (h *flippingFolderHandler) Patch(context.Context, string, types.PatchType, []byte, int64, metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "patch")
}
func (h *flippingFolderHandler) Delete(context.Context, string, int64, metav1.DeleteOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "delete")
}
func (h *flippingFolderHandler) DeleteCollection(context.Context, int64, metav1.ListOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "deletecollection")
}
func (h *flippingFolderHandler) List(context.Context, int64, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "list")
}
func (h *flippingFolderHandler) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "search")
}
func (h *flippingFolderHandler) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "getstats")
}
func (h *flippingFolderHandler) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "getusersfrommeta")
}

type stableFolderHandler struct {
	folder *unstructured.Unstructured
	gets   []folderGet
}

func newStableFolderHandler(folder *unstructured.Unstructured) *stableFolderHandler {
	return &stableFolderHandler{folder: folder}
}

func (h *stableFolderHandler) Get(_ context.Context, name string, orgID int64, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	h.gets = append(h.gets, folderGet{name: name, orgID: orgID})
	if orgID != 1 || name != h.folder.GetName() {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "folder.grafana.app", Resource: "folders"}, name)
	}
	return h.folder.DeepCopy(), nil
}

func (h *stableFolderHandler) GetNamespace(int64) string { return libraryPanelNamespace }
func (h *stableFolderHandler) Create(context.Context, *unstructured.Unstructured, int64, metav1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "create")
}
func (h *stableFolderHandler) Update(context.Context, *unstructured.Unstructured, int64, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "update")
}
func (h *stableFolderHandler) Patch(context.Context, string, types.PatchType, []byte, int64, metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "patch")
}
func (h *stableFolderHandler) Delete(context.Context, string, int64, metav1.DeleteOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "delete")
}
func (h *stableFolderHandler) DeleteCollection(context.Context, int64, metav1.ListOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "deletecollection")
}
func (h *stableFolderHandler) List(context.Context, int64, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "list")
}
func (h *stableFolderHandler) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "search")
}
func (h *stableFolderHandler) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "getstats")
}
func (h *stableFolderHandler) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "folders"}, "getusersfrommeta")
}

type persistingLibraryPanelStore struct {
	rest.StandardStorage
	object  runtime.Object
	created runtime.Object
	updated runtime.Object
}

func (s *persistingLibraryPanelStore) Get(context.Context, string, *metav1.GetOptions) (runtime.Object, error) {
	if s.object == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "dashboard.grafana.app", Resource: "librarypanels"}, "missing")
	}
	return s.object, nil
}

func (s *persistingLibraryPanelStore) Create(_ context.Context, obj runtime.Object, _ rest.ValidateObjectFunc, _ *metav1.CreateOptions) (runtime.Object, error) {
	s.created = obj.DeepCopyObject()
	return s.created, nil
}

func (s *persistingLibraryPanelStore) Update(ctx context.Context, _ string, objInfo rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, _ rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	updated, err := objInfo.UpdatedObject(ctx, s.object.DeepCopyObject())
	if err != nil {
		return nil, false, err
	}
	s.updated = updated.DeepCopyObject()
	return s.updated, false, nil
}
