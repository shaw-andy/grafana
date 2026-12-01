package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/dynamic"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/export"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/migrate"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/authz"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
)

const (
	migrateTestNamespace = "default"
	migrateTestUserUID   = "editor-uid"
	migrateTestRepoName  = "git-sync-repo"
	migrateTestBranch    = "feature-branch"
	dashOwnedName        = "dash-owned"
	dashSecretName       = "dash-secret"
	dashManagedName      = "dash-managed"
	secretFolderUID      = "other-folder"
)

// TestMigrateJobDoesNotDeleteDashboardsOutsideTheCallerGrant is the spec for the
// unscoped delete check on a Git Sync migrate job.
//
// An Editor who can create jobs, and who holds folders:edit on exactly one folder,
// posts a migrate job with a branch other than the repository branch and with no
// resource list. The job must be refused before it is queued. It must not write the
// secret dashboard out to the repository and must not delete it. A dashboard the
// Editor can delete directly, and a dashboard already managed by provisioning, are
// included so a fix cannot satisfy the test by deleting a different set of objects
// or by repeating the same empty-name delete check.
//
// Library panels and playlists are declared disabled in conf/defaults.ini and are
// not in the active set this job authorizes or deletes. A selective resource list,
// a migration of the configured branch, and SkipResourceDeletion do not take this
// delete-all path.
func TestMigrateJobDoesNotDeleteDashboardsOutsideTheCallerGrant(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)

	cases := []struct {
		name        string
		target      provisioning.SyncTargetType
		grantFolder string
	}{
		{name: "folder repository full branch migration", target: provisioning.SyncTargetTypeFolder, grantFolder: migrateTestRepoName},
		{name: "folderless repository full branch migration", target: provisioning.SyncTargetTypeFolderless, grantFolder: accesscontrol.GeneralFolderUID},
		{name: "instance repository migration", target: provisioning.SyncTargetTypeInstance, grantFolder: accesscontrol.GeneralFolderUID},
		{name: "unset target migration", target: "", grantFolder: accesscontrol.GeneralFolderUID},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runUnscopedMigrateDeleteCase(t, tc.target, tc.grantFolder)
		})
	}
}

func runUnscopedMigrateDeleteCase(t *testing.T, target provisioning.SyncTargetType, grantFolder string) {
	t.Helper()

	dashboards := newMemoryResources()
	foldersClient := newMemoryResources()
	dashboards.put(dashboardObject(dashOwnedName, grantFolder))
	dashboards.put(dashboardObject(dashSecretName, secretFolderUID))
	managed := dashboardObject(dashManagedName, secretFolderUID)
	managed.SetAnnotations(map[string]string{
		utils.AnnoKeyFolder:          secretFolderUID,
		utils.AnnoKeyManagerIdentity: "some-repo",
		utils.AnnoKeyManagerKind:     string(utils.ManagerKindRepo),
	})
	dashboards.put(managed)
	foldersClient.put(folderObject(grantFolder))
	foldersClient.put(folderObject(secretFolderUID))

	checker := editorAccessChecker(t, grantFolder)
	ctx := editorContext()

	// The same checker the jobs subresource authorizer uses. Editors are granted
	// provisioning.jobs:create, so this request is allowed.
	require.NoError(t, checker.WithFallbackRole(identity.RoleEditor).Check(ctx, authlib.CheckRequest{
		Verb:      utils.VerbCreate,
		Group:     provisioning.GROUP,
		Resource:  provisioning.JobResourceInfo.GetName(),
		Namespace: migrateTestNamespace,
	}, ""))

	// The Editor can delete the dashboard in the granted folder and cannot delete
	// the one outside it. Those are the objects the later job must not confuse.
	require.NoError(t, checker.Check(ctx, authlib.CheckRequest{
		Verb:      utils.VerbDelete,
		Group:     resources.DashboardResource.Group,
		Resource:  resources.DashboardResource.Resource,
		Name:      dashOwnedName,
		Namespace: migrateTestNamespace,
	}, grantFolder))
	require.Error(t, checker.Check(ctx, authlib.CheckRequest{
		Verb:      utils.VerbDelete,
		Group:     resources.DashboardResource.Group,
		Resource:  resources.DashboardResource.Resource,
		Name:      dashSecretName,
		Namespace: migrateTestNamespace,
	}, secretFolderUID))

	repo := &memoryRepository{cfg: repositoryConfig(target)}
	written := &recordingRepositoryResources{}
	clients := &memoryClientFactory{dashboards: dashboards, folders: foldersClient}
	queue := &recordingJobQueue{}
	connector := &jobsConnector{
		repoGetter: &fakeRepoGetter{repo: repo},
		jobs:       &fakeJobQueueGetter{queue: queue},
		access:     checker,
		clients:    clients,
	}

	body, err := json.Marshal(provisioning.JobSpec{
		Action: provisioning.JobActionMigrate,
		Migrate: &provisioning.MigrateJobOptions{
			Branch: migrateTestBranch,
		},
	})
	require.NoError(t, err)

	responder := &fakeResponder{}
	handler, err := connector.Connect(ctx, migrateTestRepoName, nil, responder)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/"+migrateTestRepoName+"/jobs", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if responder.err == nil {
		// The driver claims the queued job and replaces the caller with the
		// provisioning identity before the worker runs. Do the same, then run the
		// real migration worker (export, then delete).
		job := queue.jobs[0]
		jobCtx, _, idErr := identity.WithProvisioningIdentity(context.Background(), migrateTestNamespace)
		require.NoError(t, idErr)
		jobCtx = logging.Context(jobCtx, logging.DefaultLogger)
		worker := migrationWorker(clients, written)
		progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionMigrate)
		_ = worker.Process(jobCtx, repo, *job, progress)
	}

	require.Error(t, responder.err, "migrate job was accepted: queue=%d deleted=%v written=%v", len(queue.jobs), dashboards.deleted, written.names)
	require.True(t, apierrors.IsForbidden(responder.err), "got %v", responder.err)
	require.Empty(t, queue.jobs)
	_, getErr := dashboards.Get(context.Background(), dashSecretName, metav1.GetOptions{})
	require.NoError(t, getErr, "dashboard outside the Editor grant was deleted: %v", dashboards.deleted)
	require.NotContains(t, written.names, dashSecretName)
	require.NotContains(t, dashboards.deleted, dashSecretName)
	_, getErr = dashboards.Get(context.Background(), dashManagedName, metav1.GetOptions{})
	require.NoError(t, getErr)
}

func editorContext() context.Context {
	ctx := request.WithNamespace(context.Background(), migrateTestNamespace)
	ctx = logging.Context(ctx, logging.DefaultLogger)
	requester := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    1,
		UserUID:   migrateTestUserUID,
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
		Namespace: migrateTestNamespace,
		// Session authentication has no access token. The access-claims hook fills
		// delegated permissions with the service identity list so the authz client
		// will ask the RBAC service instead of denying the call up front.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
	return identity.WithRequester(ctx, requester)
}

func editorAccessChecker(t *testing.T, grantFolder string) auth.AccessChecker {
	t.Helper()

	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(grantFolder)
	kind, attribute, identifier := accesscontrol.SplitScope(scope)
	folderEdit := (&resourcepermissions.Options{Resource: folder.ScopeFoldersRoot}).GetActionSetName("Edit")
	permissions := []accesscontrol.Permission{
		{Action: folderEdit, Scope: scope, Kind: kind, Attribute: attribute, Identifier: identifier},
		{Action: ActionProvisioningJobsCreate},
	}
	svc := rbac.NewTestService(migrateTestUserUID, permissions, []store.Folder{
		{UID: grantFolder},
		{UID: secretFolderUID},
	})

	channel := &inprocgrpc.Channel{}
	channel.WithServerUnaryInterceptor(grpcAuth.UnaryServerInterceptor(func(ctx context.Context) (context.Context, error) {
		// Same in-process service identity the API server registers for the RBAC
		// service: namespace "*" so the check's namespace is accepted.
		ctx = authlib.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "*",
				Permissions: []string{"authz.grafana.app/userpermissions:get"},
			},
		}))
		return ctx, nil
	}))
	authzv1.RegisterAuthzServiceServer(channel, svc)
	client := authzlib.NewClient(channel, authzlib.WithCacheClientOption(&authz.NoopCache{}))
	return auth.NewSessionAccessChecker(client)
}

func repositoryConfig(target provisioning.SyncTargetType) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: migrateTestRepoName, Namespace: migrateTestNamespace},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.GitHubRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.BranchWorkflow},
			GitHub:    &provisioning.GitHubRepositoryConfig{Branch: "main"},
			Sync:      provisioning.SyncOptions{Target: target},
		},
	}
}

func migrationWorker(clients resources.ClientFactory, written *recordingRepositoryResources) *migrate.MigrationWorker {
	exporter := export.NewExportWorker(
		clients,
		&recordingRepositoryResourcesFactory{resources: written},
		nil,
		export.ExportAll,
		func(ctx context.Context, repo repository.Repository, _ repository.StageOptions, fn func(repo repository.Repository, staged bool) error) error {
			return fn(repo, false)
		},
		jobs.JobMetrics{},
	)
	cleaner := migrate.NewNamespaceCleaner(clients)
	migrator := migrate.NewUnifiedStorageMigrator(cleaner, exporter, noopSyncWorker{})
	return migrate.NewMigrationWorker(migrator)
}

func dashboardObject(name, folderUID string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(resources.DashboardKind)
	obj.SetName(name)
	obj.SetNamespace(migrateTestNamespace)
	obj.SetAnnotations(map[string]string{utils.AnnoKeyFolder: folderUID})
	return obj
}

func folderObject(name string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(resources.FolderKind)
	obj.SetName(name)
	obj.SetNamespace(migrateTestNamespace)
	return obj
}

type memoryRepository struct {
	cfg *provisioning.Repository
}

func (r *memoryRepository) Config() *provisioning.Repository { return r.cfg }
func (r *memoryRepository) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{}, nil
}
func (r *memoryRepository) Read(context.Context, string, string) (*repository.FileInfo, error) {
	return nil, repository.ErrFileNotFound
}
func (r *memoryRepository) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}
func (r *memoryRepository) Create(context.Context, string, string, []byte, string) error { return nil }
func (r *memoryRepository) Update(context.Context, string, string, []byte, string) error { return nil }
func (r *memoryRepository) Write(context.Context, string, string, []byte, string) error  { return nil }
func (r *memoryRepository) Delete(context.Context, string, string, string) error         { return nil }
func (r *memoryRepository) Move(context.Context, string, string, string, string) error   { return nil }

type recordingJobQueue struct {
	jobs []*provisioning.Job
}

func (q *recordingJobQueue) Insert(_ context.Context, namespace string, spec provisioning.JobSpec) (*provisioning.Job, error) {
	job := &provisioning.Job{ObjectMeta: metav1.ObjectMeta{Name: "job-1", Namespace: namespace}, Spec: spec}
	q.jobs = append(q.jobs, job)
	return job, nil
}

func (q *recordingJobQueue) CleanupQueue(context.Context, string, string) (int, error) { return 0, nil }

type noopSyncWorker struct{}

func (noopSyncWorker) IsSupported(context.Context, provisioning.Job) bool { return true }
func (noopSyncWorker) Process(context.Context, repository.Repository, provisioning.Job, jobs.JobProgressRecorder) error {
	return nil
}

type recordingRepositoryResourcesFactory struct {
	resources *recordingRepositoryResources
}

func (f *recordingRepositoryResourcesFactory) Client(context.Context, repository.ReaderWriter, ...resources.RepositoryResourcesOption) (resources.RepositoryResources, error) {
	return f.resources, nil
}

type recordingRepositoryResources struct {
	mu    sync.Mutex
	names []string
}

func (r *recordingRepositoryResources) SetTree(resources.FolderTree) {}
func (r *recordingRepositoryResources) EnsureFolderPathExist(context.Context, string, string, ...resources.EnsurePathOption) (string, error) {
	return "", nil
}
func (r *recordingRepositoryResources) EnsureFolderExists(context.Context, resources.Folder, string) error {
	return nil
}
func (r *recordingRepositoryResources) EnsureFolderTreeExists(context.Context, resources.FolderTree, resources.EnsureFolderTreeExistsOptions) error {
	return nil
}
func (r *recordingRepositoryResources) RemoveFolderFromTree(string)                {}
func (r *recordingRepositoryResources) RemoveFolder(context.Context, string) error { return nil }
func (r *recordingRepositoryResources) RenameFolderPath(context.Context, string, string, string, string, ...resources.EnsurePathOption) (string, error) {
	return "", nil
}
func (r *recordingRepositoryResources) WriteResourceFileFromObject(_ context.Context, obj *unstructured.Unstructured, _ resources.WriteOptions) (string, int, error) {
	r.mu.Lock()
	r.names = append(r.names, obj.GetName())
	r.mu.Unlock()
	return obj.GetName() + ".json", 1, nil
}
func (r *recordingRepositoryResources) WriteResourceFromFile(context.Context, string, string, ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return "", schema.GroupVersionKind{}, 0, nil
}
func (r *recordingRepositoryResources) ReplaceResourceFromFile(context.Context, string, string, string, schema.GroupVersionResource, ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return "", schema.GroupVersionKind{}, 0, nil
}
func (r *recordingRepositoryResources) ReplaceResourceFromFileByRef(context.Context, string, string, string, ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return "", schema.GroupVersionKind{}, 0, nil
}
func (r *recordingRepositoryResources) RemoveResourceFromFile(context.Context, string, string) (string, string, schema.GroupVersionKind, int, error) {
	return "", "", schema.GroupVersionKind{}, 0, nil
}
func (r *recordingRepositoryResources) FindResourcePath(context.Context, string, schema.GroupVersionKind) (string, error) {
	return "", nil
}
func (r *recordingRepositoryResources) RenameResourceFile(context.Context, string, string, string, string, ...resources.EnsurePathOption) (string, string, schema.GroupVersionKind, int, error) {
	return "", "", schema.GroupVersionKind{}, 0, nil
}
func (r *recordingRepositoryResources) Stats(context.Context) (*provisioning.ResourceStats, error) {
	return &provisioning.ResourceStats{}, nil
}
func (r *recordingRepositoryResources) List(context.Context) (*provisioning.ResourceList, error) {
	return &provisioning.ResourceList{}, nil
}

type memoryClientFactory struct {
	dashboards *memoryResources
	folders    *memoryResources
}

func (f *memoryClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return &memoryResourceClients{dashboards: f.dashboards, folders: f.folders}, nil
}

type memoryResourceClients struct {
	dashboards *memoryResources
	folders    *memoryResources
}

func (c *memoryResourceClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

func (c *memoryResourceClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	switch gvk.GroupKind() {
	case resources.DashboardKind.GroupKind():
		return c.dashboards, resources.DashboardResource, nil
	case resources.FolderKind.GroupKind():
		return c.folders, resources.FolderResource, nil
	default:
		return nil, schema.GroupVersionResource{}, apierrors.NewBadRequest("unsupported kind")
	}
}

func (c *memoryResourceClients) ForResource(_ context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	if gvr.GroupResource() == resources.DashboardResource.GroupResource() {
		return c.dashboards, resources.DashboardKind, nil
	}
	if gvr.GroupResource() == resources.FolderResource.GroupResource() {
		return c.folders, resources.FolderKind, nil
	}
	return nil, schema.GroupVersionKind{}, apierrors.NewBadRequest("unsupported resource")
}

func (c *memoryResourceClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.folders, resources.FolderKind, nil
}

func (c *memoryResourceClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return nil, apierrors.NewBadRequest("no user client")
}

func newMemoryResources() *memoryResources {
	return &memoryResources{items: map[string]*unstructured.Unstructured{}}
}

type memoryResources struct {
	mu      sync.Mutex
	items   map[string]*unstructured.Unstructured
	deleted []string
}

func (m *memoryResources) put(obj *unstructured.Unstructured) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[obj.GetName()] = obj.DeepCopy()
}

func (m *memoryResources) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	obj, ok := m.items[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{}, name)
	}
	return obj.DeepCopy(), nil
}

func (m *memoryResources) List(_ context.Context, _ metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := &unstructured.UnstructuredList{}
	for _, obj := range m.items {
		list.Items = append(list.Items, *obj.DeepCopy())
	}
	return list, nil
}

func (m *memoryResources) Delete(_ context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[name]; !ok {
		return apierrors.NewNotFound(schema.GroupResource{}, name)
	}
	delete(m.items, name)
	m.deleted = append(m.deleted, name)
	return nil
}

func (m *memoryResources) Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (m *memoryResources) Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (m *memoryResources) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (m *memoryResources) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return nil
}
func (m *memoryResources) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, nil
}
func (m *memoryResources) Patch(context.Context, string, k8stypes.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (m *memoryResources) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (m *memoryResources) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, nil
}
