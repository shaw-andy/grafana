package provisioning

import (
	"context"
	"testing"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authlib "github.com/grafana/authlib/types"
	provisioningauth "github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/export"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/migrate"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

const (
	migrateTestNamespace     = "default"
	migrateTestEditorUID     = "editor-general-only"
	migrateTestGeneralFolder = "general"
	migrateTestOtherFolder   = "team-a"
	migrateTestGeneralDash   = "dash-general"
	migrateTestOtherDash     = "dash-secret"
	migrateTestRepoName      = "git-sync"
)

// TestMigrateJob_GeneralFolderCreateDoesNotCoverOtherFolders is the spec for the
// Git Sync migration authorization bug. An editor who can create resources only in
// the General folder, and who can create provisioning jobs, must not be able to
// start a folderless or instance migration that writes dashboards from other
// folders into the Git repository or claims them for that repository.
//
// The test fails while the job is authorized with a create check whose folder is
// empty: the RBAC service treats that as a create in General, the job is queued,
// and the worker (running as the provisioning service identity) exports and claims
// every unmanaged dashboard. It passes once the job is refused, or once dashboards
// outside the caller's create scope are neither written nor claimed.
func TestMigrateJob_GeneralFolderCreateDoesNotCoverOtherFolders(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)

	editor := generalFolderEditor()
	access := newGeneralFolderEditorAccess(t, editor)
	userCtx := identity.WithRequester(context.Background(), editor)

	// The jobs route itself is open to this editor. The bug is the check after that.
	require.NoError(t, access.Check(userCtx, authlib.CheckRequest{
		Verb:      utils.VerbCreate,
		Group:     provisioning.GROUP,
		Resource:  provisioning.JobResourceInfo.GetName(),
		Namespace: migrateTestNamespace,
	}, ""))

	// The same access checker refuses a create in the other folder. That is the
	// permission the migration must honor for every folder it will write.
	require.Error(t, access.Check(userCtx, authlib.CheckRequest{
		Verb:      utils.VerbCreate,
		Group:     resources.DashboardResource.Group,
		Resource:  resources.DashboardResource.Resource,
		Namespace: migrateTestNamespace,
	}, migrateTestOtherFolder))

	dashboards := []unstructured.Unstructured{
		dashboardObject(migrateTestGeneralDash, migrateTestGeneralFolder),
		dashboardObject(migrateTestOtherDash, migrateTestOtherFolder),
	}
	folders := []unstructured.Unstructured{
		folderObject(migrateTestOtherFolder, "Team A"),
	}

	for _, target := range []provisioning.SyncTargetType{
		provisioning.SyncTargetTypeFolderless,
		provisioning.SyncTargetTypeInstance,
	} {
		t.Run(string(target)+" full migration", func(t *testing.T) {
			effects := runMigrate(t, access, userCtx, target, nil, dashboards, folders)
			require.NotContains(t, effects.writtenDashboards, migrateTestOtherDash)
			require.NotContains(t, effects.writtenFolders, migrateTestOtherFolder)
			require.NotContains(t, effects.claimed, migrateTestOtherDash)
		})
	}

	t.Run("folderless selective migration of the other folder", func(t *testing.T) {
		effects := runMigrate(t, access, userCtx, provisioning.SyncTargetTypeFolderless, []provisioning.ResourceRef{{
			Name:  migrateTestOtherDash,
			Group: resources.DashboardResource.Group,
			Kind:  resources.DashboardKind.Kind,
		}}, dashboards, folders)
		require.NotContains(t, effects.writtenDashboards, migrateTestOtherDash)
		require.NotContains(t, effects.writtenFolders, migrateTestOtherFolder)
		require.NotContains(t, effects.claimed, migrateTestOtherDash)
	})

	t.Run("folder repository still requires create on that folder", func(t *testing.T) {
		effects := runMigrate(t, access, userCtx, provisioning.SyncTargetTypeFolder, nil, dashboards, folders)
		require.NotContains(t, effects.writtenDashboards, migrateTestOtherDash)
		require.NotContains(t, effects.claimed, migrateTestOtherDash)
	})
}

type migrateEffects struct {
	authorized        bool
	writtenDashboards []string
	writtenFolders    []string
	claimed           []string
}

func runMigrate(t *testing.T, access provisioningauth.AccessChecker, userCtx context.Context, target provisioning.SyncTargetType, refs []provisioning.ResourceRef, dashboards, folders []unstructured.Unstructured) migrateEffects {
	t.Helper()

	repoName := migrateTestRepoName
	if target == provisioning.SyncTargetTypeFolder {
		// Folder sync authorizes creates against the repository name, which is the target folder.
		repoName = migrateTestOtherFolder
	}
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: repoName, Namespace: migrateTestNamespace},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitRepositoryType,
			Git:  &provisioning.GitRepositoryConfig{Branch: "main", URL: "https://example.com/git-sync.git"},
			Workflows: []provisioning.Workflow{
				provisioning.WriteWorkflow,
			},
			Sync: provisioning.SyncOptions{Target: target},
		},
	}
	repo := repository.NewMockReaderWriter(t)
	repo.EXPECT().Config().Return(cfg).Maybe()

	spec := provisioning.JobSpec{
		Action: provisioning.JobActionMigrate,
		Migrate: &provisioning.MigrateJobOptions{
			SkipResourceDeletion: true,
			Resources:            refs,
		},
	}
	connector := &jobsConnector{access: access, clients: newJobAuthClients(t)}
	if err := connector.authorizeJob(userCtx, repo, cfg, spec); err != nil {
		return migrateEffects{}
	}

	effects := migrateEffects{authorized: true}
	dashboards = cloneObjects(dashboards)
	folders = cloneObjects(folders)
	clients := &staticResourceClients{dashboards: indexObjects(dashboards), folders: indexObjects(folders)}
	repoResources := resources.NewMockRepositoryResources(t)
	repoResources.EXPECT().WriteResourceFileFromObject(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, obj *unstructured.Unstructured, _ resources.WriteOptions) (string, int, error) {
			_, err := utils.MetaAccessor(obj)
			require.NoError(t, err)
			effects.writtenDashboards = append(effects.writtenDashboards, obj.GetName())
			return obj.GetName() + ".json", 1, nil
		}).Maybe()
	repoResources.EXPECT().EnsureFolderTreeExists(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(ctx context.Context, tree resources.FolderTree, _ resources.EnsureFolderTreeExistsOptions) error {
			return tree.Walk(ctx, func(_ context.Context, folder resources.Folder, _ string) error {
				effects.writtenFolders = append(effects.writtenFolders, folder.ID)
				return nil
			})
		}).Maybe()

	byName := map[string]*unstructured.Unstructured{}
	for i := range dashboards {
		byName[dashboards[i].GetName()] = &dashboards[i]
	}
	exportWorker := &exportAllWorker{clients: clients, resources: repoResources}
	claimWorker := &takeoverClaimWorker{existing: byName, effects: &effects}
	migrator := migrate.NewUnifiedStorageMigrator(nil, exportWorker, claimWorker)
	worker := migrate.NewMigrationWorker(migrator)

	// The queue claims the job as the provisioning service before the worker runs.
	// Checks made from that context are not the caller's folder permissions.
	workerCtx, requester, err := identity.WithProvisioningIdentity(context.Background(), migrateTestNamespace)
	require.NoError(t, err)
	require.True(t, identity.IsProvisioningServiceIdentity(requester))

	progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionMigrate)
	job := provisioning.Job{ObjectMeta: metav1.ObjectMeta{Name: "migrate-1", Namespace: migrateTestNamespace}, Spec: spec}
	err = worker.Process(workerCtx, repo, job, progress)
	require.NoError(t, err)
	return effects
}

func generalFolderEditor() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   migrateTestEditorUID,
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
		Namespace: migrateTestNamespace,
		// Session authentication has no access token. The post-auth hook fills the
		// service's delegated permissions so the in-process authz client will ask RBAC.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func newGeneralFolderEditorAccess(t *testing.T, editor *identity.StaticRequester) provisioningauth.AccessChecker {
	t.Helper()

	permissions := []accesscontrol.Permission{
		{
			Action:     "folders:edit",
			Scope:      "folders:uid:" + migrateTestGeneralFolder,
			Kind:       "folders",
			Attribute:  "uid",
			Identifier: migrateTestGeneralFolder,
		},
		{Action: "provisioning.jobs:create"},
	}
	server := rbac.NewTestService(migrateTestEditorUID, permissions, []store.Folder{{UID: migrateTestOtherFolder}})

	channel := &inprocgrpc.Channel{}
	channel.WithServerUnaryInterceptor(grpcAuth.UnaryServerInterceptor(func(ctx context.Context) (context.Context, error) {
		// Same service credential the in-process authz server installs before it
		// evaluates the caller's own permissions.
		ctx = authlib.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:   "*",
				Permissions: []string{"authz.grafana.app/userpermissions:get"},
			},
		}))
		return ctx, nil
	}))
	authzv1.RegisterAuthzServiceServer(channel, server)
	client := authzlib.NewClient(channel, authzlib.WithCacheClientOption(&authz.NoopCache{}), authzlib.WithTracerClientOption(tracing.NewNoopTracerService()))
	return provisioningauth.NewSessionAccessChecker(client)
}

type exportAllWorker struct {
	clients   resources.ResourceClients
	resources resources.RepositoryResources
}

func (w *exportAllWorker) IsSupported(context.Context, provisioning.Job) bool { return true }

func (w *exportAllWorker) Process(ctx context.Context, repo repository.Repository, job provisioning.Job, progress jobs.JobProgressRecorder) error {
	options := provisioning.ExportJobOptions{}
	if job.Spec.Push != nil {
		options = *job.Spec.Push
	}
	return export.ExportAll(ctx, repo.Config().GetName(), options, w.clients, w.resources, progress)
}

// takeoverClaimWorker applies the ownership decision the sync parser uses after
// UnifiedStorageMigrator puts the exported identifiers on the takeover allowlist.
// Only names the export wrote are allowlisted, matching that hand-off.
type takeoverClaimWorker struct {
	existing map[string]*unstructured.Unstructured
	effects  *migrateEffects
}

func (w *takeoverClaimWorker) IsSupported(context.Context, provisioning.Job) bool { return true }

func (w *takeoverClaimWorker) Process(ctx context.Context, repo repository.Repository, _ provisioning.Job, _ jobs.JobProgressRecorder) error {
	ids := make(map[resources.ResourceIdentifier]struct{}, len(w.effects.writtenDashboards))
	for _, name := range w.effects.writtenDashboards {
		ids[resources.ResourceIdentifier{
			Name:  name,
			Group: resources.DashboardResource.Group,
			Kind:  resources.DashboardKind.Kind,
		}] = struct{}{}
	}
	ctx = resources.WithTakeoverAllowlist(ctx, resources.NewTakeoverAllowlist(ids))

	requesting := utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: repo.Config().GetName()}
	for name, obj := range w.existing {
		if err := resources.CheckResourceOwnership(ctx, obj, name, requesting); err != nil {
			continue
		}
		meta, err := utils.MetaAccessor(obj)
		if err != nil {
			return err
		}
		meta.SetManagerProperties(requesting)
		w.effects.claimed = append(w.effects.claimed, name)
	}
	return nil
}

type staticResourceClients struct {
	dashboards map[string]unstructured.Unstructured
	folders    map[string]unstructured.Unstructured
}

func (c *staticResourceClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

func (c *staticResourceClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	switch gvk.GroupKind() {
	case resources.DashboardKind.GroupKind():
		return &objectClient{items: c.dashboards}, resources.DashboardResource, nil
	case resources.FolderKind.GroupKind():
		return &objectClient{items: c.folders}, resources.FolderResource, nil
	default:
		return nil, schema.GroupVersionResource{}, apierrors.NewBadRequest("unsupported kind")
	}
}

func (c *staticResourceClients) ForResource(_ context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	switch gvr.GroupResource() {
	case resources.DashboardResource.GroupResource():
		return &objectClient{items: c.dashboards}, resources.DashboardKind, nil
	case resources.FolderResource.GroupResource():
		return &objectClient{items: c.folders}, resources.FolderKind, nil
	default:
		return nil, schema.GroupVersionKind{}, apierrors.NewBadRequest("unsupported resource")
	}
}

func (c *staticResourceClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return &objectClient{items: c.folders}, resources.FolderKind, nil
}

func (c *staticResourceClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return nil, apierrors.NewBadRequest("no user client")
}

type objectClient struct {
	dynamic.ResourceInterface
	items map[string]unstructured.Unstructured
}

func (c *objectClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	list := &unstructured.UnstructuredList{}
	for _, item := range c.items {
		list.Items = append(list.Items, *item.DeepCopy())
	}
	return list, nil
}

func (c *objectClient) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	item, ok := c.items[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "objects"}, name)
	}
	return item.DeepCopy(), nil
}

func cloneObjects(items []unstructured.Unstructured) []unstructured.Unstructured {
	out := make([]unstructured.Unstructured, len(items))
	for i := range items {
		out[i] = *items[i].DeepCopy()
	}
	return out
}

func indexObjects(items []unstructured.Unstructured) map[string]unstructured.Unstructured {
	out := make(map[string]unstructured.Unstructured, len(items))
	for _, item := range items {
		out[item.GetName()] = item
	}
	return out
}

func dashboardObject(name, folder string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": resources.DashboardResource.GroupVersion().String(),
		"kind":       resources.DashboardKind.Kind,
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": migrateTestNamespace,
			"annotations": map[string]interface{}{
				utils.AnnoKeyFolder: folder,
			},
		},
		"spec": map[string]interface{}{"title": name},
	}}
}

func folderObject(name, title string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": resources.FolderResource.GroupVersion().String(),
		"kind":       resources.FolderKind.Kind,
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": migrateTestNamespace,
		},
		"spec": map[string]interface{}{"title": title},
	}}
}
