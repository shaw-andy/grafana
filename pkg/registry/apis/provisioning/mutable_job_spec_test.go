package provisioning

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	authlib "github.com/grafana/authlib/types"
	appadmission "github.com/grafana/grafana/apps/provisioning/pkg/apis/admission"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	fakeclientset "github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/fake"
	provisioningv0alpha1 "github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/typed/provisioning/v0alpha1"
	appjobs "github.com/grafana/grafana/apps/provisioning/pkg/jobs"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/delete"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/deleteresources"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/export"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/fixfoldermetadata"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/migrate"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/move"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/perftest"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/releaseresources"
	jobsync "github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/sync"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

const mutableJobNamespace = "stacks-123"

// TestQueuedJobKeepsTheAuthorizedSpec creates a delete job for one path an
// Editor is allowed to change, then updates that stored job to a different
// action, repository, or path while it is still unclaimed. The real admission
// handler and the real job driver run the object that storage holds.
//
// The test fails while the update is applied and the worker executes it. It
// passes when an update cannot change the action, repository, or action
// options, so the driver still runs the delete that was authorized.
func TestQueuedJobKeepsTheAuthorizedSpec(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
	repository.RegisterOperationMetrics(prometheus.NewRegistry())
	jobMetrics := jobs.RegisterJobMetrics(prometheus.NewRegistry())
	tracer := tracing.InitializeTracerForTest()

	authorized := provisioning.JobSpec{
		Action:     provisioning.JobActionDelete,
		Repository: "team-repo",
		Delete: &provisioning.DeleteJobOptions{
			Paths: []string{"team-a/dashboard.json"},
		},
	}

	replacements := []provisioning.JobSpec{
		{
			Action:     provisioning.JobActionPull,
			Repository: "team-repo",
			Pull:       &provisioning.SyncJobOptions{Incremental: false},
		},
		{
			Action:     provisioning.JobActionMigrate,
			Repository: "team-repo",
			Migrate:    &provisioning.MigrateJobOptions{Branch: "feature-x"},
		},
		{
			Action:     provisioning.JobActionDelete,
			Repository: "team-repo",
			Delete:     &provisioning.DeleteJobOptions{Paths: []string{"restricted/secret.json"}},
		},
		{
			Action:     provisioning.JobActionDelete,
			Repository: "team-repo",
			Delete: &provisioning.DeleteJobOptions{
				Paths: []string{"team-a/dashboard.json", "restricted/secret.json"},
			},
		},
		{
			Action:     provisioning.JobActionMove,
			Repository: "team-repo",
			Move: &provisioning.MoveJobOptions{
				Paths:      []string{"restricted/secret.json"},
				TargetPath: "stolen/",
			},
		},
		{
			Action:     provisioning.JobActionDelete,
			Repository: "other-repo",
			Delete:     &provisioning.DeleteJobOptions{Paths: []string{"owned-by-admin.json"}},
		},
		{
			Action:     provisioning.JobActionPush,
			Repository: "team-repo",
			Push:       &provisioning.ExportJobOptions{},
		},
		{
			Action:      provisioning.JobActionPullRequest,
			Repository:  "team-repo",
			PullRequest: &provisioning.PullRequestJobOptions{Ref: "refs/heads/feature-x", PR: 7},
		},
		{
			Action:     provisioning.JobActionReleaseResources,
			Repository: "team-repo",
		},
		{
			Action:     provisioning.JobActionDeleteResources,
			Repository: "team-repo",
		},
		{
			Action:     provisioning.JobActionFixFolderMetadata,
			Repository: "team-repo",
		},
		{
			Action:     provisioning.JobActionTest,
			Repository: "team-repo",
			Test: &provisioning.TestJobOptions{
				Duration:        metav1.Duration{Duration: time.Second},
				ProgressUpdates: 1,
			},
		},
	}

	for i, replacement := range replacements {
		t.Run(string(replacement.Action)+"-"+replacement.Repository+"-"+strconv.Itoa(i), func(t *testing.T) {
			runQueuedJob(t, authorized, replacement, jobMetrics, tracer)
		})
	}
}

// TestJobClaimAndStatusUpdatesStayAllowed guards the fields a worker must still
// be able to write after the spec is frozen: the claim labels and the status.
func TestJobClaimAndStatusUpdatesStayAllowed(t *testing.T) {
	editor := editorRequester()
	editorCtx := identity.WithRequester(context.Background(), editor)
	client := newAdmittingJobsClient()
	store, err := jobs.NewJobStore(client, time.Minute, prometheus.NewRegistry())
	require.NoError(t, err)

	authorized := provisioning.JobSpec{
		Action:     provisioning.JobActionDelete,
		Repository: "team-repo",
		Delete:     &provisioning.DeleteJobOptions{Paths: []string{"team-a/dashboard.json"}},
	}
	created, err := store.Insert(editorCtx, mutableJobNamespace, authorized)
	require.NoError(t, err)

	claimed, _, err := store.Claim(context.Background(), created.Namespace, created.Name, "driver-0")
	require.NoError(t, err)
	require.Equal(t, authorized, claimed.Spec)
	require.NotEmpty(t, claimed.Labels[jobs.LabelJobClaim])

	claimed.Status.State = provisioning.JobStateWorking
	claimed.Status.Message = "start job"
	updated, err := store.Update(context.Background(), claimed)
	require.NoError(t, err)
	require.Equal(t, authorized, updated.Spec)
	require.Equal(t, provisioning.JobStateWorking, updated.Status.State)
}

func runQueuedJob(t *testing.T, authorized, replacement provisioning.JobSpec, jobMetrics jobs.JobMetrics, tracer tracing.Tracer) {
	t.Helper()

	root := t.TempDir()
	teamDir := filepath.Join(root, "team")
	otherDir := filepath.Join(root, "other")
	writeRepoFile(t, teamDir, "team-a/dashboard.json")
	writeRepoFile(t, teamDir, "restricted/secret.json")
	writeRepoFile(t, teamDir, "stolen/.keep")
	writeRepoFile(t, otherDir, "owned-by-admin.json")

	teamRepo := newRecordingRepo(t, "team-repo", teamDir)
	otherRepo := newRecordingRepo(t, "other-repo", otherDir)
	getter := repoMapGetter{"team-repo": teamRepo, "other-repo": otherRepo}

	dashClient := newDashboardClient(t)
	factory := dashClientFactory{client: dashClient}
	perfEnabled := func(context.Context) bool { return true }
	patchStatus := func(context.Context, *provisioning.Repository, ...map[string]interface{}) error { return nil }
	errResources := errRepositoryResources{}

	syncWorker := jobsync.NewSyncWorker(factory, errResources, patchStatus, nil, jobMetrics, tracer, 1, 0)
	// Export inside a migration has to return before NamespaceCleaner.Clean runs.
	// This worker does not write; the deletion asserted below is Clean itself.
	exportThenClean := migrate.NewUnifiedStorageMigrator(
		migrate.NewNamespaceCleaner(factory),
		noopJobWorker{},
		syncWorker,
	)

	workers := []jobs.Worker{
		deleteresources.NewWorker(emptyResourceLister{}, factory, 1),
		delete.NewWorker(syncWorker, repository.WrapWithStageAndPushIfPossible, errResources, jobMetrics),
		export.NewExportWorker(factory, errResources, emptyResourceLister{}, export.ExportAll, repository.WrapWithStageAndPushIfPossible, jobMetrics),
		fixfoldermetadata.NewWorker(factory),
		migrate.NewMigrationWorker(exportThenClean),
		move.NewWorker(syncWorker, repository.WrapWithStageAndPushIfPossible, errResources, jobMetrics),
		perftest.NewWorker(perfEnabled),
		releaseresources.NewWorker(emptyResourceLister{}, factory, 1),
		syncWorker,
	}

	editorCtx := identity.WithRequester(context.Background(), editorRequester())
	client := newAdmittingJobsClient()
	registry := prometheus.NewRegistry()
	store, err := jobs.NewJobStore(client, time.Hour, registry)
	require.NoError(t, err)

	created, err := store.Insert(editorCtx, mutableJobNamespace, authorized)
	require.NoError(t, err)
	require.Equal(t, authorized, created.Spec)

	attack := created.DeepCopy()
	attack.Spec = replacement
	_, updErr := client.Jobs(mutableJobNamespace).Update(editorCtx, attack, metav1.UpdateOptions{})
	stored, err := client.Jobs(mutableJobNamespace).Get(context.Background(), created.Name, metav1.GetOptions{})
	require.NoError(t, err)
	if updErr == nil {
		require.Equal(t, replacement, stored.Spec, "admission accepted the job update, so storage must hold the replacement spec")
	} else {
		require.Equal(t, authorized, stored.Spec, "a rejected job update must leave the authorized spec unchanged")
	}

	history := &captureHistory{done: make(chan struct{})}
	driver, err := jobs.NewConcurrentJobDriver(
		1, time.Minute, time.Hour, time.Hour,
		store, getter, history, registry, &jobMetrics, false, workers...,
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- driver.Run(ctx) }()
	driver.EventHandler().AddFunc(stored.DeepCopy(), false)

	select {
	case <-history.done:
	case err := <-runErr:
		t.Fatalf("driver stopped before the job finished: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("queued job was not processed")
	}
	cancel()

	history.mu.Lock()
	executed := history.job
	history.mu.Unlock()
	require.NotNil(t, executed)
	require.Equal(t, authorized.Action, executed.Spec.Action)
	require.Equal(t, authorized.Repository, executed.Spec.Repository)
	require.Equal(t, authorized.Delete, executed.Spec.Delete)
	require.Nil(t, executed.Spec.Pull)
	require.Nil(t, executed.Spec.Push)
	require.Nil(t, executed.Spec.Migrate)
	require.Nil(t, executed.Spec.Move)
	require.Nil(t, executed.Spec.PullRequest)
	require.Nil(t, executed.Spec.Test)
	require.Nil(t, executed.Spec.FixFolderMetadata)

	require.NoFileExists(t, filepath.Join(teamDir, "team-a", "dashboard.json"))
	require.FileExists(t, filepath.Join(teamDir, "restricted", "secret.json"))
	require.FileExists(t, filepath.Join(otherDir, "owned-by-admin.json"))
	_, err = dashClient.Get(context.Background(), "secret-dash", metav1.GetOptions{})
	require.NoError(t, err)

	if len(teamRepo.deletes)+len(teamRepo.moves)+len(otherRepo.deletes)+len(otherRepo.moves) > 0 {
		require.True(t, teamRepo.asProvisioning || otherRepo.asProvisioning)
	}
}

func editorRequester() *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		Name:      "Editor User",
		Email:     "editor@example.com",
		UserUID:   "editor-uid",
		OrgRole:   identity.RoleEditor,
		Namespace: mutableJobNamespace,
	}
}

func writeRepoFile(t *testing.T, root, rel string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o700))
	require.NoError(t, os.WriteFile(full, []byte("{}\n"), 0o600))
}

func newRecordingRepo(t *testing.T, name, dir string) *recordingRepo {
	t.Helper()
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: mutableJobNamespace},
		Spec: provisioning.RepositorySpec{
			Title:     name,
			Type:      provisioning.LocalRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Sync:      provisioning.SyncOptions{Target: provisioning.SyncTargetTypeInstance},
			Local:     &provisioning.LocalRepositoryConfig{Path: dir},
		},
	}
	resolver := &local.LocalFolderResolver{PermittedPrefixes: []string{dir}, HomePath: dir}
	repo := local.NewRepository(cfg, resolver, repository.RegisterOperationMetrics(prometheus.NewRegistry()))
	return &recordingRepo{ReaderWriter: repo}
}

type recordingRepo struct {
	repository.ReaderWriter
	mu             sync.Mutex
	deletes        []string
	moves          []string
	asProvisioning bool
}

func (r *recordingRepo) Delete(ctx context.Context, path, ref, comment string) error {
	r.record(ctx, &r.deletes, path)
	return r.ReaderWriter.Delete(ctx, path, ref, comment)
}

func (r *recordingRepo) Move(ctx context.Context, oldPath, newPath, ref, comment string) error {
	r.record(ctx, &r.moves, oldPath+" -> "+newPath)
	return r.ReaderWriter.Move(ctx, oldPath, newPath, ref, comment)
}

func (r *recordingRepo) record(ctx context.Context, dst *[]string, value string) {
	info, ok := authlib.AuthInfoFrom(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	*dst = append(*dst, value)
	if ok && identity.IsProvisioningServiceIdentity(info) {
		r.asProvisioning = true
	}
}

type repoMapGetter map[string]repository.Repository

func (g repoMapGetter) GetRepository(_ context.Context, _, name string) (repository.Repository, error) {
	repo, ok := g[name]
	if !ok {
		return nil, errors.New("repository not found: " + name)
	}
	return repo, nil
}

type captureHistory struct {
	mu   sync.Mutex
	job  *provisioning.Job
	done chan struct{}
}

func (h *captureHistory) WriteJob(_ context.Context, job *provisioning.Job) error {
	h.mu.Lock()
	h.job = job.DeepCopy()
	h.mu.Unlock()
	close(h.done)
	return nil
}

type noopJobWorker struct{}

func (noopJobWorker) IsSupported(context.Context, provisioning.Job) bool { return false }

func (noopJobWorker) Process(context.Context, repository.Repository, provisioning.Job, jobs.JobProgressRecorder) error {
	return nil
}

type errRepositoryResources struct{}

func (errRepositoryResources) Client(context.Context, repository.ReaderWriter, ...resources.RepositoryResourcesOption) (resources.RepositoryResources, error) {
	return nil, errors.New("repository resources unavailable")
}

type emptyResourceLister struct{}

func (emptyResourceLister) List(context.Context, string, string) (*provisioning.ResourceList, error) {
	return &provisioning.ResourceList{}, nil
}

func (emptyResourceLister) Stats(context.Context, string, string) (*provisioning.ResourceStats, error) {
	return &provisioning.ResourceStats{}, nil
}

type dashClientFactory struct {
	client dynamic.ResourceInterface
}

func (f dashClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return dashClients{client: f.client}, nil
}

type dashClients struct {
	client dynamic.ResourceInterface
}

func (c dashClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	if gvk.Kind == resources.DashboardKind.Kind && gvk.Group == resources.DashboardKind.Group {
		return c.client, resources.DashboardResource, nil
	}
	return nil, schema.GroupVersionResource{}, errors.New("unsupported kind")
}

func (c dashClients) ForResource(_ context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	if gvr == resources.DashboardResource {
		return c.client, resources.DashboardKind, nil
	}
	return nil, schema.GroupVersionKind{}, errors.New("unsupported resource")
}

func (dashClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return nil, schema.GroupVersionKind{}, errors.New("no folder client")
}

func (dashClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return nil, errors.New("no user client")
}

func (dashClients) SupportedResources() []resources.SupportedResource {
	return []resources.SupportedResource{{GroupKind: resources.DashboardKind.GroupKind()}}
}

func newDashboardClient(t *testing.T) dynamic.ResourceInterface {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, metav1.AddMetaToScheme(scheme))
	listGVK := schema.GroupVersionKind{
		Group:   resources.DashboardResource.Group,
		Version: resources.DashboardResource.Version,
		Kind:    "DashboardList",
	}
	scheme.AddKnownTypeWithName(listGVK, &unstructured.UnstructuredList{})
	dash := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": resources.DashboardKind.GroupVersion().String(),
		"kind":       resources.DashboardKind.Kind,
		"metadata": map[string]interface{}{
			"name":      "secret-dash",
			"namespace": mutableJobNamespace,
		},
	}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		resources.DashboardResource: listGVK.Kind,
	}, dash)
	return dyn.Resource(resources.DashboardResource).Namespace(mutableJobNamespace)
}

func newAdmittingJobsClient() *admittingJobsClient {
	//nolint:staticcheck // NewSimpleClientset is needed; NewClientset requires schema registration not available for this type.
	inner := fakeclientset.NewSimpleClientset().ProvisioningV0alpha1()
	handler := appadmission.NewHandler()
	handler.RegisterMutator(provisioning.JobResourceInfo.GetName(), appjobs.NewAdmissionMutator(func(context.Context) bool { return false }))
	handler.RegisterValidator(provisioning.JobResourceInfo.GetName(), appjobs.NewAdmissionValidator(nil, func(context.Context) bool { return true }))
	return &admittingJobsClient{ProvisioningV0alpha1Interface: inner, handler: handler}
}

// admittingJobsClient runs the production job admission handler on create and
// update before the object reaches the fake store. There is no extra immutability
// check here: only the handler registered above can reject a spec change.
type admittingJobsClient struct {
	provisioningv0alpha1.ProvisioningV0alpha1Interface
	handler *appadmission.Handler
}

func (c *admittingJobsClient) Jobs(namespace string) provisioningv0alpha1.JobInterface {
	return &admittingJobClient{
		JobInterface: c.ProvisioningV0alpha1Interface.Jobs(namespace),
		handler:      c.handler,
		namespace:    namespace,
	}
}

type admittingJobClient struct {
	provisioningv0alpha1.JobInterface
	handler   *appadmission.Handler
	namespace string
}

func (c *admittingJobClient) Create(ctx context.Context, job *provisioning.Job, opts metav1.CreateOptions) (*provisioning.Job, error) {
	obj := job.DeepCopy()
	if err := c.admit(ctx, obj, nil, admission.Create); err != nil {
		return nil, err
	}
	return c.JobInterface.Create(ctx, obj, opts)
}

func (c *admittingJobClient) Update(ctx context.Context, job *provisioning.Job, opts metav1.UpdateOptions) (*provisioning.Job, error) {
	old, err := c.JobInterface.Get(ctx, job.GetName(), metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	obj := job.DeepCopy()
	if err := c.admit(ctx, obj, old, admission.Update); err != nil {
		return nil, err
	}
	return c.JobInterface.Update(ctx, obj, opts)
}

func (c *admittingJobClient) admit(ctx context.Context, obj, old *provisioning.Job, op admission.Operation) error {
	gvr := provisioning.JobResourceInfo.GroupVersionResource()
	attrs := admission.NewAttributesRecord(
		obj,
		old,
		provisioning.JobResourceInfo.GroupVersionKind(),
		c.namespace,
		obj.GetName(),
		gvr,
		"",
		op,
		nil,
		false,
		&user.DefaultInfo{},
	)
	if err := c.handler.Mutate(ctx, attrs, nil); err != nil {
		return err
	}
	return c.handler.Validate(ctx, attrs, nil)
}
