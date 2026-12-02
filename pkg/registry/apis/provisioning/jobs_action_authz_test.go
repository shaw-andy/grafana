package provisioning

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	fakeclientset "github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/fake"
	provisioningv0alpha1 "github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/typed/provisioning/v0alpha1"
	appjobs "github.com/grafana/grafana/apps/provisioning/pkg/jobs"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	jobsync "github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/sync"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

// These tests are the specification for the Git Sync job-action check. They
// fail while a request is authorized on one action and the queue then stores a
// different one. A fix has to decide the action that will be stored before
// authorizing, and must not change it afterwards.

const jobAuthzNamespace = "default"
const jobAuthzRepo = "git-sync"

func TestJobsSubresourceReachableByEditor(t *testing.T) {
	ctx := jobAuthzContext(identity.RoleEditor)
	decision, _, err := jobAuthzBuilder(t).authorizeRepositorySubresource(ctx, authorizer.AttributesRecord{
		Verb:        utils.VerbCreate,
		APIGroup:    provisioning.GROUP,
		Resource:    provisioning.RepositoryResourceInfo.GetName(),
		Subresource: "jobs",
		Name:        jobAuthzRepo,
		Namespace:   jobAuthzNamespace,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
}

func TestJobsSubresourceDeniedForViewer(t *testing.T) {
	ctx := jobAuthzContext(identity.RoleViewer)
	decision, _, err := jobAuthzBuilder(t).authorizeRepositorySubresource(ctx, authorizer.AttributesRecord{
		Verb:        utils.VerbCreate,
		APIGroup:    provisioning.GROUP,
		Resource:    provisioning.RepositoryResourceInfo.GetName(),
		Subresource: "jobs",
		Name:        jobAuthzRepo,
		Namespace:   jobAuthzNamespace,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)
}

func TestExplicitPullRequiresAdmin(t *testing.T) {
	featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
	responder, stored := postRepositoryJob(t, identity.RoleEditor, nil, `{"action":"pull","pull":{}}`)

	require.Error(t, responder.err)
	require.True(t, apierrors.IsForbidden(responder.err))
	require.Empty(t, stored)
	require.Nil(t, responder.object)
}

func TestAdminExplicitPullIsStoredAsPull(t *testing.T) {
	featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
	responder, stored := postRepositoryJob(t, identity.RoleAdmin, nil, `{"action":"pull","pull":{"incremental":false}}`)

	require.NoError(t, responder.err)
	require.Equal(t, http.StatusAccepted, responder.statusCode)
	require.Len(t, stored, 1)
	require.Equal(t, provisioning.JobActionPull, stored[0].Spec.Action)
	require.NotNil(t, stored[0].Spec.Pull)
	require.False(t, stored[0].Spec.Pull.Incremental)
}

func TestMultipleNestedJobOptionsRejected(t *testing.T) {
	featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
	responder, stored := postRepositoryJob(t, identity.RoleAdmin, nil, `{"action":"pull","pull":{},"push":{}}`)

	require.Error(t, responder.err)
	require.Empty(t, stored)
}

func TestEditorOmittedPullDoesNotFullSync(t *testing.T) {
	featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
	// incremental is omitted, so it decodes as false and selects a full sync.
	responder, stored := postRepositoryJob(t, identity.RoleEditor, nil, `{"pull":{}}`)

	requireNoRewrittenJob(t, responder, stored)
}

func TestEditorDeleteActionWithPullOptionsDoesNotFullSync(t *testing.T) {
	featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
	// A declared delete is a different check from the pull object the queue stores.
	workflows := []provisioning.Workflow{provisioning.WriteWorkflow}
	responder, stored := postRepositoryJob(t, identity.RoleEditor, workflows, `{"action":"delete","pull":{}}`)

	requireNoRewrittenJob(t, responder, stored)
}

func TestEditorPushActionWithPullOptionsDoesNotFullSync(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
	// Read permission satisfies the push check. The stored job must still not be a pull.
	responder, stored := postRepositoryJob(t, identity.RoleEditor, []provisioning.Workflow{provisioning.WriteWorkflow}, `{"action":"push","pull":{}}`)

	requireNoRewrittenJob(t, responder, stored)
}

func TestEditorPullActionWithPushOptionsDoesNotExport(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
	workflows := []provisioning.Workflow{provisioning.WriteWorkflow}
	responder, stored := postRepositoryJob(t, identity.RoleAdmin, workflows, `{"action":"pull","push":{}}`)

	requireNoRewrittenJob(t, responder, stored)
}

func TestEditorOmittedPushDoesNotExport(t *testing.T) {
	workflows := []provisioning.Workflow{provisioning.WriteWorkflow}

	t.Run("export disabled", func(t *testing.T) {
		featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
		responder, stored := postRepositoryJob(t, identity.RoleEditor, workflows, `{"push":{}}`)
		requireNoRewrittenJob(t, responder, stored)
	})

	t.Run("export enabled", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		responder, stored := postRepositoryJob(t, identity.RoleEditor, workflows, `{"push":{}}`)
		requireNoRewrittenJob(t, responder, stored)
	})
}

func TestEditorOmittedMigrateDoesNotMigrate(t *testing.T) {
	workflows := []provisioning.Workflow{provisioning.WriteWorkflow}

	t.Run("export disabled", func(t *testing.T) {
		featuremgmt.WithDisabledFlags(t, featuremgmt.FlagProvisioningExport)
		responder, stored := postRepositoryJob(t, identity.RoleEditor, workflows, `{"migrate":{}}`)
		requireNoRewrittenJob(t, responder, stored)
	})

	t.Run("export enabled", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		responder, stored := postRepositoryJob(t, identity.RoleEditor, workflows, `{"migrate":{}}`)
		requireNoRewrittenJob(t, responder, stored)
	})
}

func requireNoRewrittenJob(t *testing.T, responder *fakeResponder, stored []provisioning.Job) {
	t.Helper()
	if len(stored) > 0 {
		effects := executeStoredJobs(t, stored)
		t.Errorf("request stored %s; worker outcome: %s", describeJobs(stored), effects)
	}
	require.Empty(t, stored)
	require.Error(t, responder.err)
	require.Nil(t, responder.object)
}

func describeJobs(stored []provisioning.Job) string {
	parts := make([]string, 0, len(stored))
	for _, job := range stored {
		parts = append(parts, string(job.Spec.Action))
	}
	return strings.Join(parts, ",")
}

func postRepositoryJob(t *testing.T, role identity.RoleType, workflows []provisioning.Workflow, body string) (*fakeResponder, []provisioning.Job) {
	t.Helper()

	client, clientset := newAdmittingJobClient(t)
	repo := newJobAuthzRepo(workflows)
	_, err := client.Repositories(jobAuthzNamespace).Create(context.Background(), repo.Config(), metav1.CreateOptions{})
	require.NoError(t, err)

	store, err := jobs.NewJobStore(client, 0, prometheus.NewRegistry())
	require.NoError(t, err)

	connector := &jobsConnector{
		repoGetter:            &fakeRepoGetter{repo: repo},
		statusPatcherProvider: staticStatusPatcher{patcher: appcontroller.NewRepositoryStatusPatcher(client)},
		jobs:                  &fakeJobQueueGetter{queue: store},
		access:                auth.NewSessionAccessChecker(scriptedAccess{}),
		clients:               newJobAuthClients(t),
	}

	ctx := jobAuthzContext(role)
	responder := &fakeResponder{}
	handler, err := connector.Connect(ctx, jobAuthzRepo, nil, responder)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/apis/provisioning.grafana.app/v0alpha1/namespaces/default/repositories/git-sync/jobs", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(ctx)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	list, err := clientset.ProvisioningV0alpha1().Jobs(jobAuthzNamespace).List(context.Background(), metav1.ListOptions{})
	require.NoError(t, err)
	return responder, list.Items
}

func newJobAuthzRepo(workflows []provisioning.Workflow) *gitSyncRepo {
	return &gitSyncRepo{cfg: &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: jobAuthzRepo, Namespace: jobAuthzNamespace},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.GitRepositoryType,
			Workflows: workflows,
			Sync:      provisioning.SyncOptions{Target: provisioning.SyncTargetTypeFolderless},
		},
	}}
}

func jobAuthzContext(role identity.RoleType) context.Context {
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "editor-user",
		OrgID:     1,
		OrgRole:   role,
		Namespace: jobAuthzNamespace,
		Login:     "editor",
		Name:      "Editor",
	})
	return request.WithNamespace(ctx, jobAuthzNamespace)
}

func jobAuthzBuilder(t *testing.T) *APIBuilder {
	t.Helper()
	checker := auth.NewSessionAccessChecker(scriptedAccess{})
	return &APIBuilder{
		accessWithEditor: checker.WithFallbackRole(identity.RoleEditor),
		accessWithAdmin:  checker.WithFallbackRole(identity.RoleAdmin),
	}
}

// fixedRoleAllows models the built-in grants used by this endpoint.
// Editors receive every jobs verb and can read dashboards and folders.
// repositories:write stays admin-only, which is the check pull is supposed to use.
// Writes to dashboards and folders are not granted: a pull must not apply them.
func fixedRoleAllows(role identity.RoleType, req authlib.CheckRequest) bool {
	read := req.Verb == utils.VerbGet || req.Verb == utils.VerbList || req.Verb == utils.VerbWatch
	switch req.Resource {
	case provisioning.JobResourceInfo.GetName():
		return role.Includes(identity.RoleEditor)
	case provisioning.RepositoryResourceInfo.GetName():
		if read {
			return role.Includes(identity.RoleViewer)
		}
		return role.Includes(identity.RoleAdmin)
	case resources.DashboardResource.Resource, resources.FolderResource.Resource:
		return read && role.Includes(identity.RoleViewer)
	default:
		return false
	}
}

type scriptedAccess struct{}

func (s scriptedAccess) Check(_ context.Context, id authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	role := identity.RoleNone
	if requester, ok := id.(identity.Requester); ok && requester != nil {
		role = requester.GetOrgRole()
	}
	return authlib.CheckResponse{Allowed: fixedRoleAllows(role, req)}, nil
}

func (s scriptedAccess) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, nil, nil
}

type staticStatusPatcher struct {
	patcher *appcontroller.RepositoryStatusPatcher
}

func (s staticStatusPatcher) GetStatusPatcher() *appcontroller.RepositoryStatusPatcher {
	return s.patcher
}

func newAdmittingJobClient(t *testing.T) (provisioningv0alpha1.ProvisioningV0alpha1Interface, *fakeclientset.Clientset) {
	t.Helper()
	//nolint:staticcheck // NewSimpleClientset is what the job store tests use; NewClientset needs a scheme this type does not register.
	clientset := fakeclientset.NewSimpleClientset()
	validator := appjobs.NewAdmissionValidator(nil, func(context.Context) bool { return false })
	clientset.PrependReactor("create", "jobs", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.CreateAction).GetObject()
		job, ok := obj.(*provisioning.Job)
		if !ok {
			return true, nil, apierrors.NewBadRequest("expected job")
		}
		attrs := admission.NewAttributesRecord(
			job, nil, provisioning.JobResourceInfo.GroupVersionKind(),
			job.Namespace, job.Name, provisioning.JobResourceInfo.GroupVersionResource(),
			"", admission.Create, nil, false, &user.DefaultInfo{Name: "editor"},
		)
		// These jobs carry no author annotations, so author validation does not
		// depend on the requester. The create context is not available on the
		// reactor action; the action and options checks are what admission adds.
		if err := validator.Validate(context.Background(), attrs, nil); err != nil {
			return true, nil, err
		}
		return false, nil, nil
	})
	return clientset.ProvisioningV0alpha1(), clientset
}

type gitSyncRepo struct {
	cfg *provisioning.Repository
}

func (g *gitSyncRepo) Config() *provisioning.Repository { return g.cfg }
func (g *gitSyncRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{Success: true}, nil
}
func (g *gitSyncRepo) Read(context.Context, string, string) (*repository.FileInfo, error) {
	return nil, repository.ErrFileNotFound
}
func (g *gitSyncRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}
func (g *gitSyncRepo) Create(context.Context, string, string, []byte, string) error { return nil }
func (g *gitSyncRepo) Update(context.Context, string, string, []byte, string) error { return nil }
func (g *gitSyncRepo) Write(context.Context, string, string, []byte, string) error  { return nil }
func (g *gitSyncRepo) Delete(context.Context, string, string, string) error         { return nil }
func (g *gitSyncRepo) Move(context.Context, string, string, string, string) error   { return nil }
func (g *gitSyncRepo) History(context.Context, string, string) ([]provisioning.HistoryItem, error) {
	return nil, nil
}
func (g *gitSyncRepo) LatestRef(context.Context) (string, error) { return "abc123", nil }
func (g *gitSyncRepo) ListRefs(context.Context) ([]provisioning.RefItem, error) {
	return nil, nil
}
func (g *gitSyncRepo) CompareFiles(context.Context, string, string) ([]repository.VersionedFileChange, error) {
	return nil, nil
}

func executeStoredJobs(t *testing.T, stored []provisioning.Job) string {
	t.Helper()
	var b strings.Builder
	for i := range stored {
		job := stored[i]
		ctx, _, err := identity.WithProvisioningIdentity(context.Background(), job.Namespace)
		if err != nil {
			b.WriteString("provisioning identity: " + err.Error() + "; ")
			continue
		}
		if jobsync.NewSyncWorker(nil, nil, nil, nil, jobs.JobMetrics{}, tracing.NewNoopTracerService(), 1, 0).IsSupported(ctx, job) {
			deleted, written, updated, syncErr := runFullSync(t, ctx, &gitSyncRepo{cfg: newJobAuthzRepo(nil).Config()})
			b.WriteString("fullsync deleted=" + strings.Join(deleted, ",") +
				" wrote=" + strings.Join(written, ",") +
				" updated=" + strings.Join(updated, ","))
			if syncErr != nil {
				b.WriteString(" err=" + syncErr.Error())
			}
			b.WriteString("; ")
		}
	}
	return b.String()
}

// runFullSync runs the syncer with the production FullSync function. The
// compare result is the diff a repository would produce: one dashboard removed,
// one updated, and one added. FullSync applies that diff.
func runFullSync(t *testing.T, ctx context.Context, repo *gitSyncRepo) (deleted, written, updated []string, err error) {
	t.Helper()

	var mu sync.Mutex
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	dyn.PrependReactor("delete", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		deleted = append(deleted, action.(k8stesting.DeleteAction).GetName())
		mu.Unlock()
		return true, nil, nil
	})

	clients := resources.NewMockResourceClients(t)
	clients.EXPECT().ForResource(mock.Anything, mock.Anything).RunAndReturn(
		func(_ context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
			return dyn.Resource(gvr), schema.GroupVersionKind{Group: gvr.Group, Version: "v1", Kind: "Dashboard"}, nil
		},
	).Maybe()

	repoResources := resources.NewMockRepositoryResources(t)
	repoResources.EXPECT().WriteResourceFromFile(mock.Anything, "dashboards/new.json", "abc123").
		RunAndReturn(func(context.Context, string, string, ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
			mu.Lock()
			written = append(written, "dashboards/new.json")
			mu.Unlock()
			return "new-dash", schema.GroupVersionKind{Kind: "Dashboard"}, 4, nil
		})
	repoResources.EXPECT().ReplaceResourceFromFile(mock.Anything, "dashboards/edited.json", "abc123", "edited-dash", mock.Anything).
		RunAndReturn(func(context.Context, string, string, string, schema.GroupVersionResource, ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
			mu.Lock()
			updated = append(updated, "edited-dash")
			mu.Unlock()
			return "edited-dash", schema.GroupVersionKind{Kind: "Dashboard"}, 8, nil
		})

	metrics := jobs.RegisterJobMetrics(prometheus.NewRegistry())
	progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, &metrics, provisioning.JobActionPull)
	compare := func(context.Context, repository.Reader, resources.RepositoryResources, string, bool) ([]jobsync.ResourceFileChange, []string, []*resources.InvalidFolderMetadata, error) {
		item := func(name string) *provisioning.ResourceListItem {
			return &provisioning.ResourceListItem{
				Name:     name,
				Group:    resources.DashboardResource.Group,
				Resource: resources.DashboardResource.Resource,
			}
		}
		return []jobsync.ResourceFileChange{
			{Path: "dashboards/old.json", Action: repository.FileActionDeleted, Existing: item("old-dash")},
			{Path: "dashboards/edited.json", Action: repository.FileActionUpdated, Existing: item("edited-dash")},
			{Path: "dashboards/new.json", Action: repository.FileActionCreated},
		}, nil, nil, nil
	}

	syncer := jobsync.NewSyncer(compare, jobsync.FullSync, jobsync.IncrementalSync, tracing.NewNoopTracerService(), 1, metrics, false, 0)
	_, err = syncer.Sync(ctx, repo, provisioning.SyncJobOptions{Incremental: false}, repoResources, clients, progress, quotas.NewInMemoryQuotaTracker(0, 0))
	return deleted, written, updated, err
}
