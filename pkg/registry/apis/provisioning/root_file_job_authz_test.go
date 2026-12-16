package provisioning

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	deletejob "github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/delete"
	movejob "github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs/move"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
)

const (
	rootAuthzNamespace = "default"
	rootAuthzUserUID   = "editor-user"
	ownedDashboardUID  = "owned-dash"
	protectedDashUID   = "protected-dash"
	ownedDashPath      = "owned.json"
	protectedDashPath  = "protected.json"
	moveTargetDir      = "team/"
)

// TestGitSyncRootFileJobAuthorization is the security spec for delete and move
// jobs on a folderless (or instance) repository. An editor who can delete or
// update one dashboard, and who can create dashboards in the general folder,
// must not be able to delete or move a different dashboard that lives at the
// repository root. The job is refused before the repository file changes and
// before the follow-up full sync runs. The same editor can still delete or
// move the dashboard they were actually granted.
func TestGitSyncRootFileJobAuthorization(t *testing.T) {
	editor := editorWhoCanChangeOnly(t, ownedDashboardUID)
	viewer := viewerWithoutJobAccess(t)

	t.Run("editor can open the jobs route", func(t *testing.T) {
		decision, _, err := editor.builder.authorizeRepositorySubresource(editor.ctx, authorizer.AttributesRecord{
			Verb:        "create",
			APIGroup:    provisioning.GROUP,
			Resource:    provisioning.RepositoryResourceInfo.GetName(),
			Subresource: "jobs",
			Name:        "git-sync",
			Namespace:   rootAuthzNamespace,
		})
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision)
	})

	t.Run("viewer cannot open the jobs route", func(t *testing.T) {
		decision, _, err := viewer.builder.authorizeRepositorySubresource(viewer.ctx, authorizer.AttributesRecord{
			Verb:        "create",
			APIGroup:    provisioning.GROUP,
			Resource:    provisioning.RepositoryResourceInfo.GetName(),
			Subresource: "jobs",
			Name:        "git-sync",
			Namespace:   rootAuthzNamespace,
		})
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionDeny, decision)
	})

	targets := []provisioning.SyncTargetType{
		provisioning.SyncTargetTypeFolderless,
		"", // unset target is treated as the whole instance; its root is also unnamed
	}
	for _, target := range targets {
		target := target
		name := string(target)
		if name == "" {
			name = "instance"
		}
		t.Run(name, func(t *testing.T) {
			t.Run("delete of an ungranted root dashboard is refused before any write", func(t *testing.T) {
				repo := newRootRepo(t, target)
				before := repo.snapshot()
				syncer := &recordingSync{}
				err := submitDelete(t, editor, repo, syncer, protectedDashPath)
				require.Error(t, err)
				require.Equal(t, before, repo.snapshot(), "refusing the job must not delete or rewrite repository files")
				require.Empty(t, syncer.calls, "a refused delete must not start the provisioning sync that removes the live dashboard")
			})

			t.Run("delete of a granted root dashboard removes that file and full-syncs", func(t *testing.T) {
				repo := newRootRepo(t, target)
				syncer := &recordingSync{}
				err := submitDelete(t, editor, repo, syncer, ownedDashPath)
				require.NoError(t, err)
				_, ownedStillThere := repo.read(ownedDashPath)
				_, protectedStillThere := repo.read(protectedDashPath)
				require.False(t, ownedStillThere, "the dashboard the editor can delete is removed from the repository")
				require.True(t, protectedStillThere, "a granted delete must not remove a different root dashboard")
				require.Equal(t, []bool{false}, syncer.calls, "an empty ref targets the configured branch and runs a full sync")
			})

			t.Run("move of an ungranted root dashboard is refused before any write", func(t *testing.T) {
				repo := newRootRepo(t, target)
				before := repo.snapshot()
				syncer := &recordingSync{}
				err := submitMove(t, editor, repo, syncer, protectedDashPath, moveTargetDir)
				require.Error(t, err)
				require.Equal(t, before, repo.snapshot(), "refusing the job must not move or rewrite repository files")
				require.Empty(t, syncer.calls, "a refused move must not start the provisioning sync")
			})

			t.Run("move of a granted root dashboard moves that file and full-syncs", func(t *testing.T) {
				repo := newRootRepo(t, target)
				syncer := &recordingSync{}
				err := submitMove(t, editor, repo, syncer, ownedDashPath, moveTargetDir)
				require.NoError(t, err)
				_, ownedAtRoot := repo.read(ownedDashPath)
				_, ownedAtDest := repo.read(moveTargetDir + "owned.json")
				_, protectedStillThere := repo.read(protectedDashPath)
				require.False(t, ownedAtRoot)
				require.True(t, ownedAtDest, "the dashboard the editor can update is moved")
				require.True(t, protectedStillThere, "a granted move must not relocate a different root dashboard")
				require.Equal(t, []bool{false}, syncer.calls)
			})
		})
	}
}

// TestShippedProvisioningAllowsFolderless locks the default the attack depends
// on: Git Sync is on, and a folderless repository is one of the targets an
// administrator is allowed to connect.
func TestShippedProvisioningAllowsFolderless(t *testing.T) {
	file, err := ini.Load("../../../../conf/defaults.ini")
	require.NoError(t, err)
	section := file.Section("provisioning")
	require.True(t, section.Key("enabled").MustBool(false))
	require.Contains(t, section.Key("allowed_targets").Strings("|"), "folderless")
}

type rootPrincipal struct {
	ctx     context.Context
	checker auth.AccessChecker
	builder *APIBuilder
}

func editorWhoCanChangeOnly(t *testing.T, dashboardUID string) rootPrincipal {
	t.Helper()
	// Mirrors an organization Editor: fixed:provisioning.jobs:writer (empty
	// scope), fixed:dashboards:creator (create in the general folder), and the
	// per-dashboard edit grant produced for one root dashboard. No permission
	// names any other dashboard.
	perms := []accesscontrol.Permission{
		{Action: ActionProvisioningJobsCreate},
		scopedPermission(dashboardsDeleteAction, "dashboards:uid:"+dashboardUID),
		scopedPermission(dashboardsWriteAction, "dashboards:uid:"+dashboardUID),
		scopedPermission(dashboardsCreateAction, "folders:uid:"+accesscontrol.GeneralFolderUID),
	}
	return newPrincipal(t, identity.RoleEditor, perms)
}

func viewerWithoutJobAccess(t *testing.T) rootPrincipal {
	t.Helper()
	return newPrincipal(t, identity.RoleViewer, nil)
}

const (
	dashboardsDeleteAction = "dashboards:delete"
	dashboardsWriteAction  = "dashboards:write"
	dashboardsCreateAction = "dashboards:create"
)

func scopedPermission(action, scope string) accesscontrol.Permission {
	kind, attribute, identifier := accesscontrol.SplitScope(scope)
	return accesscontrol.Permission{
		Action:     action,
		Scope:      scope,
		Kind:       kind,
		Attribute:  attribute,
		Identifier: identifier,
	}
}

func newPrincipal(t *testing.T, role identity.RoleType, perms []accesscontrol.Permission) rootPrincipal {
	t.Helper()
	svc := rbac.NewTestService(rootAuthzUserUID, perms, nil)
	channel := &inprocgrpc.Channel{}
	// Same in-process wiring as ProvideAuthZClients: the authz server sees a
	// wildcard-namespace caller, and the client is the authlib client Grafana
	// uses for every access check.
	authenticate := func(ctx context.Context) (context.Context, error) {
		ctx = types.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{Namespace: "*"},
		}))
		return ctx, nil
	}
	channel.WithServerUnaryInterceptor(grpcAuth.UnaryServerInterceptor(authenticate))
	authzv1.RegisterAuthzServiceServer(channel, svc)
	client := authzlib.NewClient(channel)

	requester := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    1,
		UserUID:   rootAuthzUserUID,
		OrgID:     1,
		OrgRole:   role,
		Namespace: rootAuthzNamespace,
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				Namespace:            rootAuthzNamespace,
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
	ctx := identity.WithRequester(context.Background(), requester)
	checker := auth.NewSessionAccessChecker(client)
	return rootPrincipal{
		ctx:     ctx,
		checker: checker,
		builder: &APIBuilder{
			access:           checker,
			accessWithEditor: checker.WithFallbackRole(identity.RoleEditor),
		},
	}
}

func submitDelete(t *testing.T, who rootPrincipal, repo *rootRepo, syncer *recordingSync, path string) error {
	t.Helper()
	cfg := repo.Config()
	spec := provisioning.JobSpec{
		Action: provisioning.JobActionDelete,
		Delete: &provisioning.DeleteJobOptions{Paths: []string{path}},
	}
	connector := &jobsConnector{access: who.checker, clients: newJobAuthClients(t)}
	if err := connector.validateWriteAccess(cfg, spec); err != nil {
		return err
	}
	if err := connector.authorizeJob(who.ctx, repo, cfg, spec); err != nil {
		return err
	}
	worker := deletejob.NewWorker(syncer, stageImmediately, nil, jobs.RegisterJobMetrics(prometheus.NewRegistry()))
	job := provisioning.Job{Spec: spec}
	return worker.Process(who.ctx, repo, job, discardProgress{})
}

func submitMove(t *testing.T, who rootPrincipal, repo *rootRepo, syncer *recordingSync, path, target string) error {
	t.Helper()
	cfg := repo.Config()
	spec := provisioning.JobSpec{
		Action: provisioning.JobActionMove,
		Move: &provisioning.MoveJobOptions{
			Paths:      []string{path},
			TargetPath: target,
		},
	}
	connector := &jobsConnector{access: who.checker, clients: newJobAuthClients(t)}
	if err := connector.validateWriteAccess(cfg, spec); err != nil {
		return err
	}
	if err := connector.authorizeJob(who.ctx, repo, cfg, spec); err != nil {
		return err
	}
	worker := movejob.NewWorker(syncer, stageImmediately, nil, jobs.RegisterJobMetrics(prometheus.NewRegistry()))
	job := provisioning.Job{Spec: spec}
	return worker.Process(who.ctx, repo, job, discardProgress{})
}

func stageImmediately(ctx context.Context, repo repository.Repository, _ repository.StageOptions, fn func(repo repository.Repository, staged bool) error) error {
	return fn(repo, true)
}

type recordingSync struct {
	// calls records Pull.Incremental for each sync the delete/move worker starts.
	calls []bool
}

func (s *recordingSync) IsSupported(context.Context, provisioning.Job) bool { return true }

func (s *recordingSync) Process(_ context.Context, _ repository.Repository, job provisioning.Job, _ jobs.JobProgressRecorder) error {
	incremental := false
	if job.Spec.Pull != nil {
		incremental = job.Spec.Pull.Incremental
	}
	s.calls = append(s.calls, incremental)
	return nil
}

type discardProgress struct{}

func (discardProgress) Started() time.Time                                   { return time.Time{} }
func (discardProgress) Record(context.Context, jobs.JobResourceResult)       {}
func (discardProgress) RecordDryRun(context.Context, jobs.JobResourceResult) {}
func (discardProgress) ResetResults(bool)                                    {}
func (discardProgress) SetFinalMessage(context.Context, string)              {}
func (discardProgress) SetMessage(context.Context, string)                   {}
func (discardProgress) SetTotal(context.Context, int)                        {}
func (discardProgress) SetVariance(string)                                   {}
func (discardProgress) Variance() string                                     { return "" }
func (discardProgress) TooManyErrors() error                                 { return nil }
func (discardProgress) StrictMaxErrors(int)                                  {}
func (discardProgress) SetRefURLs(context.Context, *provisioning.RepositoryURLs) {
}
func (discardProgress) Complete(context.Context, error) provisioning.JobStatus {
	return provisioning.JobStatus{}
}
func (discardProgress) ResultReasons() []string              { return nil }
func (discardProgress) HasDirPathFailedCreation(string) bool { return false }
func (discardProgress) HasDirPathFailedDeletion(string) bool { return false }
func (discardProgress) HasChildPathFailedCreation(string) bool {
	return false
}
func (discardProgress) HasChildPathFailedUpdate(string) bool { return false }

func newRootRepo(t *testing.T, target provisioning.SyncTargetType) *rootRepo {
	t.Helper()
	cfg := &provisioning.Repository{}
	cfg.Name = "git-sync"
	cfg.Namespace = rootAuthzNamespace
	cfg.Spec.Type = provisioning.GitRepositoryType
	cfg.Spec.Git = &provisioning.GitRepositoryConfig{Branch: "main", URL: "https://example.com/git-sync.git"}
	cfg.Spec.Workflows = []provisioning.Workflow{provisioning.WriteWorkflow}
	cfg.Spec.Sync.Target = target
	return &rootRepo{
		cfg: cfg,
		files: map[string][]byte{
			ownedDashPath:     classicDashboard(ownedDashboardUID),
			protectedDashPath: classicDashboard(protectedDashUID),
		},
	}
}

func classicDashboard(uid string) []byte {
	return []byte(`{"uid":"` + uid + `","title":"` + uid + `","schemaVersion":39,"panels":[],"tags":[]}`)
}

// rootRepo is an in-memory ReaderWriter. Authorization reads files through it,
// and the delete/move workers mutate it, so a check that does not name the
// dashboard cannot hide a later write to a different file.
type rootRepo struct {
	mu    sync.Mutex
	cfg   *provisioning.Repository
	files map[string][]byte
}

func (r *rootRepo) Config() *provisioning.Repository { return r.cfg }

func (r *rootRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{}, nil
}

func (r *rootRepo) Read(_ context.Context, path, _ string) (*repository.FileInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.files[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	return &repository.FileInfo{Path: path, Data: copied}, nil
}

func (r *rootRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries := make([]repository.FileTreeEntry, 0, len(r.files))
	for path, data := range r.files {
		entries = append(entries, repository.FileTreeEntry{Path: path, Blob: true, Size: int64(len(data))})
	}
	return entries, nil
}

func (r *rootRepo) Create(_ context.Context, path, _ string, data []byte, _ string) error {
	return r.write(path, data)
}

func (r *rootRepo) Update(_ context.Context, path, _ string, data []byte, _ string) error {
	return r.write(path, data)
}

func (r *rootRepo) Write(_ context.Context, path, _ string, data []byte, _ string) error {
	return r.write(path, data)
}

func (r *rootRepo) write(path string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	copied := make([]byte, len(data))
	copy(copied, data)
	r.files[path] = copied
	return nil
}

func (r *rootRepo) Delete(_ context.Context, path, _, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.files[path]; !ok {
		return repository.ErrFileNotFound
	}
	delete(r.files, path)
	return nil
}

func (r *rootRepo) Move(_ context.Context, oldPath, newPath, _, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.files[oldPath]
	if !ok {
		return repository.ErrFileNotFound
	}
	r.files[newPath] = data
	delete(r.files, oldPath)
	return nil
}

func (r *rootRepo) read(path string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, ok := r.files[path]
	if !ok {
		return nil, false
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	return copied, true
}

func (r *rootRepo) snapshot() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.files))
	for path, data := range r.files {
		out[path] = string(data)
	}
	return out
}
