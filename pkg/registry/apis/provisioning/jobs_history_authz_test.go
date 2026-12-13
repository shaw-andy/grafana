package provisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
)

const jobHistoryNamespace = "default"

// Markers are the job-history details an editor must not learn about work in a
// folder they cannot open. They are placeholders, not credentials.
const (
	pullPathMarker       = "folders/restricted-payroll/payroll.json"
	pullNameMarker       = "payroll-dashboard"
	pullMessageMarker    = "commit message for restricted payroll sync"
	pullURLMarker        = "https://git.example/restricted/payroll/pull/17"
	pushPathMarker       = "folders/restricted-payroll/export"
	pushNameMarker       = "payroll-export-dashboard"
	pushMessageMarker    = "export commit for restricted payroll"
	deletePathMarker     = "folders/restricted-payroll/to-delete.json"
	deleteNameMarker     = "payroll-delete-dashboard"
	deleteMessageMarker  = "delete commit for restricted payroll"
	migrateNameMarker    = "payroll-migrate-dashboard"
	migrateMessageMarker = "migrate commit for restricted payroll"
	otherRepoMarker      = "other-repo-restricted-board"
	otherNamespaceMarker = "other-namespace-restricted-board"
)

func TestGitSyncJobHistoryAuthorization(t *testing.T) {
	fx := newJobHistoryAuthFixture(t)
	editor := fx.contextFor(identity.RoleEditor)
	admin := fx.contextFor(identity.RoleAdmin)

	restrictedMarkers := []string{
		pullPathMarker,
		pullNameMarker,
		pullMessageMarker,
		pullURLMarker,
		pushPathMarker,
		pushNameMarker,
		pushMessageMarker,
		deletePathMarker,
		deleteNameMarker,
		deleteMessageMarker,
		migrateNameMarker,
		migrateMessageMarker,
	}

	t.Run("editor listing repository jobs does not receive completed job history", func(t *testing.T) {
		body := fx.readJobs(t, editor, jobHistoryNamespace, "secret-repo", "")
		for _, marker := range restrictedMarkers {
			require.NotContains(t, body, marker)
		}
		require.NotContains(t, body, otherRepoMarker)
		require.NotContains(t, body, otherNamespaceMarker)

		other := fx.readJobs(t, editor, jobHistoryNamespace, "other-repo", "")
		require.NotContains(t, other, otherRepoMarker)
		for _, marker := range restrictedMarkers {
			require.NotContains(t, other, marker)
		}
	})

	t.Run("editor reading one completed job by uid does not receive its history", func(t *testing.T) {
		for _, uid := range []string{"pull-job-1", "push-job-1", "delete-job-1", "migrate-job-1"} {
			body := fx.readJobs(t, editor, jobHistoryNamespace, "secret-repo", uid)
			for _, marker := range restrictedMarkers {
				require.NotContains(t, body, marker)
			}
		}
		body := fx.readJobs(t, editor, jobHistoryNamespace, "other-repo", "other-repo-job-1")
		require.NotContains(t, body, otherRepoMarker)
	})

	t.Run("admin with historic job read still receives the same completed jobs", func(t *testing.T) {
		body := fx.readJobs(t, admin, jobHistoryNamespace, "secret-repo", "")
		for _, marker := range restrictedMarkers {
			require.Contains(t, body, marker)
		}
		require.NotContains(t, body, otherRepoMarker)
		require.NotContains(t, body, otherNamespaceMarker)

		for _, tc := range []struct {
			uid    string
			marker string
		}{
			{"pull-job-1", pullURLMarker},
			{"push-job-1", pushNameMarker},
			{"delete-job-1", deletePathMarker},
			{"migrate-job-1", migrateNameMarker},
		} {
			got := fx.readJobs(t, admin, jobHistoryNamespace, "secret-repo", tc.uid)
			require.Contains(t, got, tc.marker)
			require.NotContains(t, got, otherRepoMarker)
		}
	})

	t.Run("editor can still be authorized to create a repository job", func(t *testing.T) {
		decision := fx.authorize(t, editor, authorizer.AttributesRecord{
			Verb:            utils.VerbCreate,
			APIGroup:        provisioning.GROUP,
			APIVersion:      provisioning.VERSION,
			Resource:        provisioning.RepositoryResourceInfo.GetName(),
			Subresource:     "jobs",
			Name:            "secret-repo",
			Namespace:       jobHistoryNamespace,
			ResourceRequest: true,
		})
		require.Equal(t, authorizer.DecisionAllow, decision)
	})

	t.Run("editor is denied the historicjobs collection", func(t *testing.T) {
		decision := fx.authorize(t, editor, authorizer.AttributesRecord{
			Verb:            utils.VerbList,
			APIGroup:        provisioning.GROUP,
			APIVersion:      provisioning.VERSION,
			Resource:        provisioning.HistoricJobResourceInfo.GetName(),
			Namespace:       jobHistoryNamespace,
			ResourceRequest: true,
		})
		require.Equal(t, authorizer.DecisionDeny, decision)
	})
}

type jobHistoryAuthFixture struct {
	builder   *APIBuilder
	connector *jobsConnector
}

func newJobHistoryAuthFixture(t *testing.T) *jobHistoryAuthFixture {
	t.Helper()

	inner := &mappedAccessClient{mapper: rbac.NewMapperRegistry()}
	base := auth.NewSessionAccessChecker(inner)
	builder := &APIBuilder{
		access:           base,
		accessWithAdmin:  base.WithFallbackRole(identity.RoleAdmin),
		accessWithEditor: base.WithFallbackRole(identity.RoleEditor),
		accessWithViewer: base.WithFallbackRole(identity.RoleViewer),
	}

	lister := &historicJobLister{
		TableConvertor: rest.NewDefaultTableConvertor(provisioning.HistoricJobResourceInfo.GroupResource()),
		items:          sampleHistoricJobs(),
	}
	history, err := jobs.NewStorageBackedHistory(lister)
	require.NoError(t, err)

	// Same wiring as APIBuilder storage setup: the connector holds the checker
	// without a preset fallback, and job history is the storage-backed reader.
	connector := NewJobsConnector(nil, nil, nil, history, builder.access, nil, false, nil)
	return &jobHistoryAuthFixture{builder: builder, connector: connector}
}

func (f *jobHistoryAuthFixture) contextFor(role identity.RoleType) context.Context {
	requester := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    20,
		UserUID:   string(role) + "-user",
		OrgID:     1,
		OrgRole:   role,
		Namespace: jobHistoryNamespace,
		Permissions: map[int64]map[string][]string{
			1: permissionsForBasicRole(role),
		},
	}
	if role == identity.RoleAdmin {
		// Folder and dashboard reads are not part of the provisioning fixed roles.
		// Admins are trusted with them; the editor under test is not.
		for _, action := range []string{"dashboards:read", "folders:read"} {
			requester.Permissions[1][action] = []string{"*"}
		}
	}
	ctx := identity.WithRequester(context.Background(), requester)
	return request.WithNamespace(ctx, jobHistoryNamespace)
}

func permissionsForBasicRole(role identity.RoleType) map[string][]string {
	out := map[string][]string{}
	for _, reg := range FixedRoleRegistrations() {
		if _, ok := accesscontrol.BuiltInRolesWithParents(reg.Grants)[string(role)]; !ok {
			continue
		}
		for _, perm := range reg.Role.Permissions {
			out[perm.Action] = append(out[perm.Action], perm.Scope)
		}
	}
	return out
}

func (f *jobHistoryAuthFixture) authorize(t *testing.T, ctx context.Context, attrs authorizer.AttributesRecord) authorizer.Decision {
	t.Helper()
	decision, _, err := f.builder.GetAuthorizer().Authorize(ctx, attrs)
	require.NoError(t, err)
	return decision
}

// readJobs performs the repository jobs GET the apiserver would: authorize, and
// only then run the connector. A denial produces an empty body.
func (f *jobHistoryAuthFixture) readJobs(t *testing.T, ctx context.Context, namespace, repo, jobUID string) string {
	t.Helper()

	path := "/apis/" + provisioning.APIVERSION + "/namespaces/" + namespace + "/repositories/" + repo + "/jobs"
	if jobUID != "" {
		path += "/" + jobUID
	}
	ctx = request.WithNamespace(ctx, namespace)

	decision := f.authorize(t, ctx, authorizer.AttributesRecord{
		Verb:            utils.VerbGet,
		APIGroup:        provisioning.GROUP,
		APIVersion:      provisioning.VERSION,
		Resource:        provisioning.RepositoryResourceInfo.GetName(),
		Subresource:     "jobs",
		Name:            repo,
		Namespace:       namespace,
		ResourceRequest: true,
		Path:            path,
	})
	if decision != authorizer.DecisionAllow {
		return ""
	}

	responder := &fakeResponder{}
	handler, err := f.connector.Connect(ctx, repo, nil, responder)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if responder.object == nil {
		return ""
	}

	encoded, err := json.Marshal(responder.object)
	require.NoError(t, err)
	body := string(encoded)

	// The records returned must be the repository and namespace that were authorized.
	switch obj := responder.object.(type) {
	case *provisioning.JobList:
		for _, item := range obj.Items {
			require.Equal(t, repo, item.Spec.Repository)
			require.Equal(t, namespace, item.Namespace)
		}
	case *provisioning.Job:
		require.Equal(t, repo, obj.Spec.Repository)
		require.Equal(t, namespace, obj.Namespace)
		if jobUID != "" {
			require.Equal(t, jobUID, obj.Labels[jobs.LabelJobOriginalUID])
		}
	default:
		t.Fatalf("unexpected jobs response %T", responder.object)
	}
	return body
}

func sampleHistoricJobs() []*provisioning.HistoricJob {
	return []*provisioning.HistoricJob{
		historicJob(jobHistoryNamespace, "secret-repo", "pull-job-1", provisioning.JobSpec{
			Action:     provisioning.JobActionPull,
			Repository: "secret-repo",
			Message:    pullMessageMarker,
			Pull:       &provisioning.SyncJobOptions{Incremental: true},
		}, provisioning.JobStatus{
			State:   provisioning.JobStateSuccess,
			Message: "synced restricted payroll dashboard",
			URLs: &provisioning.RepositoryURLs{
				NewPullRequestURL: pullURLMarker,
				SourceURL:         "https://git.example/restricted/payroll/blob/main/" + pullPathMarker,
			},
			Summary: []*provisioning.JobResourceSummary{{
				Group:  "dashboard.grafana.app",
				Kind:   "Dashboard",
				Errors: []string{"failed (file: " + pullPathMarker + ", name: " + pullNameMarker + ", action: updated)"},
			}},
		}),
		historicJob(jobHistoryNamespace, "secret-repo", "push-job-1", provisioning.JobSpec{
			Action:     provisioning.JobActionPush,
			Repository: "secret-repo",
			Message:    pushMessageMarker,
			Push: &provisioning.ExportJobOptions{
				Path:   pushPathMarker,
				Folder: "restricted-payroll-folder",
				Resources: []provisioning.ResourceRef{{
					Name:  pushNameMarker,
					Kind:  "Dashboard",
					Group: "dashboard.grafana.app",
				}},
			},
		}, provisioning.JobStatus{State: provisioning.JobStateSuccess}),
		historicJob(jobHistoryNamespace, "secret-repo", "delete-job-1", provisioning.JobSpec{
			Action:     provisioning.JobActionDelete,
			Repository: "secret-repo",
			Message:    deleteMessageMarker,
			Delete: &provisioning.DeleteJobOptions{
				Paths: []string{deletePathMarker},
				Resources: []provisioning.ResourceRef{{
					Name:  deleteNameMarker,
					Kind:  "Dashboard",
					Group: "dashboard.grafana.app",
				}},
			},
		}, provisioning.JobStatus{State: provisioning.JobStateSuccess}),
		historicJob(jobHistoryNamespace, "secret-repo", "migrate-job-1", provisioning.JobSpec{
			Action:     provisioning.JobActionMigrate,
			Repository: "secret-repo",
			Message:    migrateMessageMarker,
			Migrate: &provisioning.MigrateJobOptions{
				Resources: []provisioning.ResourceRef{{
					Name:  migrateNameMarker,
					Kind:  "Dashboard",
					Group: "dashboard.grafana.app",
				}},
			},
		}, provisioning.JobStatus{State: provisioning.JobStateSuccess}),
		historicJob(jobHistoryNamespace, "other-repo", "other-repo-job-1", provisioning.JobSpec{
			Action:     provisioning.JobActionPull,
			Repository: "other-repo",
			Message:    otherRepoMarker,
		}, provisioning.JobStatus{State: provisioning.JobStateSuccess}),
		historicJob("stacks-2", "secret-repo", "other-namespace-job-1", provisioning.JobSpec{
			Action:     provisioning.JobActionPull,
			Repository: "secret-repo",
			Message:    otherNamespaceMarker,
		}, provisioning.JobStatus{State: provisioning.JobStateSuccess}),
	}
}

func historicJob(namespace, repo, uid string, spec provisioning.JobSpec, status provisioning.JobStatus) *provisioning.HistoricJob {
	return &provisioning.HistoricJob{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "historic-" + uid,
			Namespace: namespace,
			Labels: map[string]string{
				jobs.LabelRepository:     repo,
				jobs.LabelJobOriginalUID: uid,
			},
		},
		Spec:   spec,
		Status: status,
	}
}

// historicJobLister is the unified-storage list the storage-backed history reader queries.
type historicJobLister struct {
	rest.TableConvertor
	items []*provisioning.HistoricJob
}

func (l *historicJobLister) New() runtime.Object {
	return &provisioning.HistoricJob{}
}

func (l *historicJobLister) Destroy() {}

func (l *historicJobLister) NewList() runtime.Object {
	return &provisioning.HistoricJobList{}
}

func (l *historicJobLister) List(ctx context.Context, options *internalversion.ListOptions) (runtime.Object, error) {
	ns, _ := request.NamespaceFrom(ctx)
	selector := labels.Everything()
	if options != nil && options.LabelSelector != nil {
		selector = options.LabelSelector
	}
	out := &provisioning.HistoricJobList{}
	for _, item := range l.items {
		if item.Namespace != ns {
			continue
		}
		if !selector.Matches(labels.Set(item.Labels)) {
			continue
		}
		out.Items = append(out.Items, *item.DeepCopy())
	}
	return out, nil
}

// mappedAccessClient evaluates checks with the RBAC mapper the authz service uses.
// Allow and deny follow checkPermissionWithMapping for resources registered there:
// an empty name on a non-create allows the action when any scope is held, and
// SkipScope allows an empty-scope grant. Unregistered resources use the k8s-native
// action name and are allowed only when that action is granted.
type mappedAccessClient struct {
	mapper rbac.MapperRegistry
}

func (c *mappedAccessClient) Check(_ context.Context, id authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	denied := authlib.CheckResponse{Allowed: false, Zookie: authlib.NoopZookie{}}
	if err := authlib.ValidateCheckRequest(req); err != nil {
		return denied, err
	}
	requester, ok := id.(identity.Requester)
	if !ok {
		return denied, fmt.Errorf("expected identity.Requester")
	}
	if req.Namespace != "" && !authlib.NamespaceMatches(requester.GetNamespace(), req.Namespace) {
		return denied, fmt.Errorf("namespace does not match")
	}

	mapping, mapped := c.mapper.Get(req.Group, req.Resource, req.Subresource)
	var (
		action string
		okAct  bool
	)
	if mapped {
		action, okAct = mapping.Action(req.Verb)
	} else {
		action, okAct = k8sNativeAction(req.Group, req.Resource, req.Subresource, req.Verb)
	}
	if !okAct {
		return denied, fmt.Errorf("unsupported verb %s", req.Verb)
	}

	scopeMap := scopeMapFor(requester.GetPermissions()[action])
	if !mapped {
		return authlib.CheckResponse{Allowed: len(scopeMap) > 0, Zookie: authlib.NoopZookie{}}, nil
	}

	folderScoped := folder != "" && mapping.HasFolderSupport()
	if req.Name == "" && req.Verb != utils.VerbCreate && !folderScoped {
		if mapping.Scope("") == "*" {
			return authlib.CheckResponse{Allowed: scopeMap["*"], Zookie: authlib.NoopZookie{}}, nil
		}
		return authlib.CheckResponse{Allowed: len(scopeMap) > 0, Zookie: authlib.NoopZookie{}}, nil
	}
	if mapping.SkipScope(req.Verb) {
		return authlib.CheckResponse{Allowed: scopeMap[""] || scopeMap["*"], Zookie: authlib.NoopZookie{}}, nil
	}
	if !mapping.SkipWildcard() && scopeMap["*"] {
		return authlib.CheckResponse{Allowed: true, Zookie: authlib.NoopZookie{}}, nil
	}
	if req.Name != "" && scopeMap[mapping.Scope(req.Name)] {
		return authlib.CheckResponse{Allowed: true, Zookie: authlib.NoopZookie{}}, nil
	}
	return denied, nil
}

func (c *mappedAccessClient) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, authlib.NoopZookie{}, fmt.Errorf("not used")
}

func (c *mappedAccessClient) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, fmt.Errorf("not used")
}

func scopeMapFor(scopes []string) map[string]bool {
	out := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		kind, attribute, identifier := accesscontrol.SplitScope(scope)
		if kind == "*" || attribute == "*" || identifier == "*" {
			return map[string]bool{"*": true}
		}
		out[scope] = true
	}
	return out
}

// k8sNativeAction matches rbac.k8sNativeMapping.Action for resources the mapper does not register.
func k8sNativeAction(group, resource, subresource, verb string) (string, bool) {
	native, ok := map[string]string{
		utils.VerbGet:              "get",
		utils.VerbList:             "get",
		utils.VerbWatch:            "get",
		utils.VerbCreate:           "create",
		utils.VerbUpdate:           "update",
		utils.VerbPatch:            "update",
		utils.VerbDelete:           "delete",
		utils.VerbDeleteCollection: "delete",
		utils.VerbGetPermissions:   "get_permissions",
		utils.VerbSetPermissions:   "set_permissions",
	}[verb]
	if !ok {
		return "", false
	}
	prefix := group + "/" + resource
	if subresource != "" {
		prefix += "/" + subresource
	}
	return prefix + ":" + native, true
}

var (
	_ rest.Storage         = (*historicJobLister)(nil)
	_ rest.Lister          = (*historicJobLister)(nil)
	_ authlib.AccessClient = (*mappedAccessClient)(nil)
)
