package provisioning

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	dashboardV0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
)

const (
	gitSyncRepoName = "git-sync"
	gitSyncNS       = "default"
	newDashName     = "new-dash"
	newDashPath     = "new-dash.json"
)

// dashboardDocument is a new dashboard file. Its name is not an existing Grafana object.
func dashboardDocument() []byte {
	return []byte(`{
  "apiVersion": "dashboard.grafana.app/v0alpha1",
  "kind": "Dashboard",
  "metadata": {"name": "` + newDashName + `"},
  "spec": {"title": "Created through Git Sync"}
}`)
}

// editOnlyPermissions is a Viewer grant of the dashboard editor action set
// (dashboards:edit) on every dashboard, and the concrete dashboards:write action
// that action set expands to. It does not include dashboards:create, and it does
// not include folders:edit or folders:admin, which are the only action sets
// mapped to dashboard create.
func editOnlyPermissions() []accesscontrol.Permission {
	wildcard := func(action string) accesscontrol.Permission {
		kind, attribute, identifier := accesscontrol.SplitScope("dashboards:*")
		return accesscontrol.Permission{
			Action:     action,
			Scope:      "dashboards:*",
			Kind:       kind,
			Attribute:  attribute,
			Identifier: identifier,
		}
	}
	return []accesscontrol.Permission{
		wildcard("dashboards:edit"),
		wildcard("dashboards:write"),
	}
}

// editOnlyAccessClient evaluates Check with the product's verb→action mapper and
// the same scope rules as rbac.Service.checkPermissionWithMapping / getScopeMap.
// Permissions are the caller's rows. Nothing here special-cases skipDryRun.
type editOnlyAccessClient struct {
	mapper    rbac.MapperRegistry
	perms     []accesscontrol.Permission
	decisions []authzDecision
}

type authzDecision struct {
	verb    string
	name    string
	folder  string
	allowed bool
}

func (c *editOnlyAccessClient) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	allowed := c.allows(req, folder)
	c.decisions = append(c.decisions, authzDecision{
		verb:    req.Verb,
		name:    req.Name,
		folder:  folder,
		allowed: allowed,
	})
	return authlib.CheckResponse{Allowed: allowed}, nil
}

func (c *editOnlyAccessClient) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, nil, nil
}

func (c *editOnlyAccessClient) allows(req authlib.CheckRequest, folder string) bool {
	mapping, ok := c.mapper.Get(req.Group, req.Resource, req.Subresource)
	if !ok {
		return false
	}
	action, ok := mapping.Action(req.Verb)
	if !ok {
		return false
	}
	sets := mapping.ActionSets(req.Verb)
	var matched []accesscontrol.Permission
	for _, perm := range c.perms {
		// permission_query.sql matches p.action IN (action sets..., concrete action).
		if perm.Action == action || containsString(sets, perm.Action) {
			matched = append(matched, perm)
		}
	}
	return mappingAllows(mapping, req.Verb, req.Name, folder, scopeMapLikeRBAC(matched))
}

func (c *editOnlyAccessClient) allowed(verb, name, folder string) bool {
	for _, d := range c.decisions {
		if d.allowed && d.verb == verb && d.name == name && d.folder == folder {
			return true
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// scopeMapLikeRBAC is getScopeMap (pkg/services/authz/rbac/service.go).
func scopeMapLikeRBAC(permissions []accesscontrol.Permission) map[string]bool {
	permMap := make(map[string]bool, len(permissions))
	for _, perm := range permissions {
		if perm.Kind == "" && perm.Scope != "" {
			perm.Kind, perm.Attribute, perm.Identifier = accesscontrol.SplitScope(perm.Scope)
		}
		if perm.Kind == "settings" && perm.Attribute != "*" {
			if perm.Identifier == "*" {
				permMap["settings:uid:"+perm.Attribute] = true
			}
			continue
		}
		if perm.Kind == "*" || perm.Attribute == "*" || perm.Identifier == "*" {
			return map[string]bool{"*": true}
		}
		permMap[perm.Scope] = true
	}
	return permMap
}

// mappingAllows is checkPermissionWithMapping (pkg/services/authz/rbac/service.go).
// Ancestor walking is not needed: a wildcard scope allows before that walk, and a
// direct folders:uid:<parent> grant is what the walk checks first.
func mappingAllows(t rbac.Mapping, verb, name, parent string, scopeMap map[string]bool) bool {
	folderScoped := parent != "" && t.HasFolderSupport()
	if name == "" && verb != utils.VerbCreate && !folderScoped {
		if t.Scope("") == "*" {
			return scopeMap["*"]
		}
		return len(scopeMap) > 0
	}
	if t.SkipScope(verb) {
		return scopeMap[""]
	}
	if t.HasFolderSupport() && parent == "" && (verb == utils.VerbCreate || t.Resource() == "variables") {
		parent = accesscontrol.GeneralFolderUID
	}
	if !t.SkipWildcard() && scopeMap["*"] {
		return true
	}
	if name != "" && scopeMap[t.Scope(name)] {
		return true
	}
	if !t.HasFolderSupport() {
		return false
	}
	if parent == "" {
		return false
	}
	return scopeMap["folders:uid:"+parent]
}

// scriptedDashboardClient is the apiserver dynamic client the parser and Run use.
// Dry-run calls are not persisted. A real Create is the Grafana write.
type scriptedDashboardClient struct {
	gets        []getOutcome
	getN        int
	realUpdate  error
	realCreates []persistCall
}

type getOutcome struct {
	obj *unstructured.Unstructured
	err error
}

type persistCall struct {
	obj       *unstructured.Unstructured
	requester identity.Requester
}

func (c *scriptedDashboardClient) Get(_ context.Context, _ string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(c.gets) == 0 {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "dashboard.grafana.app", Resource: "dashboards"}, newDashName)
	}
	idx := c.getN
	if idx >= len(c.gets) {
		idx = len(c.gets) - 1
	}
	c.getN++
	outcome := c.gets[idx]
	if outcome.obj == nil {
		return nil, outcome.err
	}
	return outcome.obj.DeepCopy(), outcome.err
}

func (c *scriptedDashboardClient) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) == 0 {
		requester, _ := identity.GetRequester(ctx)
		c.realCreates = append(c.realCreates, persistCall{obj: obj.DeepCopy(), requester: requester})
	}
	return obj.DeepCopy(), nil
}

func (c *scriptedDashboardClient) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if len(opts.DryRun) == 0 && c.realUpdate != nil {
		return nil, c.realUpdate
	}
	return obj.DeepCopy(), nil
}

func (c *scriptedDashboardClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "updatestatus")
}

func (c *scriptedDashboardClient) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "delete")
}

func (c *scriptedDashboardClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "deletecollection")
}

func (c *scriptedDashboardClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "list")
}

func (c *scriptedDashboardClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "watch")
}

func (c *scriptedDashboardClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "patch")
}

func (c *scriptedDashboardClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "apply")
}

func (c *scriptedDashboardClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewMethodNotSupported(schema.GroupResource{Resource: "dashboards"}, "applystatus")
}

type repoWrites struct {
	creates [][]byte
	updates [][]byte
}

type saveResult struct {
	responder *fakeResponder
	client    *scriptedDashboardClient
	repo      *repoWrites
	access    *editOnlyAccessClient
}

func notFoundDash() error {
	return apierrors.NewNotFound(schema.GroupResource{Group: "dashboard.grafana.app", Resource: "dashboards"}, newDashName)
}

func managedDash() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "dashboard.grafana.app/v0alpha1",
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":      newDashName,
			"namespace": gitSyncNS,
			"annotations": map[string]any{
				utils.AnnoKeyManagerKind:     string(utils.ManagerKindRepo),
				utils.AnnoKeyManagerIdentity: gitSyncRepoName,
			},
		},
	}}
}

func gitSyncRepo() *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: gitSyncRepoName, Namespace: gitSyncNS},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitRepositoryType,
			Git:  &provisioning.GitRepositoryConfig{Branch: "main"},
			// Direct-write workflow. An empty ref targets this branch.
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Sync:      provisioning.SyncOptions{Enabled: true},
		},
	}
}

// saveDashboard sends POST or PUT to the files connector the way the subresource does
// after the route authorizer has allowed it. skipDryRun is the query parameter.
func saveDashboard(t *testing.T, method string, skipDryRun bool, gets []getOutcome, realUpdate error) saveResult {
	t.Helper()

	accessClient := &editOnlyAccessClient{
		mapper: rbac.NewMapperRegistry(),
		perms:  editOnlyPermissions(),
	}
	// Writes fall back to the Editor role. The caller is a Viewer, so the fallback
	// does not grant create or update; only the explicit permissions do.
	session := auth.NewSessionAccessChecker(accessClient)
	filesAccess := auth.NewVerbAwareAccessChecker(
		session.WithFallbackRole(identity.RoleViewer),
		session.WithFallbackRole(identity.RoleEditor),
	)

	dashClient := &scriptedDashboardClient{gets: gets, realUpdate: realUpdate}
	gvr := dashboardV0.DashboardResourceInfo.GroupVersionResource()
	gvk := dashboardV0.DashboardResourceInfo.GroupVersionKind()

	resourceClients := resources.NewMockResourceClients(t)
	resourceClients.On("ForKind", mock.Anything, gvk).Return(dashClient, gvr, nil).Maybe()
	resourceClients.On("SupportedResources").Return(resources.SupportedProvisioningResources).Maybe()
	resourceClients.On("Folder", mock.Anything).Return(dashClient, resources.FolderKind, nil).Maybe()

	factory := resources.NewMockClientFactory(t)
	factory.On("Clients", mock.Anything, gitSyncNS).Return(resourceClients, nil).Maybe()

	writes := &repoWrites{}
	rw := repository.NewMockReaderWriter(t)
	cfg := gitSyncRepo()
	rw.On("Config").Return(cfg).Maybe()
	rw.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			writes.creates = append(writes.creates, append([]byte(nil), args.Get(3).([]byte)...))
		}).Return(nil).Maybe()
	rw.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			writes.updates = append(writes.updates, append([]byte(nil), args.Get(3).([]byte)...))
		}).Return(nil).Maybe()
	rw.On("Read", mock.Anything, mock.Anything, mock.Anything).Return(nil, repository.ErrFileNotFound).Maybe()

	connector := NewFilesConnector(
		&fakeRepoGetter{repo: rw},
		resources.NewParserFactory(factory, false),
		factory,
		filesAccess,
		false,
		0,
	)

	query := ""
	if skipDryRun {
		query = "?skipDryRun=true"
	}
	req := httptest.NewRequest(method, "/"+gitSyncRepoName+"/files/"+newDashPath+query, strings.NewReader(string(dashboardDocument())))
	req.Header.Set("Content-Type", "application/json")

	viewer := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserUID:   "viewer-user",
		UserID:    7,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: gitSyncNS,
		Login:     "viewer",
		Name:      "Viewer",
	}
	ctx := identity.WithRequester(context.Background(), viewer)
	responder := &fakeResponder{}
	connector.handleRequest(ctx, gitSyncRepoName, req, responder, &logging.NoOpLogger{})

	return saveResult{responder: responder, client: dashClient, repo: writes, access: accessClient}
}

func savedName(t *testing.T, data []byte) string {
	t.Helper()
	obj := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &obj), "repository payload must be the saved dashboard JSON")
	u := &unstructured.Unstructured{Object: obj}
	return u.GetName()
}

func folderOf(obj *unstructured.Unstructured) string {
	meta, err := utils.MetaAccessor(obj)
	if err != nil || meta == nil {
		return ""
	}
	return meta.GetFolder()
}

// assertPersistedWasAuthorized fails when a Grafana create or a new repository file
// is not the object that was authorized for create. An update authorization does
// not cover either write.
func assertPersistedWasAuthorized(t *testing.T, result saveResult) {
	t.Helper()
	for _, data := range result.repo.creates {
		name := savedName(t, data)
		require.Truef(t, result.access.allowed(utils.VerbCreate, name, ""),
			"repository create of %q was not authorized as create on that name; decisions=%+v", name, result.access.decisions)
	}
	for _, call := range result.client.realCreates {
		name := call.obj.GetName()
		folder := folderOf(call.obj)
		require.Truef(t, result.access.allowed(utils.VerbCreate, name, folder),
			"grafana create of %q in folder %q was not authorized as create; decisions=%+v", name, folder, result.access.decisions)
		require.Truef(t, identity.IsProvisioningServiceIdentity(call.requester),
			"grafana create of %q ran as %v, not the provisioning identity", name, call.requester)
	}
}

func assertNothingWritten(t *testing.T, result saveResult) {
	t.Helper()
	require.Emptyf(t, result.repo.creates, "repository create ran before authorization refused the save: %s", result.repo.creates)
	require.Emptyf(t, result.repo.updates, "repository update ran before authorization refused the save: %s", result.repo.updates)
	require.Emptyf(t, result.client.realCreates, "grafana create ran: %+v", result.client.realCreates)
	assertPersistedWasAuthorized(t, result)
}

func TestGitSyncFilesSubresourceAllowsSignedInCaller(t *testing.T) {
	b := &APIBuilder{}
	for _, verb := range []string{"create", "update"} {
		decision, _, err := b.authorizeRepositorySubresource(context.Background(), authorizer.AttributesRecord{
			Subresource: "files",
			Verb:        verb,
			Name:        gitSyncRepoName,
			Namespace:   gitSyncNS,
		})
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision, "files %s is allowed before per-resource checks", verb)
	}
}

func TestGitSyncSkipDryRun_PostNewDashboardAuthorizedAsUpdate(t *testing.T) {
	// The Grafana object does not exist. Every lookup, including one a fix adds
	// before authorization and one Run does again, reports that.
	result := saveDashboard(t, http.MethodPost, true, []getOutcome{{err: notFoundDash()}}, notFoundDash())

	require.Error(t, result.responder.err, "a viewer with dashboard edit but not create must not save a new dashboard; decisions=%+v", result.access.decisions)
	require.Truef(t, apierrors.IsForbidden(result.responder.err), "refusal must be authorization, got %v", result.responder.err)
	assertNothingWritten(t, result)
}

func TestGitSyncSkipDryRun_PutNewDashboardAuthorizedAsUpdate(t *testing.T) {
	result := saveDashboard(t, http.MethodPut, true, []getOutcome{{err: notFoundDash()}}, notFoundDash())

	require.Error(t, result.responder.err, "PUT of a missing dashboard must be refused; decisions=%+v", result.access.decisions)
	require.Truef(t, apierrors.IsForbidden(result.responder.err), "refusal must be authorization, got %v", result.responder.err)
	assertNothingWritten(t, result)
}

func TestGitSyncSkipDryRun_DisappearingObjectMustNotCreate(t *testing.T) {
	// First lookup sees the dashboard, so an authorization check made from that
	// lookup is an update, which this viewer holds. A later lookup, the one Run
	// uses, finds it gone. Update then returns NotFound. The save must not fall
	// through to create: create was not authorized, and a second lookup must not
	// change the authorized action.
	result := saveDashboard(t, http.MethodPut, true, []getOutcome{
		{obj: managedDash()},
		{err: notFoundDash()},
	}, notFoundDash())

	require.Emptyf(t, result.client.realCreates, "update authorized for %q must not create it after a later lookup; decisions=%+v err=%v", newDashName, result.access.decisions, result.responder.err)
	for _, data := range result.repo.updates {
		name := savedName(t, data)
		require.Truef(t, result.access.allowed(utils.VerbUpdate, name, "") || result.access.allowed(utils.VerbCreate, name, ""),
			"repository update of %q was not the authorized object; decisions=%+v", name, result.access.decisions)
	}
	assertPersistedWasAuthorized(t, result)
	if result.responder.err != nil && len(result.client.realCreates) == 0 {
		require.Truef(t,
			apierrors.IsForbidden(result.responder.err) || apierrors.IsNotFound(result.responder.err) || strings.Contains(result.responder.err.Error(), "authorize"),
			"save failed before the create fallback could be observed: %v", result.responder.err)
	}
}

func TestGitSyncSkipDryRun_DryRunRequiresCreateForMissingDashboard(t *testing.T) {
	// Without skipDryRun the dry run sees that the object is missing and the save
	// is authorized as create. This viewer fails that check, and nothing is written.
	result := saveDashboard(t, http.MethodPost, false, []getOutcome{{err: notFoundDash()}}, notFoundDash())

	require.Error(t, result.responder.err)
	require.Truef(t, apierrors.IsForbidden(result.responder.err), "dry run must refuse create, got %v", result.responder.err)
	assertNothingWritten(t, result)
}

func TestGitSyncSkipDryRun_ExistingDashboardUpdateStillAllowed(t *testing.T) {
	// The object exists for every lookup. Edit permission is enough to update it,
	// including when dry run is skipped.
	result := saveDashboard(t, http.MethodPut, true, []getOutcome{{obj: managedDash()}}, nil)

	require.NoError(t, result.responder.err, "decisions=%+v", result.access.decisions)
	require.NotZero(t, result.responder.statusCode)
	require.Empty(t, result.client.realCreates)
	require.NotEmpty(t, result.repo.updates)
	for _, data := range result.repo.updates {
		require.Equal(t, newDashName, savedName(t, data))
		require.True(t, result.access.allowed(utils.VerbUpdate, newDashName, ""))
	}
}

var _ dynamic.ResourceInterface = (*scriptedDashboardClient)(nil)
