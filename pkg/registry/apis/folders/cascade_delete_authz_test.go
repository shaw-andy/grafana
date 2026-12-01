package folders

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	apirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authlib "github.com/grafana/authlib/types"
	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	dashv2beta1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v2beta1"
	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/cleaner"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// folderDeleteRBAC is the access client the cascade calls before it deletes a folder.
// Decisions follow the in-process authz service: verb to action via the RBAC mapper,
// then checkPermissionWithMapping (direct scope, then folder inheritance). A service
// identity is decided by authlib CheckServicePermissions and does not consult the user,
// matching authlib ClientImpl.Check.
type folderDeleteRBAC struct {
	mapper     rbac.MapperRegistry
	userUID    string
	grants     map[string]map[string]struct{}
	parents    map[string]string
	trace      *authzTrace
	afterCheck func(req authlib.CheckRequest, folder string, allowed, direct bool)
}

func newFolderDeleteRBAC(user identity.Requester, parents map[string]string, trace *authzTrace) *folderDeleteRBAC {
	return &folderDeleteRBAC{
		mapper:  rbac.NewMapperRegistry(),
		userUID: user.GetUID(),
		grants:  map[string]map[string]struct{}{},
		parents: parents,
		trace:   trace,
	}
}

func (c *folderDeleteRBAC) grant(action string, folderUIDs ...string) {
	scopes := c.grants[action]
	if scopes == nil {
		scopes = map[string]struct{}{}
		c.grants[action] = scopes
	}
	for _, uid := range folderUIDs {
		scopes["folders:uid:"+uid] = struct{}{}
	}
}

func (c *folderDeleteRBAC) Check(_ context.Context, info authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	res := authzlib.CheckServicePermissions(info, req.Group, req.Resource, req.Verb)
	var allowed, direct bool
	switch {
	case res.ServiceCall:
		allowed = res.Allowed
	case !res.Allowed:
		allowed = false
	default:
		allowed, direct = c.userAllowed(info, req, folder)
	}
	if c.trace != nil {
		c.trace.addCheck(info.GetUID(), req, folder, allowed, direct)
	}
	if c.afterCheck != nil {
		c.afterCheck(req, folder, allowed, direct)
	}
	return authlib.CheckResponse{Allowed: allowed}, nil
}

func (c *folderDeleteRBAC) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, apierrors.NewInternalError(errBatchUnused)
}

func (c *folderDeleteRBAC) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(string, string) bool { return false }, authlib.NoopZookie{}, errBatchUnused
}

// userAllowed reports whether the signed-in user may perform req. The direct result
// is true when the grant names this object, so a later parent change does not void it.
func (c *folderDeleteRBAC) userAllowed(info authlib.AuthInfo, req authlib.CheckRequest, folder string) (allowed bool, direct bool) {
	if info == nil || info.GetUID() != c.userUID {
		return false, false
	}
	mapping, ok := c.mapper.Get(req.Group, req.Resource, req.Subresource)
	if !ok {
		return false, false
	}
	action, ok := mapping.Action(req.Verb)
	if !ok {
		return false, false
	}
	scopes := map[string]struct{}{}
	for _, candidate := range append([]string{action}, mapping.ActionSets(req.Verb)...) {
		for scope := range c.grants[candidate] {
			scopes[scope] = struct{}{}
		}
	}
	if !mapping.SkipWildcard() {
		if _, ok := scopes["*"]; ok {
			return true, true
		}
	}
	if mapping.SkipScope(req.Verb) {
		_, ok := scopes[""]
		return ok || len(scopes) > 0, true
	}
	if req.Name != "" {
		if _, ok := scopes[mapping.Scope(req.Name)]; ok {
			return true, true
		}
	}
	if !mapping.HasFolderSupport() {
		return false, false
	}
	return c.inherits(scopes, folder), false
}

// inherits matches rbac.Service.checkInheritedPermissions: the parent folder's
// folders:uid scope, then that folder's ancestors. The scope prefix is folders:uid
// regardless of the action being checked.
func (c *folderDeleteRBAC) inherits(scopes map[string]struct{}, folder string) bool {
	if folder == "" {
		return false
	}
	if _, ok := scopes["folders:uid:"+folder]; ok {
		return true
	}
	seen := map[string]struct{}{}
	for parent := c.parents[folder]; parent != ""; parent = c.parents[parent] {
		if _, ok := seen[parent]; ok {
			return false
		}
		seen[parent] = struct{}{}
		if _, ok := scopes["folders:uid:"+parent]; ok {
			return true
		}
	}
	return false
}

var errBatchUnused = apierrors.NewBadRequest("batch check is not the cascade preflight")

// userBoundFolderStorage is the folder store the cascade writes to. Delete and Update
// authorize the identity in the context the way the unified resource server does:
// authlib short-circuits a service identity to its token, and a user is checked with
// the same RBAC decision as the preflight. The service token includes folder.grafana.app:*,
// so a cascade that has switched to the service identity is allowed through here.
type userBoundFolderStorage struct {
	*fakeFolderStorage
	rbac  *folderDeleteRBAC
	trace *authzTrace
}

func (s *userBoundFolderStorage) Delete(ctx context.Context, name string, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions) (runtime.Object, bool, error) {
	parent := folderParent(s.existing[name])
	if err := s.authorize(ctx, name, parent, utils.VerbDelete); err != nil {
		return nil, false, err
	}
	obj, async, err := s.fakeFolderStorage.Delete(ctx, name, deleteValidation, options)
	if err != nil {
		return obj, async, err
	}
	if options == nil || len(options.DryRun) == 0 {
		s.trace.addMutation("folder-delete", name, parent)
	}
	return obj, async, err
}

func (s *userBoundFolderStorage) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, createValidation rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, forceAllowCreate bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	parent := folderParent(s.existing[name])
	if err := s.authorize(ctx, name, parent, utils.VerbUpdate); err != nil {
		return nil, false, err
	}
	obj, created, err := s.fakeFolderStorage.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
	if err != nil {
		return obj, created, err
	}
	if updated, ok := obj.(*foldersv1.Folder); ok && updated.Labels[folderTerminatingLabel] == folderTerminatingLabelValue && (options == nil || len(options.DryRun) == 0) {
		s.trace.addMutation("stamp", name, parent)
	}
	return obj, created, err
}

func (s *userBoundFolderStorage) authorize(ctx context.Context, name, parent, verb string) error {
	requester, err := identity.GetRequester(ctx)
	if err != nil {
		return err
	}
	gvr := foldersv1.FolderResourceInfo.GroupVersionResource()
	res := authzlib.CheckServicePermissions(requester, gvr.Group, gvr.Resource, verb)
	req := authlib.CheckRequest{Namespace: "default", Verb: verb, Group: gvr.Group, Resource: gvr.Resource, Name: name}
	var allowed, direct bool
	switch {
	case res.ServiceCall:
		allowed = res.Allowed
	case !res.Allowed:
		allowed = false
	default:
		allowed, direct = s.rbac.userAllowed(requester, req, parent)
	}
	s.trace.addCheck(requester.GetUID(), req, parent, allowed, direct)
	if !allowed {
		return apierrors.NewForbidden(gvr.GroupResource(), name, folder.ErrAccessDenied)
	}
	return nil
}

func folderParent(fol *foldersv1.Folder) string {
	if fol == nil || fol.Annotations == nil {
		return ""
	}
	return fol.Annotations[utils.AnnoKeyFolder]
}

type authzEvent struct {
	check     bool
	subject   string
	verb      string
	group     string
	resource  string
	name      string
	folderArg string
	allowed   bool
	direct    bool

	action string
	folder string
	parent string
}

type authzTrace struct {
	events []authzEvent
}

func (t *authzTrace) addCheck(subject string, req authlib.CheckRequest, folderArg string, allowed, direct bool) {
	t.events = append(t.events, authzEvent{
		check: true, subject: subject, verb: req.Verb, group: req.Group, resource: req.Resource,
		name: req.Name, folderArg: folderArg, allowed: allowed, direct: direct,
	})
}

func (t *authzTrace) addMutation(action, folder, parent string) {
	t.events = append(t.events, authzEvent{action: action, folder: folder, parent: parent})
}

func (t *authzTrace) mutations() []authzEvent {
	var out []authzEvent
	for _, ev := range t.events {
		if !ev.check {
			out = append(out, ev)
		}
	}
	return out
}

// requireAuthorized fails when a folder is stamped or deleted, or when anything stored in
// it is deleted, unless an earlier folders:delete check for that same folder name was
// allowed for the signed-in user. A direct grant names the folder. An inherited grant
// counts only when the parent passed to the check is still the folder's parent.
func (t *authzTrace) requireAuthorized(tst *testing.T, userUID string) {
	tst.Helper()
	gvr := foldersv1.FolderResourceInfo.GroupVersionResource()
	for i, ev := range t.events {
		if ev.check {
			continue
		}
		if !t.covers(userUID, gvr, ev.folder, ev.parent, i) {
			tst.Fatalf("%s on %q (parent %q) was not preceded by an allowed folders:delete check for that folder as %s", ev.action, ev.folder, ev.parent, userUID)
		}
	}
}

func (t *authzTrace) covers(userUID string, gvr schema.GroupVersionResource, folder, parent string, before int) bool {
	for _, ev := range t.events[:before] {
		if !ev.check || ev.subject != userUID || !ev.allowed {
			continue
		}
		if ev.verb != utils.VerbDelete || ev.group != gvr.Group || ev.resource != gvr.Resource || ev.name != folder {
			continue
		}
		// A grant on the folder itself still applies after a move. An inherited
		// grant applies only while the parent given to the check is still the parent.
		if ev.direct || ev.folderArg == parent {
			return true
		}
	}
	return false
}

type recordingRegistry struct {
	kind  string
	trace *authzTrace
	store *userBoundFolderStorage
	uids  []string
}

func (r *recordingRegistry) DeleteInFolders(_ context.Context, _ int64, folderUIDs []string, _ identity.Requester) error {
	for _, uid := range folderUIDs {
		r.uids = append(r.uids, uid)
		r.trace.addMutation(r.kind, uid, folderParent(r.store.existing[uid]))
	}
	return nil
}

func (r *recordingRegistry) CountInFolders(context.Context, int64, []string, identity.Requester) (int64, error) {
	return 0, nil
}

func (r *recordingRegistry) Kind() string { return r.kind }

type cascadeFixture struct {
	user    *identity.StaticRequester
	store   *userBoundFolderStorage
	rbac    *folderDeleteRBAC
	trace   *authzTrace
	dash    *dynamicfake.FakeDynamicClient
	vars    *dynamicfake.FakeDynamicClient
	dashGVR schema.GroupVersionResource
	varGVR  schema.GroupVersionResource
	alerts  *recordingRegistry
	panels  *recordingRegistry
	cascade *cascadeDeleteStorage
}

func newCascadeFixture(t *testing.T, folders []*foldersv1.Folder, parents map[string]string, dashboards, variables map[string]string) *cascadeFixture {
	t.Helper()
	user := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "editor",
		OrgID:     1,
		Namespace: "default",
		// Session logins have no access token. AccessClaimsHook fills delegated
		// permissions from the service identity so the folder authorizer can run.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
	trace := &authzTrace{}
	rbac := newFolderDeleteRBAC(user, parents, trace)
	existing := map[string]*foldersv1.Folder{}
	for _, fol := range folders {
		existing[fol.Name] = fol
	}
	store := &userBoundFolderStorage{fakeFolderStorage: &fakeFolderStorage{existing: existing}, rbac: rbac, trace: trace}

	dashGVR := dashv1.DashboardResourceInfo.GroupVersionResource()
	varGVR := dashv2beta1.VariableResourceInfo.GroupVersionResource()
	var dashObjs []runtime.Object
	dashFolder := map[string]string{}
	for folderUID, name := range dashboards {
		dashObjs = append(dashObjs, unstructuredDashboard("default", name))
		dashFolder[name] = folderUID
	}
	var varObjs []runtime.Object
	varFolder := map[string]string{}
	for folderUID, name := range variables {
		varObjs = append(varObjs, unstructuredVariable("default", name))
		varFolder[name] = folderUID
	}
	dashDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{dashGVR: "DashboardList"}, dashObjs...)
	varDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{varGVR: "VariableList"}, varObjs...)
	dashDyn.PrependReactor("delete", "dashboards", func(action k8stesting.Action) (bool, runtime.Object, error) {
		name := action.(k8stesting.DeleteAction).GetName()
		folderUID := dashFolder[name]
		trace.addMutation("dashboard-delete", folderUID, folderParent(store.existing[folderUID]))
		return false, nil, nil
	})
	varDyn.PrependReactor("delete", "variables", func(action k8stesting.Action) (bool, runtime.Object, error) {
		name := action.(k8stesting.DeleteAction).GetName()
		folderUID := varFolder[name]
		trace.addMutation("variable-delete", folderUID, folderParent(store.existing[folderUID]))
		return false, nil, nil
	})

	alerts := &recordingRegistry{kind: "alert-rules", trace: trace, store: store}
	panels := &recordingRegistry{kind: "library-panels", trace: trace, store: store}
	searcher := &fakeCascadeSearcher{
		childrenByParent:   invertParents(parents),
		dashboardsByFolder: invertOne(dashboards),
		variablesByFolder:  invertOne(variables),
	}
	cascade := &cascadeDeleteStorage{
		Storage:         store,
		searcher:        searcher,
		accessClient:    rbac,
		contentsDeleter: cleaner.NewContentsCleaner(alerts, panels),
		dashboardClient: func(context.Context) (*dynamic.NamespaceableResourceInterface, error) {
			c := dashDyn.Resource(dashGVR)
			return &c, nil
		},
		variableClient: func(context.Context) (*dynamic.NamespaceableResourceInterface, error) {
			c := varDyn.Resource(varGVR)
			return &c, nil
		},
	}
	return &cascadeFixture{
		user: user, store: store, rbac: rbac, trace: trace,
		dash: dashDyn, vars: varDyn, dashGVR: dashGVR, varGVR: varGVR,
		alerts: alerts, panels: panels, cascade: cascade,
	}
}

func (f *cascadeFixture) ctx() context.Context {
	ctx := apirequest.WithNamespace(context.Background(), "default")
	return identity.WithRequester(ctx, f.user)
}

func (f *cascadeFixture) objectExists(t *testing.T, client *dynamicfake.FakeDynamicClient, gvr schema.GroupVersionResource, name string) {
	t.Helper()
	_, err := client.Resource(gvr).Namespace("default").Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err, "%s %s should still exist", gvr.Resource, name)
}

func invertParents(parents map[string]string) map[string][]string {
	out := map[string][]string{}
	for uid, parent := range parents {
		if parent == "" {
			continue
		}
		out[parent] = append(out[parent], uid)
	}
	return out
}

func invertOne(pairs map[string]string) map[string][]string {
	out := map[string][]string{}
	for folderUID, name := range pairs {
		out[folderUID] = append(out[folderUID], name)
	}
	return out
}

func nestedFolder(name, parent string) *foldersv1.Folder {
	fol := &foldersv1.Folder{}
	fol.Name = name
	if parent != "" {
		fol.Annotations = map[string]string{utils.AnnoKeyFolder: parent}
	}
	return fol
}

func grantContents(fix *cascadeFixture, uids ...string) {
	fix.rbac.grant("folders:write", uids...)
	fix.rbac.grant("alert.rules:delete", uids...)
	fix.rbac.grant("variables:delete", uids...)
}

func TestCascadeDelete_MissingFolderDeleteDoesNotRemoveNestedFolder(t *testing.T) {
	parents := map[string]string{"root": "", "child": "root", "leaf": "child"}
	dashboards := map[string]string{"root": "dash-root", "child": "dash-child"}
	variables := map[string]string{"child": "var-child"}

	for _, variablesOn := range []bool{false, true} {
		t.Run(variablesLabel(variablesOn), func(t *testing.T) {
			setOpenFeatureToggles(t, map[string]bool{
				featuremgmt.FlagKubernetesFolderCascadeDelete:   true,
				featuremgmt.FlagGrafanaDashboardGlobalVariables: variablesOn,
			})
			folders := []*foldersv1.Folder{nestedFolder("root", ""), nestedFolder("child", "root"), nestedFolder("leaf", "child")}
			fix := newCascadeFixture(t, folders, parents, dashboards, variables)
			// Write and alert-rule delete are what the preflight already checks. Folder
			// delete is granted on an unrelated folder so a check against the wrong name
			// cannot authorize root, child, or leaf. variables:delete is granted so the
			// variables preflight, when enabled, is not what stops the cascade.
			grantContents(fix, "root", "child", "leaf")
			fix.rbac.grant("folders:delete", "unrelated")

			_, _, err := fix.cascade.Delete(fix.ctx(), "root", nil, forceDelete())
			require.Error(t, err)
			require.True(t, apierrors.IsForbidden(err), "got %v", err)
			require.Empty(t, fix.trace.mutations())
			require.Contains(t, fix.store.existing, "root")
			require.Contains(t, fix.store.existing, "child")
			require.Contains(t, fix.store.existing, "leaf")
			require.Empty(t, fix.store.stamped)
			require.Empty(t, fix.alerts.uids)
			require.Empty(t, fix.panels.uids)
			fix.objectExists(t, fix.dash, fix.dashGVR, "dash-root")
			fix.objectExists(t, fix.dash, fix.dashGVR, "dash-child")
			fix.objectExists(t, fix.vars, fix.varGVR, "var-child")
		})
	}
}

func TestCascadeDelete_FolderDeleteOnAncestorAuthorizesNestedFolder(t *testing.T) {
	setOpenFeatureToggles(t, map[string]bool{
		featuremgmt.FlagKubernetesFolderCascadeDelete:   true,
		featuremgmt.FlagGrafanaDashboardGlobalVariables: true,
	})
	folders := []*foldersv1.Folder{nestedFolder("root", ""), nestedFolder("child", "root"), nestedFolder("leaf", "child")}
	parents := map[string]string{"root": "", "child": "root", "leaf": "child"}
	fix := newCascadeFixture(t, folders, parents, map[string]string{"child": "dash-child"}, map[string]string{"child": "var-child"})
	grantContents(fix, "root", "child", "leaf")
	// The only folders:delete grant is on the root. Child and leaf are allowed through
	// inheritance when the check names them and passes their current parent.
	fix.rbac.grant("folders:delete", "root")

	_, _, err := fix.cascade.Delete(fix.ctx(), "root", nil, forceDelete())
	require.NoError(t, err)
	fix.trace.requireAuthorized(t, fix.user.GetUID())
	require.NotContains(t, fix.store.existing, "root")
	require.NotContains(t, fix.store.existing, "child")
	require.NotContains(t, fix.store.existing, "leaf")
	_, err = fix.dash.Resource(fix.dashGVR).Namespace("default").Get(context.Background(), "dash-child", metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err))
	_, err = fix.vars.Resource(fix.varGVR).Namespace("default").Get(context.Background(), "var-child", metav1.GetOptions{})
	require.True(t, apierrors.IsNotFound(err))
	require.ElementsMatch(t, []string{"root", "child", "leaf"}, fix.alerts.uids)
	require.ElementsMatch(t, []string{"root", "child", "leaf"}, fix.panels.uids)
}

func TestCascadeDelete_FolderDeleteDecisionMustMatchParentAtDelete(t *testing.T) {
	setOpenFeatureToggles(t, map[string]bool{
		featuremgmt.FlagKubernetesFolderCascadeDelete:   true,
		featuremgmt.FlagGrafanaDashboardGlobalVariables: true,
	})
	folders := []*foldersv1.Folder{
		nestedFolder("root", ""),
		nestedFolder("victim", "root"),
		nestedFolder("bystander", "closed"),
	}
	parents := map[string]string{"root": "", "victim": "root", "bystander": "closed"}
	fix := newCascadeFixture(t, folders, parents, map[string]string{"victim": "dash-victim", "bystander": "dash-bystander"}, map[string]string{"victim": "var-victim"})
	grantContents(fix, "root", "victim", "bystander")
	fix.rbac.grant("folders:delete", "root")

	// The first listing of root's children is victim. A later listing is bystander,
	// which does not inherit the root grant. While the folders:delete check for victim
	// is in flight, victim's stored parent becomes "closed", so a decision made against
	// "root" no longer describes the object that would be deleted.
	searcher := fix.cascade.searcher.(*fakeCascadeSearcher)
	fix.cascade.searcher = &shiftingChildSearcher{fakeCascadeSearcher: searcher}
	fix.rbac.afterCheck = func(req authlib.CheckRequest, _ string, allowed, _ bool) {
		if !allowed || req.Verb != utils.VerbDelete || req.Resource != foldersv1.FolderResourceInfo.GroupVersionResource().Resource || req.Name != "victim" {
			return
		}
		fol := fix.store.existing["victim"]
		if fol.Annotations == nil {
			fol.Annotations = map[string]string{}
		}
		fol.Annotations[utils.AnnoKeyFolder] = "closed"
		fix.rbac.parents["victim"] = "closed"
	}

	_, _, err := fix.cascade.Delete(fix.ctx(), "root", nil, forceDelete())
	require.Error(t, err)
	require.True(t, apierrors.IsForbidden(err) || apierrors.IsConflict(err), "got %v", err)
	require.Empty(t, fix.trace.mutations())
	require.Contains(t, fix.store.existing, "root")
	require.Contains(t, fix.store.existing, "victim")
	require.Contains(t, fix.store.existing, "bystander")
	require.Empty(t, fix.store.stamped)
	require.Empty(t, fix.alerts.uids)
	require.Empty(t, fix.panels.uids)
	fix.objectExists(t, fix.dash, fix.dashGVR, "dash-victim")
	fix.objectExists(t, fix.dash, fix.dashGVR, "dash-bystander")
	fix.objectExists(t, fix.vars, fix.varGVR, "var-victim")
}

// shiftingChildSearcher returns victim the first time root's children are listed and
// bystander after that. bystander is parented outside the grant, so deleting it repeats
// the lookup and acts on a folder the earlier decision did not cover.
type shiftingChildSearcher struct {
	*fakeCascadeSearcher
	rootLists int
}

func (s *shiftingChildSearcher) Search(ctx context.Context, req *resourcepb.ResourceSearchRequest, opts ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	gvr := foldersv1.FolderResourceInfo.GroupVersionResource()
	if req.Options != nil && req.Options.Key != nil && req.Options.Key.Resource == gvr.Resource {
		values := folderFilterValues(req)
		if len(values) == 1 && values[0] == "root" {
			s.rootLists++
			if s.rootLists == 1 {
				s.childrenByParent["root"] = []string{"victim"}
			} else {
				s.childrenByParent["root"] = []string{"bystander"}
			}
		}
	}
	return s.fakeCascadeSearcher.Search(ctx, req, opts...)
}

func TestCascadeDelete_NonForceDeleteAuthorizesTheCaller(t *testing.T) {
	parents := map[string]string{"root": "", "child": "root"}

	t.Run("without folder delete", func(t *testing.T) {
		setOpenFeatureToggles(t, map[string]bool{
			featuremgmt.FlagKubernetesFolderCascadeDelete:   true,
			featuremgmt.FlagGrafanaDashboardGlobalVariables: false,
		})
		folders := []*foldersv1.Folder{nestedFolder("root", ""), nestedFolder("child", "root")}
		fix := newCascadeFixture(t, folders, parents, nil, nil)
		grantContents(fix, "root", "child")

		_, _, err := fix.cascade.Delete(fix.ctx(), "root", nil, &metav1.DeleteOptions{})
		require.True(t, apierrors.IsForbidden(err), "got %v", err)
		require.Contains(t, fix.store.existing, "root")
		require.Contains(t, fix.store.existing, "child")
		require.Empty(t, fix.trace.mutations())
	})

	t.Run("with folder delete on the named folder", func(t *testing.T) {
		setOpenFeatureToggles(t, map[string]bool{
			featuremgmt.FlagKubernetesFolderCascadeDelete:   true,
			featuremgmt.FlagGrafanaDashboardGlobalVariables: false,
		})
		folders := []*foldersv1.Folder{nestedFolder("root", ""), nestedFolder("child", "root")}
		fix := newCascadeFixture(t, folders, parents, nil, nil)
		grantContents(fix, "root", "child")
		fix.rbac.grant("folders:delete", "root")

		_, _, err := fix.cascade.Delete(fix.ctx(), "root", nil, &metav1.DeleteOptions{})
		require.NoError(t, err)
		require.NotContains(t, fix.store.existing, "root")
		require.Contains(t, fix.store.existing, "child")
		fix.trace.requireAuthorized(t, fix.user.GetUID())
	})
}

func variablesLabel(on bool) string {
	if on {
		return "global variables enabled"
	}
	return "global variables disabled"
}
