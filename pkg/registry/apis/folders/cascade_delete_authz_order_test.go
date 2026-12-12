package folders

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	apirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authlib "github.com/grafana/authlib/types"
	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/folder"
)

// authzOrderStore is the folder storage behind cascade delete.
//
// Update follows the unified storage write path: the identity in the request
// context is authorized (service calls by token permission, users by
// folders:write), and a committed write allocates a new resource version.
// A folder version armed by the access check is what the next update read
// observes, so a label write that re-reads after the check is applied to that
// version rather than the one that was authorized.
type authzOrderStore struct {
	grafanarest.Storage
	existing  map[string]*foldersv1.Folder
	swapArmed map[string]*foldersv1.Folder
	events    *authzOrderEvents
}

type authzOrderEvent struct {
	kind    string
	name    string
	uid     string
	rv      string
	allowed bool
	verb    string
}

type authzOrderEvents struct {
	items []authzOrderEvent
}

func (e *authzOrderEvents) add(ev authzOrderEvent) {
	e.items = append(e.items, ev)
}

func newVersionedFolder(name, uid, rv string) *foldersv1.Folder {
	f := &foldersv1.Folder{}
	f.Name = name
	f.SetUID(k8stypes.UID(uid))
	f.ResourceVersion = rv
	return f
}

func (s *authzOrderStore) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	user, err := identity.GetRequester(ctx)
	if err != nil {
		return nil, err
	}
	if !identityMay(user, utils.VerbGet, folder.ActionFoldersRead, folder.ScopeFoldersProvider.GetResourceScopeUID(name)) {
		return nil, apierrors.NewForbidden(foldersv1.FolderResourceInfo.GroupResource(), name, folder.ErrAccessDenied)
	}
	fol, ok := s.existing[name]
	if !ok {
		return nil, apierrors.NewNotFound(foldersv1.FolderResourceInfo.GroupResource(), name)
	}
	return fol.DeepCopy(), nil
}

func (s *authzOrderStore) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, _ rest.ValidateObjectUpdateFunc, _ bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	user, err := identity.GetRequester(ctx)
	if err != nil {
		return nil, false, err
	}
	if !identityMay(user, utils.VerbUpdate, folder.ActionFoldersWrite, folder.ScopeFoldersProvider.GetResourceScopeUID(name)) {
		return nil, false, apierrors.NewForbidden(foldersv1.FolderResourceInfo.GroupResource(), name, folder.ErrAccessDenied)
	}
	pre, err := s.objectForUpdate(name)
	if err != nil {
		return nil, false, err
	}
	obj, err := objInfo.UpdatedObject(ctx, pre)
	if err != nil {
		return nil, false, err
	}
	updated := obj.(*foldersv1.Folder)
	if isDryRun(options.DryRun) {
		return updated, false, nil
	}
	persisted := updated.DeepCopy()
	persisted.ResourceVersion = bumpResourceVersion(pre.ResourceVersion)
	s.existing[name] = persisted
	s.events.add(authzOrderEvent{
		kind: "write",
		name: name,
		uid:  string(pre.GetUID()),
		rv:   pre.ResourceVersion,
		verb: utils.VerbUpdate,
	})
	return persisted, false, nil
}

func (s *authzOrderStore) Delete(ctx context.Context, name string, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions) (runtime.Object, bool, error) {
	user, err := identity.GetRequester(ctx)
	if err != nil {
		return nil, false, err
	}
	if !identityMay(user, utils.VerbDelete, folder.ActionFoldersDelete, folder.ScopeFoldersProvider.GetResourceScopeUID(name)) {
		return nil, false, apierrors.NewForbidden(foldersv1.FolderResourceInfo.GroupResource(), name, folder.ErrAccessDenied)
	}
	fol, ok := s.existing[name]
	if !ok {
		return nil, false, apierrors.NewNotFound(foldersv1.FolderResourceInfo.GroupResource(), name)
	}
	if deleteValidation != nil {
		if err := deleteValidation(ctx, fol); err != nil {
			return nil, false, err
		}
	}
	if options != nil && options.Preconditions != nil {
		pre := options.Preconditions
		if (pre.UID != nil && *pre.UID != fol.UID) || (pre.ResourceVersion != nil && *pre.ResourceVersion != fol.ResourceVersion) {
			return nil, false, apierrors.NewConflict(foldersv1.FolderResourceInfo.GroupResource(), name, folder.ErrVersionMismatch)
		}
	}
	if options != nil && isDryRun(options.DryRun) {
		return fol, false, nil
	}
	delete(s.existing, name)
	return fol, false, nil
}

func (s *authzOrderStore) objectForUpdate(name string) (*foldersv1.Folder, error) {
	if repl, ok := s.swapArmed[name]; ok {
		delete(s.swapArmed, name)
		return repl.DeepCopy(), nil
	}
	fol, ok := s.existing[name]
	if !ok {
		return nil, apierrors.NewNotFound(foldersv1.FolderResourceInfo.GroupResource(), name)
	}
	return fol.DeepCopy(), nil
}

func (s *authzOrderStore) armSwap(name string) {
	cur, ok := s.existing[name]
	if !ok {
		return
	}
	repl := cur.DeepCopy()
	repl.SetUID(k8stypes.UID(string(cur.GetUID()) + "-replaced"))
	repl.ResourceVersion = "1000"
	if s.swapArmed == nil {
		s.swapArmed = map[string]*foldersv1.Folder{}
	}
	s.swapArmed[name] = repl
}

func bumpResourceVersion(rv string) string {
	n, err := strconv.ParseInt(rv, 10, 64)
	if err != nil {
		n = 0
	}
	return strconv.FormatInt(n+1, 10)
}

// identityMay models authlib's Check: a service identity is allowed from its
// token permissions, and a user is allowed from folders:read / folders:write /
// folders:delete on the folder scope.
func identityMay(user identity.Requester, verb, action, scope string) bool {
	if !authlib.NamespaceMatches(user.GetNamespace(), "default") {
		return false
	}
	gvr := foldersv1.FolderResourceInfo.GroupVersionResource()
	if authlib.IsIdentityType(user.GetIdentityType(), authlib.TypeAccessPolicy) {
		return authzlib.CheckServicePermissions(user, gvr.Group, gvr.Resource, verb).Allowed
	}
	return accesscontrol.EvalPermission(action, scope).Evaluate(user.GetPermissions())
}

// userFolderAccess evaluates the contained-resource checks as the signed-in
// user. A service identity is allowed by token permission, which is what the
// storage write uses; the cascade must not treat that as the user's allow.
type userFolderAccess struct {
	store *authzOrderStore
	// swapOnFolderUpdate arms a different folder version for the next update
	// read of that name once the edit check runs.
	swapOnFolderUpdate map[string]bool
}

func (c *userFolderAccess) Check(_ context.Context, info authlib.AuthInfo, req authlib.CheckRequest, folderUID string) (authlib.CheckResponse, error) {
	if !authlib.NamespaceMatches(info.GetNamespace(), req.Namespace) {
		return authlib.CheckResponse{}, authlib.ErrNamespaceMismatch
	}
	gvr := foldersv1.FolderResourceInfo.GroupVersionResource()
	if authlib.IsIdentityType(info.GetIdentityType(), authlib.TypeAccessPolicy) {
		res := authzlib.CheckServicePermissions(info, req.Group, req.Resource, req.Verb)
		return authlib.CheckResponse{Allowed: res.Allowed}, nil
	}
	user, ok := info.(identity.Requester)
	if !ok {
		return authlib.CheckResponse{}, folder.ErrAccessDenied
	}

	var (
		action string
		scope  string
		target string
	)
	switch {
	case req.Group == gvr.Group && req.Resource == gvr.Resource && req.Verb == utils.VerbUpdate && req.Name != "":
		action = folder.ActionFoldersWrite
		scope = folder.ScopeFoldersProvider.GetResourceScopeUID(req.Name)
		target = req.Name
	case req.Group == cascadeAlertRuleGroup && req.Resource == cascadeAlertRuleResource && req.Verb == utils.VerbDelete:
		action = accesscontrol.ActionAlertingRuleDelete
		scope = folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID)
		target = folderUID
	default:
		return authlib.CheckResponse{Allowed: false}, nil
	}
	allowed := accesscontrol.EvalPermission(action, scope).Evaluate(user.GetPermissions())
	if target != "" {
		if cur, ok := c.store.existing[target]; ok {
			c.store.events.add(authzOrderEvent{
				kind:    "check",
				name:    target,
				uid:     string(cur.GetUID()),
				rv:      cur.ResourceVersion,
				allowed: allowed,
				verb:    req.Verb,
			})
		}
	}
	if allowed && req.Verb == utils.VerbUpdate && c.swapOnFolderUpdate[req.Name] {
		c.store.armSwap(req.Name)
	}
	return authlib.CheckResponse{Allowed: allowed}, nil
}

func (c *userFolderAccess) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, nil
}

func (c *userFolderAccess) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(string, string) bool { return false }, authlib.NoopZookie{}, nil
}

func signedInUser(perms map[string][]string) *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "viewer",
		OrgID:     1,
		Namespace: "default",
		Permissions: map[int64]map[string][]string{
			1: perms,
		},
		// Session authentication has no upstream access token. The access-claims
		// hook fills delegated permissions from the service identity so the API
		// authorizer can allow the call before user RBAC runs.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func ctxForUser(user identity.Requester) context.Context {
	ctx := apirequest.WithNamespace(context.Background(), "default")
	return identity.WithRequester(ctx, user)
}

func requireFolderUntouched(t *testing.T, store *authzOrderStore, name, uid, rv string) {
	t.Helper()
	fol, ok := store.existing[name]
	require.True(t, ok, "folder %s must still exist", name)
	require.Equal(t, uid, string(fol.GetUID()))
	require.Equal(t, rv, fol.ResourceVersion)
	require.NotEqual(t, folderTerminatingLabelValue, fol.Labels[folderTerminatingLabel])
	for _, ev := range store.events.items {
		if ev.kind == "write" && ev.name == name {
			t.Fatalf("folder %s was updated (uid %s rv %s) before the edit check denied the user", name, ev.uid, ev.rv)
		}
	}
}

// requireEditCheckBeforeWrite fails when the terminating update is not the
// folder version an edit allow already covered. A later lookup that writes a
// different uid or resource version fails the same assertion.
func requireEditCheckBeforeWrite(t *testing.T, events *authzOrderEvents, name string) {
	t.Helper()
	writeAt := -1
	var write authzOrderEvent
	for i, ev := range events.items {
		if ev.kind == "write" && ev.name == name {
			writeAt = i
			write = ev
			break
		}
	}
	require.GreaterOrEqual(t, writeAt, 0, "authorized cascade must stamp %s", name)
	for _, ev := range events.items[:writeAt] {
		if ev.kind == "check" && ev.allowed && ev.verb == utils.VerbUpdate && ev.name == name && ev.uid == write.uid && ev.rv == write.rv {
			return
		}
	}
	t.Fatalf("terminating write of %s uid %s rv %s was not preceded by an edit allow for that same folder version", name, write.uid, write.rv)
}

func TestCascadeDelete_ReaderForceDeleteDoesNotMutateFolder(t *testing.T) {
	setKubernetesFolderCascadeDeleteToggle(t, true)

	// Can read the folder and delete alert rules in it, and cannot edit the folder.
	user := signedInUser(map[string][]string{
		folder.ActionFoldersRead:               {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		accesscontrol.ActionAlertingRuleDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
	})
	decision, _, err := grafanaauthorizer.NewServiceAuthorizer().Authorize(ctxForUser(user), authorizer.AttributesRecord{
		Verb:            utils.VerbDelete,
		APIGroup:        foldersv1.FolderResourceInfo.GroupVersionResource().Group,
		Resource:        foldersv1.FolderResourceInfo.GroupVersionResource().Resource,
		Name:            "root",
		Namespace:       "default",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)

	events := &authzOrderEvents{}
	store := &authzOrderStore{
		existing: map[string]*foldersv1.Folder{"root": newVersionedFolder("root", "uid-root", "1")},
		events:   events,
	}
	s := &cascadeDeleteStorage{
		Storage:         store,
		searcher:        &fakeCascadeSearcher{},
		dashboardClient: nilDashboardClient,
		variableClient:  nilVariableClient,
		accessClient:    &userFolderAccess{store: store},
	}

	_, _, err = s.Delete(ctxForUser(user), "root", nil, forceDelete())
	require.True(t, apierrors.IsForbidden(err))
	requireFolderUntouched(t, store, "root", "uid-root", "1")
}

func TestCascadeDelete_NestedDeniedFolderIsNotStamped(t *testing.T) {
	setKubernetesFolderCascadeDeleteToggle(t, true)

	// Edit is granted on the root only. The child can be read by the service
	// identity during the cascade, and the child's edit check must deny.
	user := signedInUser(map[string][]string{
		folder.ActionFoldersRead: {
			folder.ScopeFoldersProvider.GetResourceScopeUID("root"),
			folder.ScopeFoldersProvider.GetResourceScopeUID("child"),
		},
		folder.ActionFoldersWrite:              {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		accesscontrol.ActionAlertingRuleDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
	})
	events := &authzOrderEvents{}
	store := &authzOrderStore{
		existing: map[string]*foldersv1.Folder{
			"root":  newVersionedFolder("root", "uid-root", "1"),
			"child": newVersionedFolder("child", "uid-child", "4"),
		},
		events: events,
	}
	s := &cascadeDeleteStorage{
		Storage: store,
		searcher: &fakeCascadeSearcher{childrenByParent: map[string][]string{
			"root": {"child"},
		}},
		dashboardClient: nilDashboardClient,
		variableClient:  nilVariableClient,
		accessClient:    &userFolderAccess{store: store},
	}

	_, _, err := s.Delete(ctxForUser(user), "root", nil, forceDelete())
	require.True(t, apierrors.IsForbidden(err))
	requireEditCheckBeforeWrite(t, events, "root")
	requireFolderUntouched(t, store, "child", "uid-child", "4")
}

func TestCascadeDelete_TerminatingWriteUsesTheAuthorizedFolderVersion(t *testing.T) {
	setKubernetesFolderCascadeDeleteToggle(t, true)

	user := signedInUser(map[string][]string{
		folder.ActionFoldersRead:               {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		folder.ActionFoldersWrite:              {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		folder.ActionFoldersDelete:             {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		accesscontrol.ActionAlertingRuleDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
	})
	events := &authzOrderEvents{}
	store := &authzOrderStore{
		existing: map[string]*foldersv1.Folder{"root": newVersionedFolder("root", "uid-root", "1")},
		events:   events,
	}
	s := &cascadeDeleteStorage{
		Storage:         store,
		searcher:        &fakeCascadeSearcher{},
		dashboardClient: nilDashboardClient,
		variableClient:  nilVariableClient,
		accessClient: &userFolderAccess{
			store:              store,
			swapOnFolderUpdate: map[string]bool{"root": true},
		},
	}

	_, _, err := s.Delete(ctxForUser(user), "root", nil, forceDelete())
	// The folder that was authorized is gone by the time the label write reads
	// storage. The replacement must not receive the terminating label, and the
	// original version must not be updated either.
	if err != nil {
		require.False(t, apierrors.IsForbidden(err), "the user is allowed to edit this folder; a conflict replacing it must not be reported as a permission error")
	}
	fol, ok := store.existing["root"]
	require.True(t, ok, "folder must remain when the version authorized for edit is no longer the version the label write reads")
	require.Equal(t, "uid-root", string(fol.GetUID()))
	require.Equal(t, "1", fol.ResourceVersion)
	require.NotEqual(t, folderTerminatingLabelValue, fol.Labels[folderTerminatingLabel])
	for _, ev := range events.items {
		if ev.kind == "write" && ev.name == "root" {
			t.Fatalf("wrote folder version uid %s rv %s after the authorized version changed", ev.uid, ev.rv)
		}
	}
}

func TestCascadeDelete_AuthorizedStampFollowsEditCheckOfSameVersion(t *testing.T) {
	setKubernetesFolderCascadeDeleteToggle(t, true)

	user := signedInUser(map[string][]string{
		folder.ActionFoldersRead:               {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		folder.ActionFoldersWrite:              {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		folder.ActionFoldersDelete:             {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
		accesscontrol.ActionAlertingRuleDelete: {folder.ScopeFoldersProvider.GetResourceScopeUID("root")},
	})
	events := &authzOrderEvents{}
	store := &authzOrderStore{
		existing: map[string]*foldersv1.Folder{"root": newVersionedFolder("root", "uid-root", "1")},
		events:   events,
	}
	s := &cascadeDeleteStorage{
		Storage:         store,
		searcher:        &fakeCascadeSearcher{},
		dashboardClient: nilDashboardClient,
		variableClient:  nilVariableClient,
		accessClient:    &userFolderAccess{store: store},
	}

	_, _, err := s.Delete(ctxForUser(user), "root", nil, forceDelete())
	require.NoError(t, err)
	requireEditCheckBeforeWrite(t, events, "root")
	_, stillThere := store.existing["root"]
	require.False(t, stillThere, "an authorized force delete still deletes the folder")
}
