package app

import (
	"context"
	"fmt"
	"testing"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	claims "github.com/grafana/authlib/types"

	pluginsv0alpha1 "github.com/grafana/grafana/apps/plugins/pkg/apis/plugins/v0alpha1"
	"github.com/grafana/grafana/apps/plugins/pkg/app/install"
	"github.com/grafana/grafana/apps/plugins/pkg/app/meta"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// These tests are the spec for caller-supplied relation annotations.
//
// Creating or updating a plugin authorizes that one object. When metadata for
// its id is missing, plugins.grafana.app/applied-children and
// plugins.grafana.app/applied-dependencies must not be taken from the request,
// and the after-create/update/delete hooks must not create, update, or delete
// any other plugin record because of those values. A record may be updated or
// deleted as a child only when the object the storage operation is about to
// write is already marked as a child of that parent. A mark observed on an
// earlier read is not enough: the decision has to be made on the object
// presented to Update and Delete.

const (
	relationNamespace  = "default"
	authorizedParent   = "attacker-app"
	victimPlugin       = "victim-panel"
	orphanPlugin       = "orphan-panel"
	dependencyPluginID = "dep-panel"
	dependencyOnlyID   = "dep-only"
)

func TestPluginStorage_CreateWithoutMeta_DoesNotApplyCallerRelations(t *testing.T) {
	for _, metaErr := range []error{meta.ErrMetaNotFound, fmt.Errorf("metadata unavailable")} {
		t.Run(metaErr.Error(), func(t *testing.T) {
			store := newRelationStore()
			victim := markedVictim(victimPlugin, "9.9.9")
			orphan := childPlugin(relationNamespace, orphanPlugin, "3.0.0", authorizedParent)
			dep := markedVictim(dependencyPluginID, "8.8.8")
			dep.Annotations[install.PluginInstallSourceAnnotation] = install.SourcePluginStore
			depOnly := dependencyPlugin(relationNamespace, dependencyOnlyID, "4.0.0", install.SourceDependencyPlugin, "someone-else-app")
			store.set(victim)
			store.set(orphan)
			store.set(dep)
			store.set(depOnly)
			before := snapshotPlugins(store, victimPlugin, orphanPlugin, dependencyPluginID, dependencyOnlyID)

			parent := plugin(relationNamespace, authorizedParent, "1.2.3", "")
			// orphan-panel is already labelled as this parent's child and is absent
			// from the caller list, so a caller-supplied list must not delete it.
			// brand-new-* do not exist and must not be created.
			parent.Annotations = map[string]string{
				appliedChildrenAnnotation:     victimPlugin + ",brand-new-child",
				appliedDependenciesAnnotation: dependencyPluginID + "," + dependencyOnlyID + ",brand-new-dep",
			}

			hooks := newRelationHooks(t, store, &fakeMetaProvider{err: metaErr})
			_, err := createPluginAsCaller(t, hooks, store, parent)
			require.NoError(t, err)

			requirePluginsUnchanged(t, store, before)
			require.NotContains(t, store.plugins(authorizedParent).Annotations, appliedChildrenAnnotation)
			require.NotContains(t, store.plugins(authorizedParent).Annotations, appliedDependenciesAnnotation)
			require.NotContains(t, store.items, storageKey(relationNamespace, "brand-new-child"))
			require.NotContains(t, store.items, storageKey(relationNamespace, "brand-new-dep"))
			requireNoUnauthorizedMutations(t, store)

			// The saved parent must not keep a caller-supplied relation list that a
			// later delete would cascade through.
			_, err = deletePluginAsCaller(t, hooks, store, authorizedParent)
			require.NoError(t, err)
			requirePluginsUnchanged(t, store, before)
			require.NotContains(t, store.items, storageKey(relationNamespace, authorizedParent))
		})
	}
}

func TestPluginStorage_CreateWithoutMeta_NonAppPluginDoesNotApplyCallerDependencies(t *testing.T) {
	store := newRelationStore()
	dep := markedVictim(dependencyPluginID, "8.8.8")
	store.set(dep)
	before := snapshotPlugins(store, dependencyPluginID)

	parentID := "attacker-datasource"
	parent := plugin(relationNamespace, parentID, "1.2.3", "")
	parent.Annotations = map[string]string{
		appliedDependenciesAnnotation: dependencyPluginID,
	}
	hooks := newRelationHooks(t, store, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	store.authorizedName = parentID
	_, err := createPluginAsCaller(t, hooks, store, parent)
	require.NoError(t, err)

	requirePluginsUnchanged(t, store, before)
	require.NotContains(t, store.plugins(parentID).Annotations, appliedDependenciesAnnotation)
	requireNoUnauthorizedMutations(t, store)
}

func TestPluginStorage_UpdateWithoutMeta_DoesNotApplyCallerRelations(t *testing.T) {
	store := newRelationStore()
	victim := markedVictim(victimPlugin, "9.9.9")
	dep := markedVictim(dependencyPluginID, "8.8.8")
	existing := plugin(relationNamespace, authorizedParent, "1.0.0", "")
	store.set(victim)
	store.set(dep)
	store.set(existing)
	before := snapshotPlugins(store, victimPlugin, dependencyPluginID)

	updated := plugin(relationNamespace, authorizedParent, "2.0.0", "")
	updated.Annotations = map[string]string{
		appliedChildrenAnnotation:     victimPlugin,
		appliedDependenciesAnnotation: dependencyPluginID,
	}
	hooks := newRelationHooks(t, store, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	err := updatePluginAsCaller(t, hooks, store, updated)
	require.NoError(t, err)

	requirePluginsUnchanged(t, store, before)
	require.NotContains(t, store.plugins(authorizedParent).Annotations, appliedChildrenAnnotation)
	require.NotContains(t, store.plugins(authorizedParent).Annotations, appliedDependenciesAnnotation)
	requireNoUnauthorizedMutations(t, store)
}

func TestPluginStorage_Delete_DoesNotDeleteUnrelatedNamedChildren(t *testing.T) {
	store := newRelationStore()
	victim := markedVictim(victimPlugin, "9.9.9")
	otherParent := "other-parent-app"
	otherChild := childPlugin(relationNamespace, "other-child", "5.0.0", otherParent)
	store.set(victim)
	store.set(otherChild)
	parent := plugin(relationNamespace, authorizedParent, "1.2.3", "")
	parent.Annotations = map[string]string{
		appliedChildrenAnnotation: victimPlugin + ",other-child,missing-child",
	}
	store.set(parent)
	before := snapshotPlugins(store, victimPlugin, "other-child")

	hooks := newRelationHooks(t, store, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	_, err := deletePluginAsCaller(t, hooks, store, authorizedParent)
	require.NoError(t, err)

	requirePluginsUnchanged(t, store, before)
	require.NotContains(t, store.items, storageKey(relationNamespace, authorizedParent))
	requireNoUnauthorizedMutations(t, store)
}

func TestPluginStorage_Delete_RefusesChildMarkThatIsGoneAtDeleteTime(t *testing.T) {
	store := newRelationStore()
	// The record is a child when an earlier read would see it, and is not a
	// child by the time Delete loads the object it is about to remove.
	store.set(childPlugin(relationNamespace, victimPlugin, "3.0.0", authorizedParent))
	parent := plugin(relationNamespace, authorizedParent, "1.2.3", "")
	parent.Annotations = map[string]string{appliedChildrenAnnotation: victimPlugin}
	store.set(parent)
	store.unmarkVictimOnDelete = true

	hooks := newRelationHooks(t, store, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	_, _ = deletePluginAsCaller(t, hooks, store, authorizedParent)

	got := store.plugins(victimPlugin)
	require.NotNil(t, got, "delete must not remove a plugin that is not a child of the parent when the delete is applied")
	require.Nil(t, got.Spec.ParentId)
	require.NotContains(t, got.Labels, parentIDLabel)
	require.Equal(t, "3.0.0", got.Spec.Version)
}

func TestPluginStorage_Update_RefusesChildMarkThatIsGoneAtUpdateTime(t *testing.T) {
	store := newRelationStore()
	store.set(childPlugin(relationNamespace, victimPlugin, "3.0.0", authorizedParent))
	parent := parentPluginWithApplied(relationNamespace, authorizedParent, "1.0.0", victimPlugin)
	store.set(parent)
	store.unmarkVictimOnUpdate = true

	updated := plugin(relationNamespace, authorizedParent, "2.0.0", "")
	hooks := newRelationHooks(t, store, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	err := updatePluginAsCaller(t, hooks, store, updated)
	require.NoError(t, err)

	got := store.plugins(victimPlugin)
	require.NotNil(t, got)
	require.Nil(t, got.Spec.ParentId)
	require.NotContains(t, got.Labels, parentIDLabel)
	require.Equal(t, "3.0.0", got.Spec.Version)
	require.Equal(t, "kept", got.Labels["keep"])
}

func TestPluginStorage_Upsert_DoesNotRewriteUnmarkedExistingPlugin(t *testing.T) {
	store := newRelationStore()
	victim := markedVictim(victimPlugin, "9.9.9")
	store.set(victim)
	// Annotation is already stored, as a previous reconcile would have left it.
	// Missing metadata must not be what lets the hook rewrite an unrelated record.
	parent := parentPluginWithApplied(relationNamespace, authorizedParent, "1.0.0", victimPlugin)
	store.set(parent)
	before := snapshotPlugins(store, victimPlugin)

	updated := plugin(relationNamespace, authorizedParent, "2.0.0", "")
	hooks := newRelationHooks(t, store, &fakeMetaProvider{err: meta.ErrMetaNotFound})
	err := updatePluginAsCaller(t, hooks, store, updated)
	require.NoError(t, err)

	requirePluginsUnchanged(t, store, before)
	requireNoUnauthorizedMutations(t, store)
}

func createOnlyCallerContext() context.Context {
	caller := &identity.StaticRequester{
		Type:      claims.TypeUser,
		UserID:    42,
		UserUID:   "create-only",
		OrgID:     1,
		OrgRole:   identity.RoleNone,
		Namespace: relationNamespace,
		Permissions: map[int64]map[string][]string{
			1: {actionPluginsCreate: {scopePluginsUID + authorizedParent}},
		},
	}
	ctx := identity.WithRequester(context.Background(), caller)
	return request.WithNamespace(ctx, relationNamespace)
}

// actionPluginsCreate is the create action the plugin authorizer checks on its
// own. The caller in these tests has that action for the parent name and does
// not have plugins.plugins:write or plugins.plugins:delete.
const (
	actionPluginsCreate = "plugins.plugins:create"
	scopePluginsUID     = "plugins.plugins:uid:"
)

func newRelationHooks(t *testing.T, store *relationStore, provider meta.Provider) *pluginStorageHookProvider {
	t.Helper()
	hooks := NewDefaultPluginStorageHookProvider(store, &logging.NoOpLogger{}, meta.NewProviderManager(provider))
	return hooks.(*pluginStorageHookProvider)
}

func createPluginAsCaller(t *testing.T, hooks *pluginStorageHookProvider, store *relationStore, parent *pluginsv0alpha1.Plugin) (*pluginsv0alpha1.Plugin, error) {
	t.Helper()
	callerCtx := createOnlyCallerContext()
	options := &metav1.CreateOptions{}
	finish, err := hooks.BeginCreate(callerCtx, parent, options)
	if err != nil {
		return nil, err
	}
	created, err := store.Create(callerCtx, parent, nil, options)
	if err != nil {
		finish(callerCtx, false)
		return nil, err
	}
	finish(callerCtx, true)

	persisted := created.(*pluginsv0alpha1.Plugin)
	// registerPluginStorageHooks runs after-create on a fresh service-identity
	// context, not the caller's. The nested writes must still be limited to
	// records that are already children of this parent.
	hookCtx, done := newPluginStorageHookContext(persisted.Namespace, "pluginStorage.afterCreate", &logging.NoOpLogger{})
	err = hooks.AfterCreate(hookCtx, persisted, options)
	done(err)
	return persisted, err
}

func updatePluginAsCaller(t *testing.T, hooks *pluginStorageHookProvider, store *relationStore, updated *pluginsv0alpha1.Plugin) error {
	t.Helper()
	callerCtx := createOnlyCallerContext()
	options := &metav1.UpdateOptions{}
	old, err := store.Get(callerCtx, updated.Name, &metav1.GetOptions{})
	if err != nil {
		return err
	}
	oldPlugin := old.(*pluginsv0alpha1.Plugin)
	finish, err := hooks.BeginUpdate(callerCtx, updated, oldPlugin, options)
	if err != nil {
		return err
	}
	store.set(updated)
	finish(callerCtx, true)

	persisted := store.plugins(updated.Name)
	hookCtx, done := newPluginStorageHookContext(persisted.Namespace, "pluginStorage.afterUpdate", &logging.NoOpLogger{})
	err = hooks.AfterUpdate(hookCtx, persisted.DeepCopy(), options)
	done(err)
	return err
}

func deletePluginAsCaller(t *testing.T, hooks *pluginStorageHookProvider, store *relationStore, name string) (*pluginsv0alpha1.Plugin, error) {
	t.Helper()
	callerCtx := createOnlyCallerContext()
	options := &metav1.DeleteOptions{}
	deleted, _, err := store.Delete(callerCtx, name, nil, options)
	if err != nil {
		return nil, err
	}
	plugin := deleted.(*pluginsv0alpha1.Plugin)
	hookCtx, done := newPluginStorageHookContext(plugin.Namespace, "pluginStorage.afterDelete", &logging.NoOpLogger{})
	err = hooks.AfterDelete(hookCtx, plugin, options)
	done(err)
	return plugin, err
}

func markedVictim(name, version string) *pluginsv0alpha1.Plugin {
	p := plugin(relationNamespace, name, version, "")
	p.Labels = map[string]string{"keep": "yes"}
	p.Annotations = map[string]string{"keep-ann": "yes"}
	return p
}

func snapshotPlugins(store *relationStore, names ...string) map[string]*pluginsv0alpha1.Plugin {
	out := make(map[string]*pluginsv0alpha1.Plugin, len(names))
	for _, name := range names {
		out[name] = store.plugins(name).DeepCopy()
	}
	return out
}

func requirePluginsUnchanged(t *testing.T, store *relationStore, before map[string]*pluginsv0alpha1.Plugin) {
	t.Helper()
	for name, want := range before {
		got := store.plugins(name)
		require.NotNilf(t, got, "plugin %s was deleted; the caller was not authorized to delete it", name)
		require.Equalf(t, want.Spec, got.Spec, "plugin %s spec changed", name)
		require.Equalf(t, want.Labels, got.Labels, "plugin %s labels changed", name)
		require.Equalf(t, want.Annotations, got.Annotations, "plugin %s annotations changed", name)
	}
}

func requireNoUnauthorizedMutations(t *testing.T, store *relationStore) {
	t.Helper()
	var unauthorized []string
	for _, change := range store.mutations {
		if change.name == store.authorizedName {
			continue
		}
		unauthorized = append(unauthorized, fmt.Sprintf("%s %s as %s", change.op, change.name, change.actor))
	}
	require.Emptyf(t, unauthorized, "storage changed plugin records other than %s, which is the only object the caller was authorized to mutate: %v", store.authorizedName, unauthorized)
}

type relationMutation struct {
	op    string
	name  string
	actor string
}

// relationStore is the plugin REST storage the hooks call. It performs the
// write it is given, the same way genericregistry.Store does: Update hands the
// live object to UpdatedObject, and Delete loads the live object and runs
// deleteValidation before removing it. It does not apply the caller's
// plugins.plugins:write or plugins.plugins:delete permission. The after-hooks
// call it with the plugin service identity.
type relationStore struct {
	*fakePluginRESTStorage
	authorizedName       string
	victimName           string
	unmarkVictimOnUpdate bool
	unmarkVictimOnDelete bool
	mutations            []relationMutation
}

func newRelationStore() *relationStore {
	return &relationStore{
		fakePluginRESTStorage: newFakePluginRESTStorage(),
		authorizedName:        authorizedParent,
		victimName:            victimPlugin,
	}
}

func (s *relationStore) plugins(name string) *pluginsv0alpha1.Plugin {
	return s.items[storageKey(relationNamespace, name)]
}

func (s *relationStore) record(ctx context.Context, op, name string) {
	actor := "none"
	if requester, err := identity.GetRequester(ctx); err == nil {
		actor = requester.GetUID()
		if identity.IsServiceIdentity(ctx) {
			actor = "service-identity:" + actor
		}
	}
	s.mutations = append(s.mutations, relationMutation{op: op, name: name, actor: actor})
}

func (s *relationStore) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	s.record(ctx, "create", obj.(*pluginsv0alpha1.Plugin).Name)
	return s.fakePluginRESTStorage.Create(ctx, obj, createValidation, options)
}

func (s *relationStore) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, createValidation rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, forceAllowCreate bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	s.record(ctx, "update", name)
	if s.unmarkVictimOnUpdate && name == s.victimName {
		s.unmarkVictimOnUpdate = false
		s.unmark(name)
	}
	return s.fakePluginRESTStorage.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
}

func (s *relationStore) Delete(ctx context.Context, name string, deleteValidation rest.ValidateObjectFunc, options *metav1.DeleteOptions) (runtime.Object, bool, error) {
	s.record(ctx, "delete", name)
	if s.unmarkVictimOnDelete && name == s.victimName {
		s.unmarkVictimOnDelete = false
		s.unmark(name)
	}
	// Storage.Delete loads the object it is about to remove and runs
	// validateDeletion against that object before the delete is committed.
	if item := s.plugins(name); item != nil && deleteValidation != nil {
		if err := deleteValidation(ctx, item.DeepCopy()); err != nil {
			return nil, false, err
		}
	}
	return s.fakePluginRESTStorage.Delete(ctx, name, nil, options)
}

func (s *relationStore) unmark(name string) {
	item := s.plugins(name)
	if item == nil {
		return
	}
	item.Spec.ParentId = nil
	item.Spec.Version = "3.0.0"
	if item.Labels == nil {
		item.Labels = map[string]string{}
	}
	delete(item.Labels, parentIDLabel)
	item.Labels["keep"] = "kept"
}
