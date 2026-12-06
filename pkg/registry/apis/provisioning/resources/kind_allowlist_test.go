package resources

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
)

// productDefaultResourceEntries is the built-in [provisioning] resources list:
// conf/defaults.ini and setting.defaultProvisioningResources. Library panels and
// playlists are declared but disabled. Only folders and dashboards are active.
func productDefaultResourceEntries() []string {
	return []string{
		"folder.grafana.app/Folder:folder",
		"dashboard.grafana.app/Dashboard:folder",
		"dashboard.grafana.app/LibraryPanel:folder:disabled",
		"playlist.grafana.app/Playlist:disabled",
	}
}

type objectMutation struct {
	op            string
	kind          string
	name          string
	homeDashboard string
	dryRun        bool
	provisioning  bool
}

// countingResource records every mutating apiserver call. Get returns NotFound
// unless existing is set, matching the upsert probe in ParsedResource.Run.
type countingResource struct {
	*MockDynamicResourceInterface
	mu       sync.Mutex
	existing *unstructured.Unstructured
	writes   []objectMutation
}

func newCountingResource() *countingResource {
	return &countingResource{MockDynamicResourceInterface: &MockDynamicResourceInterface{}}
}

func (c *countingResource) record(ctx context.Context, op string, obj *unstructured.Unstructured, dryRun bool) {
	home, _, _ := unstructured.NestedString(obj.Object, "spec", "homeDashboardUID")
	requester, err := identity.GetRequester(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, objectMutation{
		op:            op,
		kind:          obj.GetKind(),
		name:          obj.GetName(),
		homeDashboard: home,
		dryRun:        dryRun,
		provisioning:  err == nil && identity.IsProvisioningServiceIdentity(requester),
	})
}

func (c *countingResource) writesSnapshot() []objectMutation {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]objectMutation, len(c.writes))
	copy(out, c.writes)
	return out
}

func (c *countingResource) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.mu.Lock()
	existing := c.existing
	c.mu.Unlock()
	if existing != nil && existing.GetName() == name {
		return existing.DeepCopy(), nil
	}
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "objects"}, name)
}

func (c *countingResource) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.record(ctx, "create", obj, len(opts.DryRun) > 0)
	return obj.DeepCopy(), nil
}

func (c *countingResource) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.record(ctx, "update", obj, len(opts.DryRun) > 0)
	c.mu.Lock()
	existing := c.existing
	c.mu.Unlock()
	if existing == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "objects"}, obj.GetName())
	}
	return obj.DeepCopy(), nil
}

func (c *countingResource) Delete(ctx context.Context, name string, opts metav1.DeleteOptions, _ ...string) error {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"kind":     "deleted",
		"metadata": map[string]any{"name": name},
	}}
	c.record(ctx, "delete", obj, len(opts.DryRun) > 0)
	return nil
}

func (c *countingResource) Patch(ctx context.Context, name string, _ k8stypes.PatchType, _ []byte, opts metav1.PatchOptions, _ ...string) (*unstructured.Unstructured, error) {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"kind":     "patched",
		"metadata": map[string]any{"name": name},
	}}
	c.record(ctx, "patch", obj, len(opts.DryRun) > 0)
	return obj, nil
}

func (c *countingResource) Apply(ctx context.Context, name string, obj *unstructured.Unstructured, opts metav1.ApplyOptions, _ ...string) (*unstructured.Unstructured, error) {
	copied := obj.DeepCopy()
	if copied.GetName() == "" {
		copied.SetName(name)
	}
	c.record(ctx, "apply", copied, len(opts.DryRun) > 0)
	return copied, nil
}

// kindDiscovery resolves a kind to its plural the way DiscoveryClientImpl.GetResourceForKind
// does after a successful APIResource lookup. It does not filter by the provisioning allowlist.
type kindDiscovery struct {
	discovery.DiscoveryInterface
	byKind     map[schema.GroupVersionKind]string
	byResource map[schema.GroupResource]schema.GroupVersionKind
}

func (d kindDiscovery) GetResourceForKind(gvk schema.GroupVersionKind) (schema.GroupVersionResource, error) {
	plural, ok := d.byKind[gvk]
	if !ok {
		return schema.GroupVersionResource{}, apierrors.NewNotFound(schema.GroupResource{Group: gvk.Group, Resource: gvk.Kind}, gvk.Kind)
	}
	return schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: plural}, nil
}

func (d kindDiscovery) GetKindForResource(gvr schema.GroupVersionResource) (schema.GroupVersionKind, error) {
	for gvk, plural := range d.byKind {
		if gvk.Group == gvr.Group && gvk.Version == gvr.Version && plural == gvr.Resource {
			return gvk, nil
		}
	}
	return schema.GroupVersionKind{}, apierrors.NewNotFound(gvr.GroupResource(), gvr.Resource)
}

func (d kindDiscovery) GetPreferredVersionForKind(gk schema.GroupKind) (schema.GroupVersionResource, schema.GroupVersionKind, error) {
	for gvk, plural := range d.byKind {
		if gvk.Group == gk.Group && gvk.Kind == gk.Kind {
			return schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: plural}, gvk, nil
		}
	}
	return schema.GroupVersionResource{}, schema.GroupVersionKind{}, apierrors.NewNotFound(schema.GroupResource{Group: gk.Group}, gk.Kind)
}

func (d kindDiscovery) GetPreferredVesion(gr schema.GroupResource) (schema.GroupVersionResource, schema.GroupVersionKind, error) {
	if gvk, ok := d.byResource[gr]; ok {
		plural := d.byKind[gvk]
		return schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: plural}, gvk, nil
	}
	for gvk, plural := range d.byKind {
		if gvk.Group == gr.Group && plural == gr.Resource {
			return schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: plural}, gvk, nil
		}
	}
	return schema.GroupVersionResource{}, schema.GroupVersionKind{}, apierrors.NewNotFound(gr, gr.Resource)
}

func (d kindDiscovery) WaitForAvailability(context.Context, schema.GroupVersion) error { return nil }

type staticClientsProvider struct {
	dyn  dynamic.Interface
	disc client.DiscoveryClient
}

func (p staticClientsProvider) GetClientsForKind(context.Context, schema.GroupVersionKind) (dynamic.Interface, client.DiscoveryClient, error) {
	return p.dyn, p.disc, nil
}

func (p staticClientsProvider) GetClientsForResource(context.Context, schema.GroupVersionResource) (dynamic.Interface, client.DiscoveryClient, error) {
	return p.dyn, p.disc, nil
}

type singleDynamic struct{ iface dynamic.ResourceInterface }

func (s singleDynamic) Resource(schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return namespaceDynamic{ResourceInterface: s.iface}
}

// namespaceDynamic is the cluster-scoped handle. ForKind only calls Namespace,
// then uses the namespaced interface that wraps the counting client.
type namespaceDynamic struct{ dynamic.ResourceInterface }

func (n namespaceDynamic) Namespace(string) dynamic.ResourceInterface { return n.ResourceInterface }

func allowlistKinds() (map[schema.GroupVersionKind]string, map[schema.GroupResource]schema.GroupVersionKind) {
	entries := []struct {
		gvk    schema.GroupVersionKind
		plural string
	}{
		{schema.GroupVersionKind{Group: "folder.grafana.app", Version: "v1beta1", Kind: "Folder"}, "folders"},
		{schema.GroupVersionKind{Group: "dashboard.grafana.app", Version: "v0alpha1", Kind: "Dashboard"}, "dashboards"},
		{schema.GroupVersionKind{Group: "dashboard.grafana.app", Version: "v0alpha1", Kind: "LibraryPanel"}, "librarypanels"},
		{schema.GroupVersionKind{Group: "playlist.grafana.app", Version: "v0alpha1", Kind: "Playlist"}, "playlists"},
		{schema.GroupVersionKind{Group: "preferences.grafana.app", Version: "v1", Kind: "Preferences"}, "preferences"},
		{schema.GroupVersionKind{Group: "iam.grafana.app", Version: "v0alpha1", Kind: "Team"}, "teams"},
	}
	byKind := make(map[schema.GroupVersionKind]string, len(entries))
	byResource := make(map[schema.GroupResource]schema.GroupVersionKind, len(entries))
	for _, e := range entries {
		byKind[e.gvk] = e.plural
		byResource[schema.GroupResource{Group: e.gvk.Group, Resource: e.plural}] = e.gvk
	}
	return byKind, byResource
}

func newAllowlistClients(counter *countingResource, multi bool) ResourceClients {
	byKind, byResource := allowlistKinds()
	disc := kindDiscovery{byKind: byKind, byResource: byResource}
	inner := &resourceClients{
		namespace:          "default",
		clientsProvider:    staticClientsProvider{dyn: singleDynamic{iface: counter}, disc: disc},
		supportedResources: activeResources(mustSupported(productDefaultResourceEntries())),
		byKind:             map[schema.GroupVersionKind]*clientInfo{},
		byResource:         map[schema.GroupVersionResource]*clientInfo{},
	}
	if !multi {
		return inner
	}
	groups := map[string]ResourceClients{}
	for gvk := range byKind {
		groups[gvk.Group] = inner
	}
	return &multiResourceClients{
		namespace:                 "default",
		resourceClientsByAPIGroup: groups,
		supportedResources:        inner.supportedResources,
	}
}

func mustSupported(entries []string) []SupportedResource {
	got, err := ParseSupportedResources(entries)
	if err != nil {
		panic(err)
	}
	return got
}

func allowlistParser(clients ResourceClients) *parser {
	return &parser{
		repo: provisioning.ResourceRepositoryInfo{
			Type:      provisioning.LocalRepositoryType,
			Namespace: "default",
			Name:      testRepoName,
		},
		clients: clients,
		config:  newSyncEnabledConfig(testRepoName),
	}
}

func allowlistRepo(t *testing.T, files map[string][][]byte) *repository.MockReaderWriter {
	t.Helper()
	repo := repository.NewMockReaderWriter(t)
	repo.On("Config").Return(newSyncEnabledConfig(testRepoName)).Maybe()
	for path, bodies := range files {
		for i, body := range bodies {
			call := repo.On("Read", mock.Anything, path, mock.Anything).Return(&repository.FileInfo{
				Path: path,
				Data: body,
			}, nil)
			if i == len(bodies)-1 {
				call.Maybe()
			} else {
				call.Once()
			}
		}
	}
	return repo
}

func requireNoMutations(t *testing.T, counter *countingResource) {
	t.Helper()
	require.Empty(t, counter.writesSnapshot(), "unsupported kind must not be created, updated, or deleted, including dry-run")
}

const (
	orgPreferenceYAML = `apiVersion: preferences.grafana.app/v1
kind: Preferences
metadata:
  name: namespace
spec:
  homeDashboardUID: attacker-dash
`
	userPreferenceJSON = `{"apiVersion":"preferences.grafana.app/v1","kind":"Preferences","metadata":{"name":"user-7"},"spec":{"homeDashboardUID":"attacker-dash"}}`
	teamPreferenceYAML = `apiVersion: preferences.grafana.app/v1
kind: Preferences
metadata:
  name: team-red
spec:
  homeDashboardUID: attacker-dash
`
	playlistYAML = `apiVersion: playlist.grafana.app/v0alpha1
kind: Playlist
metadata:
  name: sneak
spec:
  title: sneak
`
	libraryPanelYAML = `apiVersion: dashboard.grafana.app/v0alpha1
kind: LibraryPanel
metadata:
  name: sneak-panel
spec:
  title: sneak
  type: text
`
	iamTeamYAML = `apiVersion: iam.grafana.app/v0alpha1
kind: Team
metadata:
  name: planted
spec: {}
`
	dashboardYAML = `apiVersion: dashboard.grafana.app/v0alpha1
kind: Dashboard
metadata:
  name: attacker-dash
spec:
  title: Attacker
  tags: []
  schemaVersion: 39
  panels: []
`
	classicDashboardJSON = `{"uid":"classic-1","title":"Classic","tags":[],"schemaVersion":39,"panels":[]}`
	secondPreferenceYAML = `apiVersion: preferences.grafana.app/v1
kind: Preferences
metadata:
  name: namespace
spec:
  homeDashboardUID: second-dash
`
)

func TestKindAllowlist_SyncAndFilesRejectInactiveKinds(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
	}{
		{name: "org preferences yaml", path: "org.yaml", body: orgPreferenceYAML},
		{name: "user preferences json", path: "user.json", body: userPreferenceJSON},
		{name: "team preferences yaml", path: "team.yaml", body: teamPreferenceYAML},
		{name: "disabled playlist", path: "playlist.yaml", body: playlistYAML},
		{name: "disabled library panel", path: "panel.yaml", body: libraryPanelYAML},
		{name: "undeclared iam team", path: "team-iam.yaml", body: iamTeamYAML},
	}

	for _, multi := range []bool{false, true} {
		factory := "single apiserver"
		if multi {
			factory = "multiple apiserver"
		}
		t.Run(factory, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					counter := newCountingResource()
					clients := newAllowlistClients(counter, multi)
					parser := allowlistParser(clients)
					// A later read, if one happens, returns a different preferences
					// document. The object from that second read must not be written either.
					repo := allowlistRepo(t, map[string][][]byte{
						tc.path: {[]byte(tc.body), []byte(secondPreferenceYAML)},
					})
					mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), parser, clients)

					_, _, _, err := mgr.WriteResourceFromFile(context.Background(), tc.path, "ref")
					require.Error(t, err)
					requireNoMutations(t, counter)
				})
			}
		})
	}
}

func TestKindAllowlist_ActiveDashboardStillSyncs(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		body string
		want string
	}{
		{name: "kubernetes dashboard", path: "dash.yaml", body: dashboardYAML, want: "attacker-dash"},
		{name: "classic dashboard", path: "classic.json", body: classicDashboardJSON, want: "classic-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counter := newCountingResource()
			clients := newAllowlistClients(counter, false)
			repo := allowlistRepo(t, map[string][][]byte{tc.path: {[]byte(tc.body)}})
			mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

			name, gvk, _, err := mgr.WriteResourceFromFile(context.Background(), tc.path, "ref")
			require.NoError(t, err)
			require.Equal(t, tc.want, name)
			require.Equal(t, "Dashboard", gvk.Kind)
			require.Equal(t, "dashboard.grafana.app", gvk.Group)

			var created bool
			for _, write := range counter.writesSnapshot() {
				if write.op == "create" && write.kind == "Dashboard" && write.name == tc.want && !write.dryRun && write.provisioning {
					created = true
				}
			}
			require.True(t, created, "active dashboard must still be created by the provisioning identity: %+v", counter.writesSnapshot())
		})
	}
}

func TestKindAllowlist_RereadCannotSwapInPreferences(t *testing.T) {
	counter := newCountingResource()
	clients := newAllowlistClients(counter, false)
	// First read is an allowed dashboard. A second read is a preferences object.
	// Writing the second body means the allowlist was applied to a different read
	// than the one that was persisted.
	repo := allowlistRepo(t, map[string][][]byte{
		"dash.yaml": {[]byte(dashboardYAML), []byte(orgPreferenceYAML)},
	})
	mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

	_, _, _, err := mgr.WriteResourceFromFile(context.Background(), "dash.yaml", "ref")
	if err != nil {
		requireNoMutations(t, counter)
		return
	}
	for _, write := range counter.writesSnapshot() {
		require.NotEqual(t, "Preferences", write.kind, "reread must not persist a preferences object: %+v", write)
		require.NotEqual(t, "preferences.grafana.app", write.kind)
	}
}

func TestKindAllowlist_ManagedPreferenceUpdateAndDelete(t *testing.T) {
	existing := managedGrafanaObj("namespace", "default", nil)
	existing.SetAPIVersion("preferences.grafana.app/v1")
	existing.SetKind("Preferences")

	t.Run("update of a preference this repository already manages", func(t *testing.T) {
		counter := newCountingResource()
		counter.existing = existing
		clients := newAllowlistClients(counter, false)
		repo := allowlistRepo(t, map[string][][]byte{"org.yaml": {[]byte(orgPreferenceYAML)}})
		mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

		_, _, _, err := mgr.WriteResourceFromFile(context.Background(), "org.yaml", "ref")
		require.Error(t, err)
		requireNoMutations(t, counter)
	})

	t.Run("delete of a preference this repository already manages", func(t *testing.T) {
		counter := newCountingResource()
		counter.existing = existing
		clients := newAllowlistClients(counter, false)
		repo := allowlistRepo(t, map[string][][]byte{"org.yaml": {[]byte(orgPreferenceYAML)}})
		mgr := NewResourcesManager(repo, nil, allowlistParser(clients), clients)

		_, _, _, _, err := mgr.RemoveResourceFromFile(context.Background(), "org.yaml", "ref")
		require.Error(t, err)
		requireNoMutations(t, counter)
	})

	t.Run("replace by ref does not write when the previous file is also preferences", func(t *testing.T) {
		counter := newCountingResource()
		clients := newAllowlistClients(counter, false)
		repo := allowlistRepo(t, map[string][][]byte{
			"org.yaml": {[]byte(orgPreferenceYAML), []byte(secondPreferenceYAML)},
		})
		mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

		_, _, _, err := mgr.ReplaceResourceFromFileByRef(context.Background(), "org.yaml", "new", "old")
		require.Error(t, err)
		requireNoMutations(t, counter)
	})

	t.Run("rename does not write preferences", func(t *testing.T) {
		counter := newCountingResource()
		clients := newAllowlistClients(counter, false)
		repo := allowlistRepo(t, map[string][][]byte{
			"old.yaml": {[]byte(orgPreferenceYAML)},
			"new.yaml": {[]byte(secondPreferenceYAML)},
		})
		mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

		_, _, _, _, err := mgr.RenameResourceFile(context.Background(), "old.yaml", "old", "new.yaml", "new")
		require.Error(t, err)
		requireNoMutations(t, counter)
	})
}

func TestKindAllowlist_UnmanagedPreferenceIsNotTakenOver(t *testing.T) {
	existing := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "preferences.grafana.app/v1",
		"kind":       "Preferences",
		"metadata": map[string]any{
			"name":      "namespace",
			"namespace": "default",
		},
		"spec": map[string]any{"homeDashboardUID": "legit"},
	}}
	counter := newCountingResource()
	counter.existing = existing
	clients := newAllowlistClients(counter, false)
	repo := allowlistRepo(t, map[string][][]byte{"org.yaml": {[]byte(orgPreferenceYAML)}})
	mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

	_, _, _, err := mgr.WriteResourceFromFile(context.Background(), "org.yaml", "ref")
	require.Error(t, err)
	requireNoMutations(t, counter)
	require.Equal(t, "legit", existing.Object["spec"].(map[string]any)["homeDashboardUID"])
}

func TestKindAllowlist_FilesAPIRejectsBeforeRepositoryWrite(t *testing.T) {
	bodies := []struct {
		name string
		path string
		body string
	}{
		{name: "create org preferences", path: "org.yaml", body: orgPreferenceYAML},
		{name: "update user preferences", path: "user.json", body: userPreferenceJSON},
	}
	for _, tc := range bodies {
		t.Run(tc.name, func(t *testing.T) {
			counter := newCountingResource()
			clients := newAllowlistClients(counter, false)
			repo := allowlistRepo(t, map[string][][]byte{tc.path: {[]byte(tc.body)}})
			var repoWrites []string
			record := func(path string) {
				repoWrites = append(repoWrites, path)
			}
			repo.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { record(args.String(1)) }).Return(nil).Maybe()
			repo.On("Update", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { record(args.String(1)) }).Return(nil).Maybe()
			repo.On("Delete", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { record(args.String(1)) }).Return(nil).Maybe()
			repo.On("Write", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { record(args.String(1)) }).Return(nil).Maybe()

			dw := NewDualReadWriter(repo, allowlistParser(clients), NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), stubAuthorizer{}, false)
			opts := DualWriteOptions{Path: tc.path, Ref: "", Message: "sync", Data: []byte(tc.body)}

			_, err := dw.CreateResource(context.Background(), opts)
			require.Error(t, err)
			_, err = dw.UpdateResource(context.Background(), opts)
			require.Error(t, err)
			require.Empty(t, repoWrites, "repository file must not be created or updated before the kind is rejected")
			requireNoMutations(t, counter)
		})
	}

	t.Run("delete", func(t *testing.T) {
		counter := newCountingResource()
		existing := managedGrafanaObj("namespace", "default", nil)
		existing.SetKind("Preferences")
		counter.existing = existing
		clients := newAllowlistClients(counter, false)
		repo := allowlistRepo(t, map[string][][]byte{"org.yaml": {[]byte(orgPreferenceYAML)}})
		var repoWrites []string
		repo.On("Delete", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { repoWrites = append(repoWrites, args.String(1)) }).Return(nil).Maybe()

		dw := NewDualReadWriter(repo, allowlistParser(clients), nil, stubAuthorizer{}, false)
		_, err := dw.Delete(context.Background(), DualWriteOptions{Path: "org.yaml", Ref: "", Message: "remove"})
		require.Error(t, err)
		require.Empty(t, repoWrites, "repository file must not be deleted before the kind is rejected")
		requireNoMutations(t, counter)
	})
}

// TestKindAllowlist_PullRequestDryRunDoesNotMutate covers the pull-request
// preview, which parses the file and then dry-runs it. A dry-run create is a
// mutation and must not happen for a kind outside the active allowlist.
func TestKindAllowlist_PullRequestDryRunDoesNotMutate(t *testing.T) {
	counter := newCountingResource()
	clients := newAllowlistClients(counter, false)
	parsed, err := allowlistParser(clients).Parse(context.Background(), &repository.FileInfo{
		Path: "org.yaml",
		Data: []byte(orgPreferenceYAML),
	})
	if err != nil {
		requireNoMutations(t, counter)
		return
	}
	require.Error(t, parsed.DryRun(context.Background()))
	requireNoMutations(t, counter)
}

// TestKindAllowlist_ReplaceDoesNotDeleteInactiveOldKind covers full-sync
// replacement. Writing an allowed dashboard must not delete the previous
// object when that object is a kind outside the active allowlist.
func TestKindAllowlist_ReplaceDoesNotDeleteInactiveOldKind(t *testing.T) {
	const oldName = "old-pref"
	existing := managedGrafanaObj(oldName, "default", nil)
	existing.SetAPIVersion("preferences.grafana.app/v1")
	existing.SetKind("Preferences")

	counter := newCountingResource()
	counter.existing = existing
	clients := newAllowlistClients(counter, false)
	repo := allowlistRepo(t, map[string][][]byte{"dash.yaml": {[]byte(dashboardYAML)}})
	mgr := NewResourcesManager(repo, NewFolderManager(repo, nil, NewEmptyFolderTree(), FolderKind), allowlistParser(clients), clients)

	_, gvk, _, err := mgr.ReplaceResourceFromFile(context.Background(), "dash.yaml", "ref", oldName, schema.GroupVersionResource{
		Group:    "preferences.grafana.app",
		Resource: "preferences",
	})
	require.NoError(t, err)
	require.Equal(t, "Dashboard", gvk.Kind)
	for _, write := range counter.writesSnapshot() {
		require.NotEqual(t, "delete", write.op, "replacing a file must not delete a kind outside the active allowlist: %+v", write)
		require.NotEqual(t, "Preferences", write.kind)
	}
}

// Compile-time check that the discovery stand-in satisfies the client interface ForKind uses.
var _ client.DiscoveryClient = kindDiscovery{}

func TestKindAllowlist_UsesProvisioningIdentityManager(t *testing.T) {
	// Ownership annotations are stamped by the parser before the write. The
	// identity that Run installs is asserted on the dashboard create above.
	counter := newCountingResource()
	clients := newAllowlistClients(counter, false)
	parsed, err := allowlistParser(clients).Parse(context.Background(), &repository.FileInfo{
		Path: "dash.yaml",
		Data: []byte(dashboardYAML),
	})
	require.NoError(t, err)
	props, ok := parsed.Meta.GetManagerProperties()
	require.True(t, ok)
	require.Equal(t, utils.ManagerKindRepo, props.Kind)
	require.Equal(t, testRepoName, props.Identity)
}
