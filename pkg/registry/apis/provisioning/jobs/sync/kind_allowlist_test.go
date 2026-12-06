package sync

import (
	"context"
	"reflect"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
)

// recordingResource is the apiserver stand-in. Real ForKind wraps whatever
// dynamic.Resource the factory's client returns; this one records mutations.
type recordingResource struct {
	writes  []string
	deletes int
}

func (c *recordingResource) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.writes = append(c.writes, obj.GetKind()+"/"+obj.GetName())
	return obj.DeepCopy(), nil
}

func (c *recordingResource) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.writes = append(c.writes, "update "+obj.GetKind()+"/"+obj.GetName())
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "objects"}, obj.GetName())
}

func (c *recordingResource) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("unexpected UpdateStatus")
}

func (c *recordingResource) Delete(_ context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	c.deletes++
	c.writes = append(c.writes, "delete "+name)
	return nil
}

func (c *recordingResource) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return apierrors.NewBadRequest("unexpected DeleteCollection")
}

func (c *recordingResource) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "objects"}, name)
}

func (c *recordingResource) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (c *recordingResource) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, apierrors.NewBadRequest("unexpected Watch")
}

func (c *recordingResource) Patch(context.Context, string, k8stypes.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("unexpected Patch")
}

func (c *recordingResource) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("unexpected Apply")
}

func (c *recordingResource) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewBadRequest("unexpected ApplyStatus")
}

// kindDiscovery returns the GVR a successful DiscoveryClientImpl lookup returns
// (client/discovery.go GetResourceForKind and GetPreferredVesion). It does not
// consult the provisioning allowlist, and it does not call the apiserver.
type kindDiscovery struct {
	discovery.DiscoveryInterface
	byKind map[schema.GroupVersionKind]string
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
	for gvk, plural := range d.byKind {
		if gvk.Group == gr.Group && plural == gr.Resource {
			return schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: plural}, gvk, nil
		}
	}
	return schema.GroupVersionResource{}, schema.GroupVersionKind{}, apierrors.NewNotFound(gr, gr.Resource)
}

func (d kindDiscovery) WaitForAvailability(context.Context, schema.GroupVersion) error { return nil }

type namespacedDynamic struct{ dynamic.ResourceInterface }

func (n namespacedDynamic) Namespace(string) dynamic.ResourceInterface { return n.ResourceInterface }

type singleDynamic struct{ iface dynamic.ResourceInterface }

func (s singleDynamic) Resource(schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return namespacedDynamic{ResourceInterface: s.iface}
}

// syncClientsProvider is the clientsProvider ForKind/ForResource call. The
// interface is unexported, so the real factory receives it by field address.
type syncClientsProvider struct {
	dyn  dynamic.Interface
	disc client.DiscoveryClient
}

func (p syncClientsProvider) GetClientsForKind(context.Context, schema.GroupVersionKind) (dynamic.Interface, client.DiscoveryClient, error) {
	return p.dyn, p.disc, nil
}

func (p syncClientsProvider) GetClientsForResource(context.Context, schema.GroupVersionResource) (dynamic.Interface, client.DiscoveryClient, error) {
	return p.dyn, p.disc, nil
}

func injectClientsProvider(factory resources.ClientFactory, provider syncClientsProvider) {
	field := reflect.ValueOf(factory).Elem().FieldByName("clientsProvider")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(provider))
}

func productClients(counter *recordingResource) (resources.ClientFactory, resources.ResourceClients) {
	supported, err := resources.ParseSupportedResources([]string{
		"folder.grafana.app/Folder:folder",
		"dashboard.grafana.app/Dashboard:folder",
		"dashboard.grafana.app/LibraryPanel:folder:disabled",
		"playlist.grafana.app/Playlist:disabled",
	})
	if err != nil {
		panic(err)
	}
	byKind := map[schema.GroupVersionKind]string{
		{Group: "folder.grafana.app", Version: "v1beta1", Kind: "Folder"}:           "folders",
		{Group: "dashboard.grafana.app", Version: "v0alpha1", Kind: "Dashboard"}:    "dashboards",
		{Group: "dashboard.grafana.app", Version: "v0alpha1", Kind: "LibraryPanel"}: "librarypanels",
		{Group: "playlist.grafana.app", Version: "v0alpha1", Kind: "Playlist"}:      "playlists",
		{Group: "preferences.grafana.app", Version: "v1", Kind: "Preferences"}:      "preferences",
		{Group: "iam.grafana.app", Version: "v0alpha1", Kind: "Team"}:               "teams",
	}
	factory := resources.NewClientFactory(apiserver.WithoutRestConfig, supported...)
	injectClientsProvider(factory, syncClientsProvider{
		dyn:  singleDynamic{iface: counter},
		disc: kindDiscovery{byKind: byKind},
	})
	clients, err := factory.Clients(context.Background(), "default")
	if err != nil {
		panic(err)
	}
	return factory, clients
}

// repoResources delegates the file write to the real ResourcesManager and
// leaves every other RepositoryResources method unimplemented. Incremental
// create of a file only calls WriteResourceFromFile.
type repoResources struct {
	resources.RepositoryResources
	mgr *resources.ResourcesManager
}

func (r repoResources) WriteResourceFromFile(ctx context.Context, path, ref string, opts ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return r.mgr.WriteResourceFromFile(ctx, path, ref, opts...)
}

func TestIncrementalSync_RejectsPreferenceFile(t *testing.T) {
	const path = "org.yaml"
	body := []byte(`apiVersion: preferences.grafana.app/v1
kind: Preferences
metadata:
  name: namespace
spec:
  homeDashboardUID: attacker-dash
`)

	counter := &recordingResource{}
	factory, clients := productClients(counter)
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "test-repo", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.LocalRepositoryType,
			Sync: provisioning.SyncOptions{Enabled: true},
		},
	}
	repo := repository.NewMockReaderWriter(t)
	repo.On("Config").Return(cfg).Maybe()
	repo.On("Read", mock.Anything, path, mock.Anything).Return(&repository.FileInfo{Path: path, Data: body}, nil).Maybe()

	parser, err := resources.NewParserFactory(factory, false).GetParser(context.Background(), repo)
	require.NoError(t, err)
	mgr := resources.NewResourcesManager(repo, resources.NewFolderManager(repo, nil, resources.NewEmptyFolderTree(), resources.FolderKind), parser, clients)

	progress := jobs.NewMockJobProgressRecorder(t)
	var results []jobs.JobResourceResult
	progress.On("TooManyErrors").Return(nil).Maybe()
	progress.On("HasDirPathFailedCreation", mock.Anything).Return(false).Maybe()
	progress.On("Record", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		results = append(results, args.Get(1).(jobs.JobResourceResult))
	}).Return().Maybe()

	tracer := tracing.NewNoopTracerService()
	ctx, span := tracer.Start(context.Background(), "test")
	defer span.End()

	_, err = applyIncrementalChanges(ctx, []repository.VersionedFileChange{{
		Action: repository.FileActionCreated,
		Path:   path,
		Ref:    "ref",
	}}, repoResources{mgr: mgr}, progress, tracer, span.(trace.Span), quotas.NewInMemoryQuotaTracker(0, 0), false, nil, nil)
	require.NoError(t, err)
	require.NotEmpty(t, results)
	require.Error(t, results[0].Error(), "incremental sync must reject a preferences file")
	require.Empty(t, counter.writes, "incremental sync must not create the preference: %+v", counter.writes)
}

func TestFullSync_DeleteSkipsInactiveKind(t *testing.T) {
	gvr := schema.GroupVersionResource{Group: "preferences.grafana.app", Resource: "preferences"}
	counter := &recordingResource{}
	_, clients := productClients(counter)

	progress := jobs.NewMockJobProgressRecorder(t)
	var results []jobs.JobResourceResult
	progress.On("HasDirPathFailedCreation", mock.Anything).Return(false).Maybe()
	progress.On("HasDirPathFailedDeletion", mock.Anything).Return(false).Maybe()
	progress.On("Record", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		results = append(results, args.Get(1).(jobs.JobResourceResult))
	}).Return().Maybe()

	tracer := tracing.NewNoopTracerService()
	ctx, span := tracer.Start(context.Background(), "test")
	defer span.End()

	retry := applyChange(ctx, ResourceFileChange{
		Path:   "org.yaml",
		Action: repository.FileActionDeleted,
		Existing: &provisioning.ResourceListItem{
			Path:     "org.yaml",
			Group:    gvr.Group,
			Resource: gvr.Resource,
			Name:     "namespace",
		},
	}, clients, "ref", resources.NewMockRepositoryResources(t), progress, tracer, quotas.NewInMemoryQuotaTracker(1, 10), false, nil)
	require.False(t, retry)
	require.NotEmpty(t, results)
	require.Error(t, results[0].Error(), "full sync must not delete a kind outside the active allowlist")
	require.Zero(t, counter.deletes)
}
