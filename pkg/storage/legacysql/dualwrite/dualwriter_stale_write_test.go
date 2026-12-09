package dualwrite_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/api/apitesting"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apiserver/pkg/apis/example"
	examplev1 "k8s.io/apiserver/pkg/apis/example/v1"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// These tests exercise the dual-write update and create paths that clear the
// resource version and replay the caller's object into unified storage. They
// fail while that replay can replace a newer save or recreate a deleted object.

const (
	staleWriteNamespace   = "default"
	staleWriteName        = "widget"
	remediatedHostname    = "remediated-copy"
	attackerHostname      = "attacker-copy"
	staleWriteWaitTimeout = 10 * time.Second
)

var staleWriteGR = schema.GroupResource{Group: "example.apiserver.k8s.io", Resource: "pods"}

func TestDualWriteBackgroundUpdateRestoresStaleObjectAfterNewerSave(t *testing.T) {
	ctx, unified, raw, _ := newStaleWriteStack(t, true)
	seed := seedPod(t, ctx, unified, "original-copy")

	legacy := &staleWriteLegacy{obj: podWith(seed.GetResourceVersion(), string(seed.GetUID()), remediatedHostname)}
	done := make(chan struct{})
	dw := newMode1Writer(t, legacy, &notifyStorage{Storage: unified, done: done})

	_, _, err := dw.Update(ctx, staleWriteName, attackerUpdate(seed), nil, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	waitForBackground(t, done)

	// Legacy remains the read source and still serves the administrator's object.
	// The unified copy must too: this update already lost the race to that save.
	served, err := dw.Get(ctx, staleWriteName, &metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, remediatedHostname, hostnameOf(t, served))
	require.Equal(t, remediatedHostname, hostnameOf(t, mustGet(t, ctx, raw)))
}

func TestDualWriteBackgroundUpdateRecreatesDeletedObject(t *testing.T) {
	ctx, unified, raw, key := newStaleWriteStack(t, false)
	seed := seedPod(t, ctx, unified, "original-copy")

	legacy := &staleWriteLegacy{
		obj: podWith(seed.GetResourceVersion(), string(seed.GetUID()), attackerHostname),
		beforeReturn: func() {
			require.NoError(t, raw.Delete(ctx, key, &example.Pod{}, &storage.Preconditions{}, storage.ValidateAllObjectFunc, nil, storage.DeleteOptions{}))
		},
	}
	done := make(chan struct{})
	dw := newMode1Writer(t, legacy, &notifyStorage{Storage: unified, done: done})

	_, _, err := dw.Update(ctx, staleWriteName, attackerUpdate(seed), nil, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	waitForBackground(t, done)

	err = raw.Get(ctx, key, storage.GetOptions{}, &example.Pod{})
	require.Truef(t, apierrors.IsNotFound(err), "deleted object was recreated: %v", err)
}

func TestDualWriteBackgroundCreateRecreatesDeletedObject(t *testing.T) {
	ctx, unified, raw, key := newStaleWriteStack(t, false)
	seed := seedPod(t, ctx, unified, "original-copy")
	created := podWith(seed.GetResourceVersion(), string(seed.GetUID()), attackerHostname)
	input := created.DeepCopy()
	input.SetUID("")
	input.SetResourceVersion("")

	legacy := &staleWriteLegacy{
		obj: created,
		beforeReturn: func() {
			require.NoError(t, raw.Delete(ctx, key, &example.Pod{}, &storage.Preconditions{}, storage.ValidateAllObjectFunc, nil, storage.DeleteOptions{}))
		},
	}
	done := make(chan struct{})
	dw := newMode1Writer(t, legacy, &notifyStorage{Storage: unified, done: done})

	_, err := dw.Create(ctx, input, nil, &metav1.CreateOptions{})
	require.NoError(t, err)
	waitForBackground(t, done)

	err = raw.Get(ctx, key, storage.GetOptions{}, &example.Pod{})
	require.Truef(t, apierrors.IsNotFound(err), "deleted object was recreated by the background create: %v", err)
}

type staleWriteLegacy struct {
	grafanarest.Storage
	obj          *example.Pod
	beforeReturn func()
}

func (s *staleWriteLegacy) New() runtime.Object { return &example.Pod{} }

func (s *staleWriteLegacy) Get(_ context.Context, _ string, _ *metav1.GetOptions) (runtime.Object, error) {
	return s.obj.DeepCopy(), nil
}

func (s *staleWriteLegacy) Create(_ context.Context, _ runtime.Object, _ rest.ValidateObjectFunc, _ *metav1.CreateOptions) (runtime.Object, error) {
	if s.beforeReturn != nil {
		s.beforeReturn()
	}
	return s.obj.DeepCopy(), nil
}

func (s *staleWriteLegacy) Update(_ context.Context, _ string, _ rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, _ rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	if s.beforeReturn != nil {
		s.beforeReturn()
	}
	return s.obj.DeepCopy(), false, nil
}

type notifyStorage struct {
	grafanarest.Storage
	done chan struct{}
	once sync.Once
}

func (n *notifyStorage) mark() {
	n.once.Do(func() { close(n.done) })
}

func (n *notifyStorage) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	out, err := n.Storage.Create(ctx, obj, createValidation, options)
	n.mark()
	return out, err
}

func (n *notifyStorage) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, createValidation rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, forceAllowCreate bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	out, created, err := n.Storage.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
	n.mark()
	return out, created, err
}

// conflictOnceClient lets the first unified update lose its compare-and-swap
// after a newer write commits, then delegates the retry.
type conflictOnceClient struct {
	resource.ResourceClient
	once   sync.Once
	inject func(context.Context) error
	err    error
}

func (c *conflictOnceClient) Update(ctx context.Context, in *resourcepb.UpdateRequest, opts ...grpc.CallOption) (*resourcepb.UpdateResponse, error) {
	first := false
	c.once.Do(func() { first = true })
	if first {
		c.err = c.inject(ctx)
		return &resourcepb.UpdateResponse{Error: &resourcepb.ErrorResult{
			Code:    http.StatusConflict,
			Reason:  string(metav1.StatusReasonConflict),
			Message: "object was modified",
		}}, nil
	}
	return c.ResourceClient.Update(ctx, in, opts...)
}

func newMode1Writer(t *testing.T, legacy, unified grafanarest.Storage) grafanarest.Storage {
	t.Helper()
	cfg := dualwrite.NewFakeConfig()
	cfg.UnifiedStorage[staleWriteGR.String()] = setting.UnifiedStorageConfig{DualWriterMode: grafanarest.Mode1}
	dw, err := dualwrite.ProvideServiceForTests(cfg).NewStorage(staleWriteGR, legacy, unified)
	require.NoError(t, err)
	return dw
}

func newStaleWriteStack(t *testing.T, race bool) (context.Context, grafanarest.Storage, storage.Interface, string) {
	t.Helper()
	ctx := staleWriteContext()
	srv := newStaleWriteServer(t)
	rawClient := resource.NewLocalResourceClient(srv)
	client := resource.ResourceClient(rawClient)
	rawStore := newStaleWriteAPIStore(t, rawClient)
	var raced *conflictOnceClient
	if race {
		raced = &conflictOnceClient{
			ResourceClient: rawClient,
			inject: func(injectCtx context.Context) error {
				key, err := grafanaregistry.NamespaceKeyFunc(staleWriteGR)(injectCtx, staleWriteName)
				if err != nil {
					return err
				}
				return rawStore.GuaranteedUpdate(injectCtx, key, &example.Pod{}, false, nil, func(existing runtime.Object, _ storage.ResponseMeta) (runtime.Object, *uint64, error) {
					pod := existing.(*example.Pod).DeepCopy()
					pod.Spec.Hostname = remediatedHostname
					return pod, nil, nil
				}, nil)
			},
		}
		client = raced
		t.Cleanup(func() {
			require.NoError(t, raced.err)
		})
	}
	apiStore := newStaleWriteAPIStore(t, client)
	unified := newStaleWriteRegistry(apiStore)
	key, err := grafanaregistry.NamespaceKeyFunc(staleWriteGR)(ctx, staleWriteName)
	require.NoError(t, err)
	return ctx, unified, rawStore, key
}

func newStaleWriteServer(t *testing.T) resource.ResourceServer {
	t.Helper()
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	backend, err := resource.NewKVStorageBackend(resource.KVBackendOptions{
		KvStore:      resource.NewBadgerKV(db),
		WatchOptions: resource.WatchOptions{SettleDelay: time.Millisecond},
	})
	require.NoError(t, err)
	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{Backend: backend})
	require.NoError(t, err)
	_, err = srv.IsHealthy(context.Background(), &resourcepb.HealthCheckRequest{}) //nolint:staticcheck
	require.NoError(t, err)
	return srv
}

func newStaleWriteAPIStore(t *testing.T, client resource.ResourceClient) storage.Interface {
	t.Helper()
	config := storagebackend.NewDefaultConfig(t.TempDir(), staleWriteCodec())
	store, _, err := apistore.NewStorage(
		config.ForResource(staleWriteGR),
		client,
		func(obj runtime.Object) (string, error) {
			accessor, err := meta.Accessor(obj)
			if err != nil {
				return "", err
			}
			return grafanaregistry.NamespaceKeyFunc(staleWriteGR)(staleWriteContext(), accessor.GetName())
		},
		func(val string) (*resourcepb.ResourceKey, error) {
			k, err := grafanaregistry.ParseKey(val)
			if err != nil {
				return nil, err
			}
			return &resourcepb.ResourceKey{Group: k.Group, Resource: k.Resource, Namespace: k.Namespace, Name: k.Name}, nil
		},
		func() runtime.Object { return &example.Pod{} },
		func() runtime.Object { return &example.PodList{} },
		storage.DefaultNamespaceScopedAttr,
		make(map[string]storage.IndexerFunc),
		nil, nil,
		apistore.StorageOptions{},
	)
	require.NoError(t, err)
	return store
}

func newStaleWriteRegistry(store storage.Interface) *registry.Store {
	scheme := staleWriteScheme()
	strategy := grafanaregistry.NewStrategy(scheme, examplev1.SchemeGroupVersion)
	return &registry.Store{
		NewFunc:                  func() runtime.Object { return &example.Pod{} },
		NewListFunc:              func() runtime.Object { return &example.PodList{} },
		DefaultQualifiedResource: staleWriteGR,
		SingularQualifiedResource: schema.GroupResource{
			Group:    staleWriteGR.Group,
			Resource: "pod",
		},
		CreateStrategy: strategy,
		UpdateStrategy: strategy,
		KeyFunc:        grafanaregistry.NamespaceKeyFunc(staleWriteGR),
		KeyRootFunc:    grafanaregistry.KeyRootFunc(staleWriteGR),
		ObjectNameFunc: func(obj runtime.Object) (string, error) {
			accessor, err := meta.Accessor(obj)
			if err != nil {
				return "", err
			}
			return accessor.GetName(), nil
		},
		Storage: registry.DryRunnableStorage{Storage: store, Codec: staleWriteCodec()},
	}
}

func staleWriteScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	metav1.AddToGroupVersion(scheme, metav1.SchemeGroupVersion)
	utilruntime.Must(example.AddToScheme(scheme))
	utilruntime.Must(examplev1.AddToScheme(scheme))
	return scheme
}

func staleWriteCodec() runtime.Codec {
	codecs := serializer.NewCodecFactory(staleWriteScheme())
	return apitesting.TestCodec(codecs, examplev1.SchemeGroupVersion)
}

func staleWriteContext() context.Context {
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  7,
		UserUID: "editor",
		OrgID:   1,
		OrgRole: identity.RoleEditor,
		Login:   "editor",
	})
	return genericapirequest.WithNamespace(ctx, staleWriteNamespace)
}

func seedPod(t *testing.T, ctx context.Context, unified grafanarest.Storage, hostname string) *example.Pod {
	t.Helper()
	created, err := unified.Create(ctx, &example.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: staleWriteName, Namespace: staleWriteNamespace},
		Spec:       example.PodSpec{Hostname: hostname},
	}, nil, &metav1.CreateOptions{})
	require.NoError(t, err)
	pod, ok := created.(*example.Pod)
	require.True(t, ok)
	require.NotEmpty(t, pod.ResourceVersion)
	return pod
}

func attackerUpdate(seed *example.Pod) rest.UpdatedObjectInfo {
	return rest.DefaultUpdatedObjectInfo(podWith(seed.ResourceVersion, string(seed.UID), attackerHostname))
}

func podWith(rv, uid, hostname string) *example.Pod {
	return &example.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            staleWriteName,
			Namespace:       staleWriteNamespace,
			ResourceVersion: rv,
			UID:             types.UID(uid),
		},
		Spec: example.PodSpec{Hostname: hostname},
	}
}

func mustGet(t *testing.T, ctx context.Context, store storage.Interface) runtime.Object {
	t.Helper()
	key, err := grafanaregistry.NamespaceKeyFunc(staleWriteGR)(ctx, staleWriteName)
	require.NoError(t, err)
	out := &example.Pod{}
	require.NoError(t, store.Get(ctx, key, storage.GetOptions{}, out))
	return out
}

func hostnameOf(t *testing.T, obj runtime.Object) string {
	t.Helper()
	pod, ok := obj.(*example.Pod)
	require.Truef(t, ok, "got %T", obj)
	return pod.Spec.Hostname
}

func waitForBackground(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(staleWriteWaitTimeout):
		t.Fatal("background unified write did not finish")
	}
}
