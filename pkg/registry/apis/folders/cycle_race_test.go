package folders

import (
	"context"
	"sync"
	"testing"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	claims "github.com/grafana/authlib/types"
	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// parentReadGate holds parent-chain reads until every overlapping move has
// taken its admission read, then lets the writes proceed. A second read of the
// same chain, still before either write, observes the same pre-write folders.
type parentReadGate struct {
	once    sync.Once
	ready   chan struct{}
	mu      sync.Mutex
	entered int
	need    int
}

func newParentReadGate(need int) *parentReadGate {
	return &parentReadGate{ready: make(chan struct{}), need: need}
}

func (g *parentReadGate) enter() {
	g.mu.Lock()
	g.entered++
	if g.entered >= g.need {
		g.once.Do(func() { close(g.ready) })
	}
	g.mu.Unlock()
	select {
	case <-g.ready:
	case <-time.After(2 * time.Second):
	}
}

func (g *parentReadGate) wait() {
	select {
	case <-g.ready:
	case <-time.After(2 * time.Second):
	}
}

// gatingGetter is the rest.Getter validateOnUpdate uses to read the destination
// folder. enter() runs before the storage read, so both moves snapshot the
// pre-write parents.
type gatingGetter struct {
	inner rest.Getter
	gate  *parentReadGate
}

func (g *gatingGetter) Get(ctx context.Context, name string, options *metav1.GetOptions) (runtime.Object, error) {
	if g.gate != nil {
		g.gate.enter()
	}
	return g.inner.Get(ctx, name, options)
}

// gatedClient delays the storage write that follows admission until both moves
// have finished their parent reads. The bytes written are whatever admission
// already accepted.
type gatedClient struct {
	resource.ResourceClient
	gate *parentReadGate
}

func (c *gatedClient) Update(ctx context.Context, in *resourcepb.UpdateRequest, opts ...grpc.CallOption) (*resourcepb.UpdateResponse, error) {
	if c.gate != nil {
		c.gate.wait()
	}
	return c.ResourceClient.Update(ctx, in, opts...)
}

type moveHarness struct {
	ctx      context.Context
	store    *registry.Store
	validate rest.ValidateObjectUpdateFunc
}

func newMoveHarness(t *testing.T, gate *parentReadGate) *moveHarness {
	t.Helper()

	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	kv := resource.NewBadgerKV(db)
	backend, err := resource.NewKVStorageBackend(resource.KVBackendOptions{KvStore: kv})
	require.NoError(t, err)
	server, err := resource.NewResourceServer(resource.ResourceServerOptions{Backend: backend})
	require.NoError(t, err)

	client := resource.ResourceClient(resource.NewLocalResourceClient(server))
	if gate != nil {
		client = &gatedClient{ResourceClient: client, gate: gate}
	}

	scheme := runtime.NewScheme()
	metav1.AddToGroupVersion(scheme, metav1.SchemeGroupVersion)
	gv := foldersv1.FolderResourceInfo.GroupVersion()
	scheme.AddKnownTypes(gv, &foldersv1.Folder{}, &foldersv1.FolderList{})
	codec := serializer.NewCodecFactory(scheme).LegacyCodec(gv)

	gr := foldersv1.FolderResourceInfo.GroupResource()
	config := storagebackend.NewDefaultConfig("/folders", codec)
	storageIface, _, err := apistore.NewStorage(
		config.ForResource(gr),
		client,
		func(obj runtime.Object) (string, error) {
			accessor, err := meta.Accessor(obj)
			if err != nil {
				return "", err
			}
			nsCtx := genericapirequest.WithNamespace(context.Background(), accessor.GetNamespace())
			return grafanaregistry.NamespaceKeyFunc(gr)(nsCtx, accessor.GetName())
		},
		func(val string) (*resourcepb.ResourceKey, error) {
			k, err := grafanaregistry.ParseKey(val)
			if err != nil {
				return nil, err
			}
			return &resourcepb.ResourceKey{
				Namespace: k.Namespace,
				Group:     k.Group,
				Resource:  k.Resource,
				Name:      k.Name,
			}, nil
		},
		func() runtime.Object { return &foldersv1.Folder{} },
		func() runtime.Object { return &foldersv1.FolderList{} },
		storage.DefaultNamespaceScopedAttr,
		make(map[string]storage.IndexerFunc),
		nil,
		nil,
		apistore.StorageOptions{EnableFolderSupport: true, GVK: gv.WithKind("Folder")},
	)
	require.NoError(t, err)

	strategy := grafanaregistry.NewStrategy(scheme, gv)
	reg := &registry.Store{
		NewFunc:                  func() runtime.Object { return &foldersv1.Folder{} },
		NewListFunc:              func() runtime.Object { return &foldersv1.FolderList{} },
		KeyRootFunc:              grafanaregistry.KeyRootFunc(gr),
		KeyFunc:                  grafanaregistry.NamespaceKeyFunc(gr),
		DefaultQualifiedResource: gr,
		CreateStrategy:           strategy,
		UpdateStrategy:           strategy,
		DeleteStrategy:           strategy,
		Storage: registry.DryRunnableStorage{
			Storage: storageIface,
			Codec:   codec,
		},
	}

	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:           claims.TypeUser,
		UserID:         1,
		UserUID:        "editor",
		OrgID:          1,
		OrgRole:        identity.RoleEditor,
		IsGrafanaAdmin: false,
	})
	ctx = genericapirequest.WithNamespace(ctx, "default")

	h := &moveHarness{ctx: ctx, store: reg}
	getter := &gatingGetter{inner: reg, gate: gate}
	h.validate = func(ctx context.Context, obj, old runtime.Object) error {
		return validateOnUpdate(ctx, obj.(*foldersv1.Folder), old.(*foldersv1.Folder), getter, newParentsGetter(getter, 4), &mockSearchClient{}, nil, 4)
	}
	return h
}

func (h *moveHarness) createRoot(t *testing.T, name, title string) {
	t.Helper()
	obj := &foldersv1.Folder{
		TypeMeta:   metav1.TypeMeta{APIVersion: foldersv1.SchemeGroupVersion.String(), Kind: "Folder"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       foldersv1.FolderSpec{Title: title},
	}
	key, err := h.store.KeyFunc(h.ctx, name)
	require.NoError(t, err)
	require.NoError(t, h.store.Storage.Storage.Create(h.ctx, key, obj, &foldersv1.Folder{}, 0))
}

func (h *moveHarness) move(name, newParent string) error {
	got, err := h.store.Get(h.ctx, name, &metav1.GetOptions{})
	if err != nil {
		return err
	}
	obj := got.(*foldersv1.Folder).DeepCopy()
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return err
	}
	meta.SetFolder(newParent)
	_, _, err = h.store.Update(h.ctx, name, rest.DefaultUpdatedObjectInfo(obj), nil, h.validate, false, &metav1.UpdateOptions{})
	return err
}

func (h *moveHarness) parent(t *testing.T, name string) string {
	t.Helper()
	got, err := h.store.Get(h.ctx, name, &metav1.GetOptions{})
	require.NoError(t, err)
	meta, err := utils.MetaAccessor(got)
	require.NoError(t, err)
	return meta.GetFolder()
}

func TestSequentialMoveUnderOwnDescendantIsRejected(t *testing.T) {
	h := newMoveHarness(t, nil)
	h.createRoot(t, "folder-a", "A")
	h.createRoot(t, "folder-b", "B")

	require.NoError(t, h.move("folder-a", "folder-b"))
	err := h.move("folder-b", "folder-a")
	require.Error(t, err)
	require.ErrorIs(t, err, folder.ErrCircularReference)
	require.Equal(t, "folder-b", h.parent(t, "folder-a"))
	require.Empty(t, h.parent(t, "folder-b"))
}

func TestOverlappingMovesCannotCreateACycle(t *testing.T) {
	// Two root folders. Each admission read of the destination is held until
	// the other move has taken the same read, and neither write is issued
	// until both reads have returned. Re-reading the destination before the
	// write still observes the original roots.
	gate := newParentReadGate(2)
	h := newMoveHarness(t, gate)
	h.createRoot(t, "folder-a", "A")
	h.createRoot(t, "folder-b", "B")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs[0] = h.move("folder-a", "folder-b")
	}()
	go func() {
		defer wg.Done()
		errs[1] = h.move("folder-b", "folder-a")
	}()
	wg.Wait()

	parentA := h.parent(t, "folder-a")
	parentB := h.parent(t, "folder-b")
	require.Falsef(t, parentA == "folder-b" && parentB == "folder-a",
		"overlapping moves persisted a cycle (move A under B: %v, move B under A: %v)", errs[0], errs[1])
	require.Falsef(t, errs[0] == nil && errs[1] == nil,
		"both moves were admitted (A parent %q, B parent %q)", parentA, parentB)
}
