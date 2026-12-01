package folders

import (
	"context"
	"sync"
	"testing"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/apitesting"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	claims "github.com/grafana/authlib/types"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// An editor who can create root folders receives edit on each of them, and edit
// includes create and update (schema_folder.fga can_create/can_update). Two
// overlapping moves each read the destination's parents, see a root, and then
// write. The reads are not locked with the writes, so both moves are accepted
// and the stored parents form a cycle.
func TestConcurrentRootMovesDoNotPersistParentCycle(t *testing.T) {
	ctx, store := newFolderMoveStorage(t)
	const (
		namespace = "org-1"
		folderA   = "folder-a"
		folderB   = "folder-b"
	)
	ctx = request.WithNamespace(ctx, namespace)

	require.NoError(t, createRootFolder(ctx, store, namespace, folderA))
	require.NoError(t, createRootFolder(ctx, store, namespace, folderB))

	getter := delayingGetter{
		Getter: storageFolderGetter{store: store, namespace: namespace},
		delay:  500 * time.Millisecond,
	}
	parents := newParentsGetter(getter, setting.DefaultMaxNestedFolderDepth)

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	errs := make([]error, 2)
	for i, move := range []struct{ name, parent string }{{folderA, folderB}, {folderB, folderA}} {
		go func(i int, name, parent string) {
			defer wg.Done()
			<-start
			errs[i] = moveFolder(ctx, store, getter, parents, &mockSearchClient{}, namespace, name, parent)
		}(i, move.name, move.parent)
	}
	close(start)
	wg.Wait()

	parentA := storedParent(t, ctx, store, namespace, folderA)
	parentB := storedParent(t, ctx, store, namespace, folderB)
	if parentA == folderB && parentB == folderA {
		t.Fatalf("concurrent moves persisted a parent cycle (move errors: %v, %v)", errs[0], errs[1])
	}
}

func moveFolder(ctx context.Context, store storage.Interface, getter rest.Getter, parents parentsGetter, searcher resourcepb.ResourceIndexClient, namespace, name, newParent string) error {
	key := folderStorageKey(namespace, name)
	return store.GuaranteedUpdate(ctx, key, &folders.Folder{}, false, nil, func(existing runtime.Object, _ storage.ResponseMeta) (runtime.Object, *uint64, error) {
		current, ok := existing.(*folders.Folder)
		if !ok || current.GetName() == "" {
			return nil, nil, apierrors.NewNotFound(folders.FolderResourceInfo.GroupResource(), name)
		}
		oldMeta, err := utils.MetaAccessor(current)
		if err != nil {
			return nil, nil, err
		}
		updated := current.DeepCopyObject().(*folders.Folder)
		updatedMeta, err := utils.MetaAccessor(updated)
		if err != nil {
			return nil, nil, err
		}
		updatedMeta.SetFolder(newParent)
		// Same verbs on the stored parent and the destination: Editor edit on
		// both roots, which is not an escalation. The parent walk still runs.
		access := editorMoveAccess(name, oldMeta.GetFolder(), newParent)
		if err := validateOnUpdate(ctx, updated, current, getter, parents, searcher, access, setting.DefaultMaxNestedFolderDepth); err != nil {
			return nil, nil, err
		}
		return updated, nil, nil
	}, nil)
}

// editorMoveAccess allows the verbs an Editor holds on both root folders.
// folders:edit grants get, create, update, and delete, and not setPermissions.
// The same verbs are allowed under the old and new parent, so the move is not
// an escalation. Destination create is allowed as well.
func editorMoveAccess(source, oldParent, newParent string) *mockAccessClient {
	gvr := folders.FolderResourceInfo.GroupVersionResource()
	verbs := []string{utils.VerbGet, utils.VerbCreate, utils.VerbUpdate, utils.VerbDelete}
	allows := []allow{{
		group: gvr.Group, resource: gvr.Resource, verb: utils.VerbCreate, name: "", folder: newParent,
	}}
	for _, verb := range verbs {
		allows = append(allows,
			allow{group: gvr.Group, resource: gvr.Resource, verb: verb, name: source, folder: oldParent},
			allow{group: gvr.Group, resource: gvr.Resource, verb: verb, name: source, folder: newParent},
		)
	}
	return newMockAccessClient(allows)
}

type storageFolderGetter struct {
	store     storage.Interface
	namespace string
}

func (g storageFolderGetter) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	obj := &folders.Folder{}
	if err := g.store.Get(ctx, folderStorageKey(g.namespace, name), storage.GetOptions{}, obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// delayingGetter widens the gap between the parent read in validateOnUpdate and
// the write in apistore.Storage.GuaranteedUpdate. A fix that only reads the
// parents again before the write still observes the pre-move folders, because
// both moves are inside that read while neither write has started.
type delayingGetter struct {
	rest.Getter
	delay time.Duration
}

func (g delayingGetter) Get(ctx context.Context, name string, options *metav1.GetOptions) (runtime.Object, error) {
	timer := time.NewTimer(g.delay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, ctx.Err()
	case <-timer.C:
	}
	return g.Getter.Get(ctx, name, options)
}

func newFolderMoveStorage(t *testing.T) (context.Context, storage.Interface) {
	t.Helper()
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = db.Close()
	})

	kv := resource.NewBadgerKV(db)
	backend, err := resource.NewKVStorageBackend(resource.KVBackendOptions{KvStore: kv})
	require.NoError(t, err)
	server, err := resource.NewResourceServer(resource.ResourceServerOptions{Backend: backend})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Stop(stopCtx)
	})

	scheme := runtime.NewScheme()
	gv := folders.SchemeGroupVersion
	scheme.AddKnownTypes(gv, &folders.Folder{}, &folders.FolderList{})
	metav1.AddToGroupVersion(scheme, gv)
	codecs := serializer.NewCodecFactory(scheme)

	gr := folders.FolderResourceInfo.GroupResource()
	config := storagebackend.NewDefaultConfig("", apitesting.TestCodec(codecs, gv))
	store, _, err := apistore.NewStorage(
		config.ForResource(gr),
		resource.NewLocalResourceClient(server),
		func(obj runtime.Object) (string, error) {
			accessor, err := meta.Accessor(obj)
			if err != nil {
				return "", err
			}
			return folderStorageKey(accessor.GetNamespace(), accessor.GetName()), nil
		},
		nil,
		func() runtime.Object { return &folders.Folder{} },
		func() runtime.Object { return &folders.FolderList{} },
		storage.DefaultNamespaceScopedAttr,
		nil,
		nil,
		nil,
		apistore.StorageOptions{EnableFolderSupport: true},
	)
	require.NoError(t, err)

	user := &identity.StaticRequester{
		Type:    claims.TypeUser,
		UserID:  2,
		UserUID: "editor",
		OrgID:   1,
		OrgRole: identity.RoleEditor,
		Login:   "editor",
	}
	return identity.WithRequester(context.Background(), user), store
}

func createRootFolder(ctx context.Context, store storage.Interface, namespace, name string) error {
	obj := &folders.Folder{
		TypeMeta: metav1.TypeMeta{APIVersion: folders.SchemeGroupVersion.String(), Kind: "Folder"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			UID:       types.UID(name),
		},
		Spec: folders.FolderSpec{Title: name},
	}
	return store.Create(ctx, folderStorageKey(namespace, name), obj, &folders.Folder{}, 0)
}

func storedParent(t *testing.T, ctx context.Context, store storage.Interface, namespace, name string) string {
	t.Helper()
	obj := &folders.Folder{}
	require.NoError(t, store.Get(ctx, folderStorageKey(namespace, name), storage.GetOptions{}, obj))
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	return meta.GetFolder()
}

func folderStorageKey(namespace, name string) string {
	return (&grafanaregistry.Key{
		Group:     folders.FolderResourceInfo.GroupResource().Group,
		Resource:  folders.FolderResourceInfo.GroupResource().Resource,
		Namespace: namespace,
		Name:      name,
	}).String()
}
