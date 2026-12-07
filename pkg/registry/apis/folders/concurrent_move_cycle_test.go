package folders

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"

	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// TestConcurrentFolderMovesCannotParentEachOther is the admission check that
// runs inside a folder update, before that update is stored. Two moves are
// applied together: A under B, and B under A. Each update reads the other
// folder before either write is stored. The stored parents must not form a cycle.
func TestConcurrentFolderMovesCannotParentEachOther(t *testing.T) {
	// A single move is still allowed, and a later move that would close the
	// cycle is refused once the first parent is stored.
	sequential := newMoveStore(false)
	sequential.objs["folder-a"] = managedRootFolder("folder-a", "Folder A")
	sequential.objs["folder-b"] = managedRootFolder("folder-b", "Folder B")
	require.NoError(t, admitMove(t, sequential, "folder-a", "folder-b"))
	err := admitMove(t, sequential, "folder-b", "folder-a")
	require.Error(t, err)
	require.ErrorContains(t, err, "circular")
	_, storedParent := sequential.parents("folder-a", "folder-b")
	require.NotEqual(t, "folder-a", storedParent)

	store := newMoveStore(true)
	store.objs["folder-a"] = managedRootFolder("folder-a", "Folder A")
	store.objs["folder-b"] = managedRootFolder("folder-b", "Folder B")

	errA, errB := admitConcurrentMoves(t, store)
	parentA, parentB := store.parents("folder-a", "folder-b")
	require.Falsef(t, parentA == "folder-b" && parentB == "folder-a",
		"concurrent moves stored a parent cycle (move A: %v, move B: %v)", errA, errB)
}

func admitConcurrentMoves(t *testing.T, store *moveStore) (error, error) {
	t.Helper()
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errA = admitMove(t, store, "folder-a", "folder-b")
	}()
	go func() {
		defer wg.Done()
		errB = admitMove(t, store, "folder-b", "folder-a")
	}()
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent folder moves did not finish")
	}
	return errA, errB
}

func admitMove(t *testing.T, store *moveStore, name, newParent string) error {
	t.Helper()
	current := store.copy(name)
	updated := current.DeepCopy()
	accessor, err := utils.MetaAccessor(updated)
	require.NoError(t, err)
	accessor.SetFolder(newParent)

	storage := newCascadeDeleteStorage(store, nil, nil, nil, nil, nil)
	_, _, err = storage.Update(
		context.Background(),
		name,
		rest.DefaultUpdatedObjectInfo(updated),
		nil,
		store.updateValidation(),
		false,
		&metav1.UpdateOptions{},
	)
	return err
}

func managedRootFolder(name, title string) *folders.Folder {
	return &folders.Folder{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			Namespace:       "org-1",
			ResourceVersion: "1",
			Annotations: map[string]string{
				utils.AnnoKeyManagerKind:     string(utils.ManagerKindRepo),
				utils.AnnoKeyManagerIdentity: "git-sync",
			},
		},
		Spec: folders.FolderSpec{Title: title},
	}
}

func (s *moveStore) copy(name string) *folders.Folder {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.objs[name].DeepCopy()
}

func (s *moveStore) parents(a, b string) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return folderParent(s.objs[a]), folderParent(s.objs[b])
}

func folderParent(folder *folders.Folder) string {
	accessor, err := utils.MetaAccessor(folder)
	if err != nil {
		return ""
	}
	return accessor.GetFolder()
}

// moveStore follows the folder update order in generic registry and unified
// storage: validating admission runs, then the new object is written. The
// window flag holds both writes until both admission checks have finished, so
// a second read of the same parents during admission still sees the old tree.
type moveStore struct {
	grafanarest.Storage
	mu         sync.Mutex
	objs       map[string]*folders.Folder
	keyMu      map[string]*sync.Mutex
	gate       *moveGate
	holdWindow bool
}

func newMoveStore(holdWindow bool) *moveStore {
	return &moveStore{
		objs:       map[string]*folders.Folder{},
		keyMu:      map[string]*sync.Mutex{},
		gate:       newMoveGate(),
		holdWindow: holdWindow,
	}
}

func (s *moveStore) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	folder, ok := s.objs[name]
	if !ok {
		return nil, apierrors.NewNotFound(folders.FolderResourceInfo.GroupResource(), name)
	}
	return folder.DeepCopyObject(), nil
}

func (s *moveStore) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	concurrent := false
	if s.holdWindow {
		concurrent = s.gate.begin()
	}
	s.lockKey(name).Lock()
	defer s.lockKey(name).Unlock()

	existing, err := s.Get(ctx, name, &metav1.GetOptions{})
	if err != nil {
		if s.holdWindow {
			s.gate.release()
		}
		return nil, false, err
	}
	obj, err := objInfo.UpdatedObject(ctx, existing)
	if err != nil {
		if s.holdWindow {
			s.gate.release()
		}
		return nil, false, err
	}
	if updateValidation != nil {
		if err := updateValidation(ctx, obj.DeepCopyObject(), existing.DeepCopyObject()); err != nil {
			if s.holdWindow {
				s.gate.release()
			}
			return nil, false, err
		}
	}
	if s.holdWindow {
		s.gate.afterValidation(concurrent)
	}

	updated := obj.(*folders.Folder)
	s.mu.Lock()
	s.objs[name] = updated.DeepCopy()
	s.mu.Unlock()
	return updated, false, nil
}

func (s *moveStore) updateValidation() rest.ValidateObjectUpdateFunc {
	parents := newParentsGetter(s, 8)
	searcher := emptyFolderSearch{}
	return func(ctx context.Context, obj, old runtime.Object) error {
		return validateOnUpdate(ctx, obj.(*folders.Folder), old.(*folders.Folder), s, parents, searcher, nil, 8)
	}
}

func (s *moveStore) lockKey(name string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, ok := s.keyMu[name]
	if !ok {
		lock = &sync.Mutex{}
		s.keyMu[name] = lock
	}
	return lock
}

// moveGate makes two updates overlap between admission and the write. A second
// parent read that happens before the write still observes the pre-move tree.
type moveGate struct {
	mu        sync.Mutex
	started   int
	validated int
	single    bool
	startOnce sync.Once
	validOnce sync.Once
	startedCh chan struct{}
	validCh   chan struct{}
}

func newMoveGate() *moveGate {
	return &moveGate{
		startedCh: make(chan struct{}),
		validCh:   make(chan struct{}),
	}
}

func (g *moveGate) begin() bool {
	g.mu.Lock()
	g.started++
	n := g.started
	single := g.single
	g.mu.Unlock()
	if single {
		return false
	}
	if n == 1 {
		select {
		case <-g.startedCh:
			return true
		case <-time.After(time.Second):
			g.mu.Lock()
			g.single = true
			g.mu.Unlock()
			return false
		}
	}
	g.startOnce.Do(func() { close(g.startedCh) })
	g.mu.Lock()
	single = g.single
	g.mu.Unlock()
	return !single
}

func (g *moveGate) afterValidation(concurrent bool) {
	if !concurrent {
		return
	}
	g.mu.Lock()
	g.validated++
	n := g.validated
	g.mu.Unlock()
	if n >= 2 {
		g.release()
	}
	select {
	case <-g.validCh:
	case <-time.After(time.Second):
	}
}

func (g *moveGate) release() {
	g.validOnce.Do(func() { close(g.validCh) })
}

type emptyFolderSearch struct {
	resourcepb.ResourceIndexClient
}

func (emptyFolderSearch) Search(context.Context, *resourcepb.ResourceSearchRequest, ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	return &resourcepb.ResourceSearchResponse{Results: &resourcepb.ResourceTable{}}, nil
}
