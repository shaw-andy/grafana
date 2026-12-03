package folders

import (
	"context"
	"runtime/debug"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/client-go/dynamic"

	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// annotationChildSearcher lists child folders from the grafana.app/folder annotation on the
// same objects the folder store holds. The search index stores that annotation as the
// standard "folder" field (IndexableDocument.Folder), and cascade delete selects children
// with an equality filter on that field.
type annotationChildSearcher struct {
	resourcepb.ResourceIndexClient

	mu      sync.Mutex
	folders map[string]*foldersv1.Folder
	calls   map[string]int
}

func (s *annotationChildSearcher) Search(_ context.Context, req *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	parents := folderFilterValues(req)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, parent := range parents {
		s.calls[parent]++
	}

	folderResource := foldersv1.FolderResourceInfo.GroupVersionResource().Resource
	if req.Options == nil || req.Options.Key == nil || req.Options.Key.Resource != folderResource {
		return &resourcepb.ResourceSearchResponse{Results: &resourcepb.ResourceTable{}, TotalHits: 0}, nil
	}

	names := make([]string, 0)
	for name, fol := range s.folders {
		meta, err := utils.MetaAccessor(fol)
		if err != nil {
			continue
		}
		if slices.Contains(parents, meta.GetFolder()) {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	rows := make([]*resourcepb.ResourceTableRow, 0, len(names))
	for _, name := range names {
		rows = append(rows, &resourcepb.ResourceTableRow{Key: &resourcepb.ResourceKey{Name: name}})
	}
	return &resourcepb.ResourceSearchResponse{
		Results:   &resourcepb.ResourceTable{Rows: rows},
		TotalHits: int64(len(rows)),
	}, nil
}

func (s *annotationChildSearcher) callsFor(parent string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[parent]
}

func folderWithParent(name, title, parent string) *foldersv1.Folder {
	fol := &foldersv1.Folder{}
	fol.Name = name
	fol.Namespace = "default"
	fol.Spec.Title = title
	if parent != "" {
		fol.Annotations = map[string]string{utils.AnnoKeyFolder: parent}
	}
	return fol
}

func countNames(names []string) map[string]int {
	counts := make(map[string]int, len(names))
	for _, name := range names {
		counts[name]++
	}
	return counts
}

// TestCascadeDelete_CyclicFolderGraphTerminates force-deletes a folder whose parent
// annotations form a cycle. The search index reports each folder as the other's child.
// Delete must return after visiting each folder once. Re-entering a folder, or failing
// to return, is the unbounded recursion that grows the goroutine stack until the runtime
// aborts the process.
func TestCascadeDelete_CyclicFolderGraphTerminates(t *testing.T) {
	// Keep a failing run from growing a multi-megabyte stack. A visited walk fits; a cycle does not.
	previous := debug.SetMaxStack(8 << 20)
	t.Cleanup(func() { debug.SetMaxStack(previous) })

	tests := []struct {
		name    string
		folders map[string]*foldersv1.Folder
		root    string
	}{
		{
			name: "mutual parents",
			folders: map[string]*foldersv1.Folder{
				"folder-a": folderWithParent("folder-a", "Folder A", "folder-b"),
				"folder-b": folderWithParent("folder-b", "Folder B", "folder-a"),
			},
			root: "folder-a",
		},
		{
			name: "three folder cycle",
			folders: map[string]*foldersv1.Folder{
				"folder-a": folderWithParent("folder-a", "Folder A", "folder-c"),
				"folder-b": folderWithParent("folder-b", "Folder B", "folder-a"),
				"folder-c": folderWithParent("folder-c", "Folder C", "folder-b"),
			},
			root: "folder-a",
		},
		{
			name: "folder is its own parent",
			folders: map[string]*foldersv1.Folder{
				"folder-a": folderWithParent("folder-a", "Folder A", "folder-a"),
			},
			root: "folder-a",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setKubernetesFolderCascadeDeleteToggle(t, true)
			store := &fakeFolderStorage{existing: tt.folders}
			searcher := &annotationChildSearcher{folders: tt.folders, calls: map[string]int{}}
			s := &cascadeDeleteStorage{
				Storage:         store,
				searcher:        searcher,
				dashboardClient: nilDashboardClient,
				variableClient:  nilVariableClient,
			}

			// Runs on the test goroutine: the feature flag is scoped to it, and this is the
			// stack an unbounded walk grows until the runtime aborts the process.
			// Returning an error is enough when the walk stops; success is enough when
			// each folder is removed once. Re-entering a folder is not.
			_, _, _ = s.Delete(ctxWithNamespace(), tt.root, nil, forceDelete())

			for name, n := range countNames(store.stamped) {
				require.LessOrEqualf(t, n, 1, "folder %s stamped more than once", name)
			}
			for name, n := range countNames(store.deleted) {
				require.LessOrEqualf(t, n, 1, "folder %s deleted more than once", name)
			}
			for name := range tt.folders {
				require.LessOrEqualf(t, searcher.callsFor(name), 1, "child folders of %s listed more than once", name)
			}
		})
	}
}

// TestCascadeDelete_AcyclicTreeStillDeletes keeps a visited-set fix from refusing a tree
// that has no cycle. Leaves are still removed before their parents.
func TestCascadeDelete_AcyclicTreeStillDeletes(t *testing.T) {
	setKubernetesFolderCascadeDeleteToggle(t, true)

	folders := map[string]*foldersv1.Folder{
		"root":  folderWithParent("root", "Root", ""),
		"child": folderWithParent("child", "Child", "root"),
		"leaf":  folderWithParent("leaf", "Leaf", "child"),
	}
	store := &fakeFolderStorage{existing: folders}
	searcher := &annotationChildSearcher{folders: folders, calls: map[string]int{}}
	s := &cascadeDeleteStorage{
		Storage:         store,
		searcher:        searcher,
		dashboardClient: nilDashboardClient,
		variableClient:  nilVariableClient,
	}

	_, _, err := s.Delete(ctxWithNamespace(), "root", nil, forceDelete())
	require.NoError(t, err)
	require.Equal(t, []string{"leaf", "child", "root"}, store.deleted)
}

// moveRaceStore is the folder REST storage a move is committed through.
// Update runs admission and only then writes, which is the registry store order:
// the ancestor check reads the destination, returns, and the parent annotation is
// written afterwards. A barrier between those two steps holds the write until every
// concurrent move has finished its check, unless one move is blocked before Update.
type moveRaceStore struct {
	grafanarest.Storage

	mu        sync.Mutex
	folders   map[string]*foldersv1.Folder
	barrier   *moveBarrier
	validated []validatedMove
}

type validatedMove struct {
	name    string
	objName string
}

func (s *moveRaceStore) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fol, ok := s.folders[name]
	if !ok {
		return nil, apierrors.NewNotFound(foldersv1.FolderResourceInfo.GroupResource(), name)
	}
	return fol.DeepCopy(), nil
}

func (s *moveRaceStore) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	s.mu.Lock()
	existing, ok := s.folders[name]
	var old runtime.Object
	if ok {
		old = existing.DeepCopy()
	}
	s.mu.Unlock()
	if !ok {
		return nil, false, apierrors.NewNotFound(foldersv1.FolderResourceInfo.GroupResource(), name)
	}

	updated, err := objInfo.UpdatedObject(ctx, old)
	if err != nil {
		return nil, false, err
	}
	if updateValidation != nil {
		if err := updateValidation(ctx, updated, old); err != nil {
			return nil, false, err
		}
	}

	updatedFolder, ok := updated.(*foldersv1.Folder)
	if !ok {
		return nil, false, apierrors.NewBadRequest("expected folder")
	}
	s.mu.Lock()
	s.validated = append(s.validated, validatedMove{name: name, objName: updatedFolder.GetName()})
	s.mu.Unlock()

	// The parent read already happened. Wait so a second move can observe the same
	// pre-write parents, unless that move cannot enter Update yet.
	if s.barrier != nil {
		s.barrier.arrive()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	stored := updatedFolder.DeepCopy()
	s.folders[name] = stored
	return stored, false, nil
}

func (s *moveRaceStore) parentOf(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	fol := s.folders[name]
	meta, err := utils.MetaAccessor(fol)
	if err != nil {
		return ""
	}
	return meta.GetFolder()
}

// moveBarrier releases every waiter once expect movers have finished admission,
// or after the timeout when another mover never reaches the write.
type moveBarrier struct {
	expect int

	mu      sync.Mutex
	arrived int
	release chan struct{}
	once    sync.Once
}

func newMoveBarrier(expect int) *moveBarrier {
	return &moveBarrier{expect: expect, release: make(chan struct{})}
}

func (b *moveBarrier) arrive() {
	b.mu.Lock()
	b.arrived++
	if b.arrived >= b.expect {
		b.once.Do(func() { close(b.release) })
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()

	select {
	case <-b.release:
	case <-time.After(time.Second):
	}
}

type emptyChildSearcher struct {
	resourcepb.ResourceIndexClient
}

func (s *emptyChildSearcher) Search(context.Context, *resourcepb.ResourceSearchRequest, ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	return &resourcepb.ResourceSearchResponse{Results: &resourcepb.ResourceTable{}, TotalHits: 0}, nil
}

func newMoveHarness(t *testing.T, folders map[string]*foldersv1.Folder, barrier *moveBarrier) (grafanarest.Storage, func(context.Context, string, string) error) {
	t.Helper()
	inner := &moveRaceStore{folders: folders, barrier: barrier}
	// Cascade storage is the folder REST object the apiserver registers. Update is
	// promoted from the inner store unless the wrapper handles the move itself.
	storage := newCascadeDeleteStorage(inner, &emptyChildSearcher{}, func(context.Context) (*dynamic.NamespaceableResourceInterface, error) {
		return nil, nil
	}, func(context.Context) (*dynamic.NamespaceableResourceInterface, error) {
		return nil, nil
	}, nil, nil)

	builder := &FolderAPIBuilder{
		storage:              storage,
		searcher:             &emptyChildSearcher{},
		parents:              newParentsGetter(storage, 4),
		maxNestedFolderDepth: 4,
	}

	move := func(ctx context.Context, name, newParent string) error {
		current, err := storage.Get(ctx, name, &metav1.GetOptions{})
		if err != nil {
			return err
		}
		updated := current.DeepCopyObject().(*foldersv1.Folder)
		meta, err := utils.MetaAccessor(updated)
		if err != nil {
			return err
		}
		meta.SetFolder(newParent)
		objInfo := rest.DefaultUpdatedObjectInfo(updated)
		_, _, err = storage.Update(ctx, name, objInfo, nil, func(ctx context.Context, obj, old runtime.Object) error {
			folderObj, ok := obj.(*foldersv1.Folder)
			if !ok {
				return apierrors.NewBadRequest("expected folder")
			}
			return builder.Validate(ctx, admission.NewAttributesRecord(
				obj,
				old,
				foldersv1.SchemeGroupVersion.WithKind("Folder"),
				folderObj.Namespace,
				folderObj.Name,
				foldersv1.SchemeGroupVersion.WithResource("folders"),
				"",
				admission.Update,
				nil,
				false,
				&user.SignedInUser{},
			), nil)
		}, false, &metav1.UpdateOptions{})
		return err
	}
	return storage, move
}

func TestFolderMove_SequentialCycleRejected(t *testing.T) {
	folders := map[string]*foldersv1.Folder{
		"folder-a": folderWithParent("folder-a", "Folder A", ""),
		"folder-b": folderWithParent("folder-b", "Folder B", ""),
	}
	store, move := newMoveHarness(t, folders, nil)
	ctx := context.Background()

	require.NoError(t, move(ctx, "folder-a", "folder-b"))
	err := move(ctx, "folder-b", "folder-a")
	require.Error(t, err)
	require.ErrorIs(t, err, folder.ErrCircularReference)

	inner := store.(*cascadeDeleteStorage).Storage.(*moveRaceStore)
	require.Equal(t, "folder-b", inner.parentOf("folder-a"))
	require.Empty(t, inner.parentOf("folder-b"), "rejected move must not change the folder parent")
	for _, got := range inner.validated {
		require.Equal(t, got.name, got.objName, "admission must see the folder being written")
	}
}

func TestFolderMove_ConcurrentCrossMoveCannotCreateCycle(t *testing.T) {
	folders := map[string]*foldersv1.Folder{
		"folder-a": folderWithParent("folder-a", "Folder A", ""),
		"folder-b": folderWithParent("folder-b", "Folder B", ""),
	}
	store, move := newMoveHarness(t, folders, newMoveBarrier(2))
	ctx := context.Background()

	type result struct {
		name      string
		newParent string
		err       error
	}
	results := make(chan result, 2)
	go func() {
		results <- result{name: "folder-a", newParent: "folder-b", err: move(ctx, "folder-a", "folder-b")}
	}()
	go func() {
		results <- result{name: "folder-b", newParent: "folder-a", err: move(ctx, "folder-b", "folder-a")}
	}()

	got := []result{<-results, <-results}
	inner := store.(*cascadeDeleteStorage).Storage.(*moveRaceStore)
	parentA := inner.parentOf("folder-a")
	parentB := inner.parentOf("folder-b")
	require.Falsef(t, parentA == "folder-b" && parentB == "folder-a",
		"concurrent moves stored a cycle: folder-a parent %q, folder-b parent %q", parentA, parentB)

	parents := map[string]string{"folder-a": parentA, "folder-b": parentB}
	for _, r := range got {
		if r.err != nil {
			require.Emptyf(t, parents[r.name], "move of %s failed after its parent was set to %q", r.name, parents[r.name])
			continue
		}
		require.Equal(t, r.newParent, parents[r.name])
	}
	for _, v := range inner.validated {
		require.Equal(t, v.name, v.objName, "admission must see the folder being written")
	}
}
