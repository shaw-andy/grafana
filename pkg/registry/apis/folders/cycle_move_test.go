package folders

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	foldersv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// TestConcurrentEditorFolderMoves is the admission check followed by the
// single-key write. validateOnUpdate reads the destination ancestors, then
// registry.Store.Update returns that object and apistore.Storage.GuaranteedUpdate
// writes only the folder being updated. The two writes are not one
// transaction. Both lookups, including a second ancestor read after
// validateOnUpdate returns, finish before either parent is published.
func TestConcurrentEditorFolderMoves(t *testing.T) {
	const (
		folderA = "folder-a"
		folderB = "folder-b"
		depth   = setting.DefaultMaxNestedFolderDepth
	)

	store := newMemFolderStore(
		rootFolder(folderA, "Folder A"),
		rootFolder(folderB, "Folder B"),
	)
	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{
		UserID:  7,
		UserUID: "editor-user",
		OrgID:   1,
		OrgRole: identity.RoleEditor,
	})
	gvr := foldersv1.FolderResourceInfo.GroupVersionResource()
	// An Editor who can create a folder in either destination. Tier probes are
	// denied on both sides, so the move is not an access escalation.
	access := func() *mockAccessClient {
		return newMockAccessClient([]allow{
			{group: gvr.Group, resource: gvr.Resource, verb: "create", folder: folderA},
			{group: gvr.Group, resource: gvr.Resource, verb: "create", folder: folderB},
		})
	}

	var ready sync.WaitGroup
	ready.Add(2)
	errCh := make(chan error, 2)
	for _, move := range []struct{ uid, parent string }{{folderA, folderB}, {folderB, folderA}} {
		go func(uid, parent string) {
			current, err := store.copy(uid)
			if err != nil {
				ready.Done()
				ready.Wait()
				errCh <- err
				return
			}
			updated := current.DeepCopy()
			meta, err := utils.MetaAccessor(updated)
			if err != nil {
				ready.Done()
				ready.Wait()
				errCh <- err
				return
			}
			meta.SetFolder(parent)

			err = validateOnUpdate(ctx, updated, current, store, newParentsGetter(store, depth), &mockSearchClient{}, access(), depth)
			if err == nil {
				// Looking the destination ancestors up again is still before either write.
				err = destinationContains(ctx, store, depth, uid, parent)
			}
			ready.Done()
			ready.Wait()
			if err != nil {
				errCh <- err
				return
			}
			store.put(updated)
			errCh <- nil
		}(move.uid, move.parent)
	}

	var errs []error
	for range 2 {
		errs = append(errs, <-errCh)
	}

	storedA := store.folderParent(folderA)
	storedB := store.folderParent(folderB)
	cycle := storedA == folderB && storedB == folderA
	if cycle {
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		tree := folder.NewFolderTree([]*folder.Folder{
			{UID: folderA, Title: "Folder A", ParentUID: storedA},
			{UID: folderB, Title: "Folder B", ParentUID: storedB},
		})
		require.LessOrEqual(t, countFolderYields(2, tree.Ancestors(folderA)), 2)
		require.LessOrEqual(t, countFolderYields(2, tree.Children(folderA)), 2)
		require.LessOrEqual(t, countFolderYields(2, tree.Ancestors(folderB)), 2)
		require.LessOrEqual(t, countFolderYields(2, tree.Children(folderB)), 2)
		return
	}

	require.Truef(t, errs[0] != nil || errs[1] != nil, "both moves were stored without forming a cycle, parents %s -> %s and %s -> %s", folderA, storedA, folderB, storedB)
	var cycleErr bool
	for _, err := range errs {
		if err == nil {
			continue
		}
		msg := err.Error()
		if folder.ErrCircularReference.Is(err) || folder.ErrCyclicReference.Is(err) || containsCycle(msg) {
			cycleErr = true
		}
	}
	require.Truef(t, cycleErr, "moves failed without a cycle error: %v", errs)
}

func destinationContains(ctx context.Context, store *memFolderStore, depth int, uid, parent string) error {
	obj, err := store.Get(ctx, parent, &metav1.GetOptions{})
	if err != nil {
		return err
	}
	dest, ok := obj.(*foldersv1.Folder)
	if !ok {
		return apierrors.NewBadRequest("destination is not a folder")
	}
	info, err := newParentsGetter(store, depth)(ctx, dest)
	if err != nil {
		return err
	}
	for _, ancestor := range info.Items {
		if ancestor.Name == uid {
			return folder.ErrCircularReference.Errorf("cannot move folder under its own descendant")
		}
	}
	return nil
}

func countFolderYields[T any](limit int, seq func(func(T) bool)) int {
	n := 0
	seq(func(T) bool {
		n++
		return n <= limit
	})
	return n
}

func containsCycle(msg string) bool {
	msg = strings.ToLower(msg)
	return strings.Contains(msg, "cycl") || strings.Contains(msg, "circular")
}

func rootFolder(name, title string) *foldersv1.Folder {
	return &foldersv1.Folder{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       foldersv1.FolderSpec{Title: title},
	}
}

type memFolderStore struct {
	mu     sync.Mutex
	byName map[string]*foldersv1.Folder
}

func newMemFolderStore(items ...*foldersv1.Folder) *memFolderStore {
	byName := make(map[string]*foldersv1.Folder, len(items))
	for _, item := range items {
		byName[item.Name] = item
	}
	return &memFolderStore{byName: byName}
}

func (s *memFolderStore) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.byName[name]
	if !ok {
		return nil, apierrors.NewNotFound(foldersv1.FolderResourceInfo.GroupVersionResource().GroupResource(), name)
	}
	return item.DeepCopy(), nil
}

func (s *memFolderStore) copy(name string) (*foldersv1.Folder, error) {
	obj, err := s.Get(context.Background(), name, &metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return obj.(*foldersv1.Folder), nil
}

func (s *memFolderStore) put(item *foldersv1.Folder) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byName[item.Name] = item.DeepCopy()
}

func (s *memFolderStore) folderParent(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	item := s.byName[name]
	meta, _ := utils.MetaAccessor(item)
	return meta.GetFolder()
}
