package folders

import (
	"context"
	"errors"
	"fmt"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/util/dryrun"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/folder"
)

var _ grafanarest.Storage = (*folderParentGuard)(nil)

var errParentChangedSinceWrite = errors.New("folder parent changed since the write being undone")

// folderParentGuard keeps concurrent writes from storing a folder parent cycle.
//
// The cycle check in validateOnCreate and validateOnUpdate reads the new parent's ancestors, but
// storage only conditions the write on the written folder's own resource version. Two moves that
// each check before the other one saves would both pass. Creates and updates in a namespace are
// therefore serialized, so the check and the write it approves see the same tree on this instance.
// Writes served by another instance are not covered by that lock, so once a parent change is stored
// its committed ancestors are read again and the write is undone if they lead back to the folder.
type folderParentGuard struct {
	grafanarest.Storage
	locks *namespaceLocks
}

// newFolderParentGuard wraps store, re-exposing the watch/deletecollection interfaces the wrapper
// would otherwise hide.
func newFolderParentGuard(store grafanarest.Storage, locks *namespaceLocks) grafanarest.Storage {
	base := &folderParentGuard{Storage: store, locks: locks}
	watcher, hasWatch := store.(rest.Watcher)
	collectionDeleter, hasCollectionDelete := store.(rest.CollectionDeleter)
	if hasWatch && hasCollectionDelete {
		return &struct {
			*folderParentGuard
			rest.Watcher
			rest.CollectionDeleter
		}{base, watcher, collectionDeleter}
	}
	return base
}

// parentChange is the parent assignment approved by validation for the write being stored.
type parentChange struct {
	from    string
	to      string
	created bool
}

func (c parentChange) canCreateCycle() bool {
	if folder.IsRootFolderUID(c.to) {
		return false
	}
	return c.created || c.from != c.to
}

func (s *folderParentGuard) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	unlock, err := s.locks.lock(ctx, k8srequest.NamespaceValue(ctx))
	if err != nil {
		return nil, err
	}
	defer unlock()

	var change parentChange
	recordCreate := func(ctx context.Context, obj runtime.Object) error {
		if createValidation != nil {
			if err := createValidation(ctx, obj); err != nil {
				return err
			}
		}
		change = parentChange{to: parentOf(obj), created: true}
		return nil
	}

	out, err := s.Storage.Create(ctx, obj, recordCreate, options)
	if err != nil || (options != nil && dryrun.IsDryRun(options.DryRun)) || !change.canCreateCycle() {
		return out, err
	}
	if err := s.rejectStoredCycle(ctx, out, change); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *folderParentGuard) Update(ctx context.Context,
	name string,
	objInfo rest.UpdatedObjectInfo,
	createValidation rest.ValidateObjectFunc,
	updateValidation rest.ValidateObjectUpdateFunc,
	forceAllowCreate bool,
	options *metav1.UpdateOptions,
) (runtime.Object, bool, error) {
	unlock, err := s.locks.lock(ctx, k8srequest.NamespaceValue(ctx))
	if err != nil {
		return nil, false, err
	}
	defer unlock()

	// Validation runs once per storage attempt, so the last recorded change is the one stored.
	var change parentChange
	recordCreate := func(ctx context.Context, obj runtime.Object) error {
		if createValidation != nil {
			if err := createValidation(ctx, obj); err != nil {
				return err
			}
		}
		change = parentChange{to: parentOf(obj), created: true}
		return nil
	}
	recordUpdate := func(ctx context.Context, obj, old runtime.Object) error {
		if updateValidation != nil {
			if err := updateValidation(ctx, obj, old); err != nil {
				return err
			}
		}
		change = parentChange{from: parentOf(old), to: parentOf(obj)}
		return nil
	}

	out, created, err := s.Storage.Update(ctx, name, objInfo, recordCreate, recordUpdate, forceAllowCreate, options)
	if err != nil || (options != nil && dryrun.IsDryRun(options.DryRun)) || !change.canCreateCycle() {
		return out, created, err
	}
	if err := s.rejectStoredCycle(ctx, out, change); err != nil {
		return nil, false, err
	}
	return out, created, nil
}

// rejectStoredCycle reads the committed ancestors of the folder's new parent and undoes the write
// when they lead back to the folder, or when they cannot be read.
func (s *folderParentGuard) rejectStoredCycle(ctx context.Context, stored runtime.Object, change parentChange) error {
	meta, err := utils.MetaAccessor(stored)
	if err != nil {
		return err
	}
	ns, err := request.NamespaceInfoFrom(ctx, true)
	if err != nil {
		return err
	}

	// The requester may not be able to read every ancestor, and may not be allowed to undo the write.
	svcCtx := identity.WithServiceIdentityContext(ctx, ns.OrgID)

	cycle, checkErr := s.leadsBackTo(svcCtx, meta.GetName(), change.to)
	if checkErr == nil && !cycle {
		return nil
	}

	if err := s.undo(svcCtx, meta, change); err != nil {
		logging.FromContext(ctx).Error("failed to undo folder write that may store a parent cycle", "folder", meta.GetName(), "parent", change.to, "error", err)
		return fmt.Errorf("failed to undo folder write that may store a parent cycle: %w", err)
	}
	if checkErr != nil {
		return fmt.Errorf("unable to verify folder parents: %w", checkErr)
	}
	return folder.ErrCircularReference.Errorf("cannot move folder under its own descendant, this would create a circular reference")
}

// leadsBackTo reports whether walking up from parent reaches name.
func (s *folderParentGuard) leadsBackTo(ctx context.Context, name, parent string) (bool, error) {
	visited := map[string]bool{}
	for !folder.IsRootFolderUID(parent) {
		if parent == name {
			return true, nil
		}
		if visited[parent] {
			return false, nil
		}
		visited[parent] = true

		obj, err := s.Storage.Get(ctx, parent, &metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, err
		}
		parent = parentOf(obj)
	}
	return false, nil
}

func (s *folderParentGuard) undo(ctx context.Context, stored utils.GrafanaMetaAccessor, change parentChange) error {
	if change.created {
		uid := stored.GetUID()
		_, _, err := s.Storage.Delete(ctx, stored.GetName(), rest.ValidateAllObjectFunc, &metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid},
		})
		if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			return nil
		}
		return err
	}

	// A later parent change is checked by the request that made it, so only our own write is undone.
	restoreParent := func(_ context.Context, _ runtime.Object, current runtime.Object) (runtime.Object, error) {
		restored := current.DeepCopyObject()
		meta, err := utils.MetaAccessor(restored)
		if err != nil {
			return nil, err
		}
		if meta.GetFolder() != change.to {
			return nil, errParentChangedSinceWrite
		}
		meta.SetFolder(change.from)
		return restored, nil
	}
	_, _, err := s.Storage.Update(ctx, stored.GetName(), rest.DefaultUpdatedObjectInfo(nil, restoreParent),
		rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	if errors.Is(err, errParentChangedSinceWrite) || apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

func parentOf(obj runtime.Object) string {
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return ""
	}
	return meta.GetFolder()
}

// namespaceLocks hands out one lock per namespace and forgets it once nobody holds or waits for it.
type namespaceLocks struct {
	mu    sync.Mutex
	locks map[string]*namespaceLock
}

type namespaceLock struct {
	sem  chan struct{}
	refs int
}

func (l *namespaceLocks) lock(ctx context.Context, namespace string) (func(), error) {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = map[string]*namespaceLock{}
	}
	nl, ok := l.locks[namespace]
	if !ok {
		nl = &namespaceLock{sem: make(chan struct{}, 1)}
		l.locks[namespace] = nl
	}
	nl.refs++
	l.mu.Unlock()

	release := func() {
		l.mu.Lock()
		nl.refs--
		if nl.refs == 0 {
			delete(l.locks, namespace)
		}
		l.mu.Unlock()
	}

	select {
	case nl.sem <- struct{}{}:
		return func() {
			<-nl.sem
			release()
		}, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}
