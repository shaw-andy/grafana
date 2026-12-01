package folders

import (
	"context"
	"errors"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"

	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
)

// A move checks that the destination's ancestors do not include the moved
// folder and then writes the new parent. Two moves that each read the other's
// destination before either write lands both pass that check (A under B and B
// under A) and together store a parent cycle. Moves into a folder are
// therefore serialized per namespace, from the destination read in
// validateOnUpdate until the write returns. The lock is local to this process.
const moveLockWait = 10 * time.Second

var errMoveInProgress = errors.New("another folder move in this namespace is in progress, try again")

var folderMoveLocks = &namespaceLocks{locks: map[string]*namespaceLock{}}

type namespaceLocks struct {
	mu    sync.Mutex
	locks map[string]*namespaceLock
}

type namespaceLock struct {
	sem chan struct{}
	// refs counts the holder and waiters, so the entry is dropped once unused.
	refs int
}

func (l *namespaceLocks) acquire(ctx context.Context, namespace string) (func(), error) {
	l.mu.Lock()
	nl, ok := l.locks[namespace]
	if !ok {
		nl = &namespaceLock{sem: make(chan struct{}, 1)}
		l.locks[namespace] = nl
	}
	nl.refs++
	l.mu.Unlock()

	timer := time.NewTimer(moveLockWait)
	defer timer.Stop()

	select {
	case nl.sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-nl.sem
				l.unref(namespace, nl)
			})
		}, nil
	case <-ctx.Done():
		l.unref(namespace, nl)
		return nil, ctx.Err()
	case <-timer.C:
		l.unref(namespace, nl)
		return nil, errMoveInProgress
	}
}

func (l *namespaceLocks) unref(namespace string, nl *namespaceLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	nl.refs--
	if nl.refs == 0 {
		delete(l.locks, namespace)
	}
}

type moveLockScopeKey struct{}

// moveLockScope keeps the move locks taken during one Update until the write
// has returned. A GuaranteedUpdate retry runs validation again in the same
// scope and reuses the lock it already holds.
type moveLockScope struct {
	mu       sync.Mutex
	releases map[string]func()
}

func withMoveLockScope(ctx context.Context) (context.Context, func()) {
	scope := &moveLockScope{releases: map[string]func(){}}
	return context.WithValue(ctx, moveLockScopeKey{}, scope), scope.releaseAll
}

func (s *moveLockScope) releaseAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for namespace, release := range s.releases {
		release()
		delete(s.releases, namespace)
	}
}

// lockFolderMoves takes the move lock for namespace. Inside a moveLockStorage
// Update the lock is held until that Update returns and the returned func is a
// no-op. Without that scope the caller owns the lock and must call the
// returned func once it has finished.
func lockFolderMoves(ctx context.Context, name, namespace string) (func(), error) {
	scope, ok := ctx.Value(moveLockScopeKey{}).(*moveLockScope)
	if !ok {
		release, err := folderMoveLocks.acquire(ctx, namespace)
		if err != nil {
			return nil, moveLockError(name, err)
		}
		return release, nil
	}

	scope.mu.Lock()
	defer scope.mu.Unlock()
	if _, held := scope.releases[namespace]; held {
		return func() {}, nil
	}
	release, err := folderMoveLocks.acquire(ctx, namespace)
	if err != nil {
		return nil, moveLockError(name, err)
	}
	scope.releases[namespace] = release
	return func() {}, nil
}

func moveLockError(name string, err error) error {
	if errors.Is(err, errMoveInProgress) {
		return apierrors.NewConflict(folders.FolderResourceInfo.GroupResource(), name, err)
	}
	return err
}

// moveLockStorage holds any folder move lock taken while validating an update
// until the update has been written.
type moveLockStorage struct {
	grafanarest.Storage
}

// newMoveLockStorage wraps store and re-exposes the watch/deletecollection
// interfaces the wrapper would otherwise hide.
func newMoveLockStorage(store grafanarest.Storage) grafanarest.Storage {
	base := &moveLockStorage{Storage: store}
	watcher, hasWatch := store.(rest.Watcher)
	collectionDeleter, hasCollectionDelete := store.(rest.CollectionDeleter)
	if hasWatch && hasCollectionDelete {
		return &struct {
			*moveLockStorage
			rest.Watcher
			rest.CollectionDeleter
		}{base, watcher, collectionDeleter}
	}
	return base
}

func (s *moveLockStorage) Update(ctx context.Context,
	name string,
	objInfo rest.UpdatedObjectInfo,
	createValidation rest.ValidateObjectFunc,
	updateValidation rest.ValidateObjectUpdateFunc,
	forceAllowCreate bool,
	options *metav1.UpdateOptions,
) (runtime.Object, bool, error) {
	ctx, release := withMoveLockScope(ctx)
	defer release()
	return s.Storage.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
}
