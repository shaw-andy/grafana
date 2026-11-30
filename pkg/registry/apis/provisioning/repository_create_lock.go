package provisioning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/infra/serverlock"
)

const (
	// repositoryWriteTimeout bounds how long a repository write may hold the create lock.
	// It must stay below repositoryCreateLockMaxInterval, after which another server treats
	// the lock as abandoned.
	repositoryWriteTimeout          = time.Minute
	repositoryCreateLockMaxInterval = 2 * time.Minute
	repositoryCreateLockPrefix      = "provisioning-repository-create-"
	// serverLockActionMaxLen is the size of the server_lock.operation_uid column.
	serverLockActionMaxLen = 100
)

// RepositoryCreateLocker serializes repository creates within a namespace. Admission
// counts the repositories already stored, so the lock must be held from before admission
// runs until the new object is written, or concurrent creates can all pass the
// max_repositories check.
type RepositoryCreateLocker interface {
	Lock(ctx context.Context, namespace string) (unlock func(), err error)
}

// defaultRepositoryCreateLocker is shared by every API builder in the process so that
// creates through different API versions are serialized against each other.
var defaultRepositoryCreateLocker RepositoryCreateLocker = newLocalRepositoryCreateLocker()

type localRepositoryCreateLocker struct {
	mu    sync.Mutex
	locks map[string]*namespaceLock
}

type namespaceLock struct {
	sem  chan struct{}
	refs int
}

func newLocalRepositoryCreateLocker() *localRepositoryCreateLocker {
	return &localRepositoryCreateLocker{locks: map[string]*namespaceLock{}}
}

func (l *localRepositoryCreateLocker) Lock(ctx context.Context, namespace string) (func(), error) {
	l.mu.Lock()
	nl, ok := l.locks[namespace]
	if !ok {
		nl = &namespaceLock{sem: make(chan struct{}, 1)}
		l.locks[namespace] = nl
	}
	nl.refs++
	l.mu.Unlock()

	select {
	case nl.sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-nl.sem
				l.release(namespace, nl)
			})
		}, nil
	case <-ctx.Done():
		l.release(namespace, nl)
		return nil, ctx.Err()
	}
}

func (l *localRepositoryCreateLocker) release(namespace string, nl *namespaceLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	nl.refs--
	if nl.refs == 0 {
		delete(l.locks, namespace)
	}
}

type serverLocker interface {
	LockExecuteAndReleaseWithRetries(ctx context.Context, actionName string, timeConfig serverlock.LockTimeConfig, fn func(ctx context.Context), retryOpts ...serverlock.RetryOpt) error
}

// serverRepositoryCreateLocker extends the in-process lock with a database lock so that
// creates sent to different Grafana servers sharing the database are serialized too.
type serverRepositoryCreateLocker struct {
	local      RepositoryCreateLocker
	serverLock serverLocker
	timeConfig serverlock.LockTimeConfig
}

func newServerRepositoryCreateLocker(local RepositoryCreateLocker, sl serverLocker) *serverRepositoryCreateLocker {
	return &serverRepositoryCreateLocker{
		local:      local,
		serverLock: sl,
		timeConfig: serverlock.LockTimeConfig{
			MaxInterval: repositoryCreateLockMaxInterval,
			MinWait:     10 * time.Millisecond,
			MaxWait:     100 * time.Millisecond,
		},
	}
}

func (s *serverRepositoryCreateLocker) Lock(ctx context.Context, namespace string) (func(), error) {
	unlockLocal, err := s.local.Lock(ctx, namespace)
	if err != nil {
		return nil, err
	}

	acquired := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.serverLock.LockExecuteAndReleaseWithRetries(ctx, repositoryCreateLockName(namespace), s.timeConfig,
			func(context.Context) {
				close(acquired)
				<-release
			},
			func(int) error { return ctx.Err() },
		)
	}()

	select {
	case <-acquired:
		var once sync.Once
		return func() {
			once.Do(func() {
				close(release)
				<-done
				unlockLocal()
			})
		}, nil
	case err := <-done:
		unlockLocal()
		if err == nil {
			err = errors.New("repository create lock was released before it was acquired")
		}
		return nil, err
	}
}

func repositoryCreateLockName(namespace string) string {
	name := repositoryCreateLockPrefix + namespace
	if len(name) <= serverLockActionMaxLen {
		return name
	}
	sum := sha256.Sum256([]byte(namespace))
	return repositoryCreateLockPrefix + hex.EncodeToString(sum[:])
}

// repositoryStore holds the namespace create lock across admission and the storage
// write for every request that can create a repository: POST, and PUT or apply of a
// name that does not exist yet.
type repositoryStore struct {
	*grafanaregistry.VersionedStore
	locker RepositoryCreateLocker
}

func newRepositoryStore(store *grafanaregistry.VersionedStore, locker RepositoryCreateLocker) *repositoryStore {
	return &repositoryStore{VersionedStore: store, locker: locker}
}

func (s *repositoryStore) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	ctx, cancel := context.WithTimeout(ctx, repositoryWriteTimeout)
	defer cancel()

	unlock, err := s.locker.Lock(ctx, repositoryNamespace(ctx, obj))
	if err != nil {
		return nil, err
	}
	defer unlock()

	return s.VersionedStore.Create(ctx, obj, createValidation, options)
}

func (s *repositoryStore) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, createValidation rest.ValidateObjectFunc, updateValidation rest.ValidateObjectUpdateFunc, forceAllowCreate bool, options *metav1.UpdateOptions) (runtime.Object, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, repositoryWriteTimeout)
	defer cancel()

	// The store calls createValidation only when the object does not exist, so updates
	// of existing repositories never wait for the lock. Once taken, it is held until the
	// store has written the object.
	var unlock func()
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	lockingCreateValidation := func(ctx context.Context, obj runtime.Object) error {
		if unlock == nil {
			u, err := s.locker.Lock(ctx, repositoryNamespace(ctx, obj))
			if err != nil {
				return err
			}
			unlock = u
		}
		if createValidation == nil {
			return nil
		}
		return createValidation(ctx, obj)
	}

	return s.VersionedStore.Update(ctx, name, objInfo, lockingCreateValidation, updateValidation, forceAllowCreate, options)
}

func repositoryNamespace(ctx context.Context, obj runtime.Object) string {
	if ns, ok := request.NamespaceFrom(ctx); ok && ns != "" {
		return ns
	}
	if accessor, err := meta.Accessor(obj); err == nil {
		return accessor.GetNamespace()
	}
	return ""
}
