package provisioning

import (
	"context"
	"fmt"
	"sync"
)

// repositoryLocks hands out one lock per repository key. Entries are dropped
// once nobody holds or waits for them.
type repositoryLocks struct {
	mu    sync.Mutex
	locks map[string]*repositoryLock
}

type repositoryLock struct {
	sem  chan struct{}
	refs int
}

func newRepositoryLocks() *repositoryLocks {
	return &repositoryLocks{locks: make(map[string]*repositoryLock)}
}

// lock blocks until the lock for key is held or ctx is done. The returned
// function releases the lock and is safe to call more than once.
func (l *repositoryLocks) lock(ctx context.Context, key string) (func(), error) {
	l.mu.Lock()
	rl, ok := l.locks[key]
	if !ok {
		rl = &repositoryLock{sem: make(chan struct{}, 1)}
		l.locks[key] = rl
	}
	rl.refs++
	l.mu.Unlock()

	select {
	case rl.sem <- struct{}{}:
	case <-ctx.Done():
		l.unref(key, rl)
		return nil, fmt.Errorf("wait for repository write lock: %w", ctx.Err())
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			<-rl.sem
			l.unref(key, rl)
		})
	}, nil
}

func (l *repositoryLocks) unref(key string, rl *repositoryLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rl.refs--
	if rl.refs == 0 {
		delete(l.locks, key)
	}
}
