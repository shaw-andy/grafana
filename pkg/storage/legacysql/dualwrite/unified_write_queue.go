package dualwrite

import (
	"context"
	"sync"

	"k8s.io/apiserver/pkg/endpoints/request"
)

// unifiedWriteQueue orders the unified copies of dual-written changes so that
// they are applied in the order legacy storage accepted them. Without it, a
// background create that is still running can land after the delete of the
// same object and bring it back in unified storage.
//
// Writes to the same object run one after the other. A collection-wide write
// runs after every write reserved before it and before every write reserved
// after it.
type unifiedWriteQueue struct {
	mu sync.Mutex
	// pending holds, per object, the done channel of the latest reserved write.
	pending map[string]chan struct{}
	// barrier is the done channel of the latest reserved collection-wide write.
	barrier chan struct{}
}

func unifiedWriteKey(ctx context.Context, name string) string {
	return request.NamespaceValue(ctx) + "/" + name
}

// reserveObject reserves the next write slot for one object. The caller must
// call wait before writing and done once the write, successful or not, is over.
func (q *unifiedWriteQueue) reserveObject(key string) (wait func(), done func()) {
	return q.reserve(key, false)
}

// reserveCollection reserves the next write slot for a collection-wide write.
func (q *unifiedWriteQueue) reserveCollection() (wait func(), done func()) {
	return q.reserve("", true)
}

func (q *unifiedWriteQueue) reserve(key string, collection bool) (func(), func()) {
	q.mu.Lock()
	defer q.mu.Unlock()

	var deps []chan struct{}
	if q.barrier != nil {
		deps = append(deps, q.barrier)
	}
	self := make(chan struct{})
	if collection {
		for _, ch := range q.pending {
			deps = append(deps, ch)
		}
		// Later writes wait on the barrier, which itself waits on these.
		q.pending = nil
		q.barrier = self
	} else {
		if ch, ok := q.pending[key]; ok {
			deps = append(deps, ch)
		}
		if q.pending == nil {
			q.pending = map[string]chan struct{}{}
		}
		q.pending[key] = self
	}

	wait := func() {
		for _, ch := range deps {
			<-ch
		}
	}
	var once sync.Once
	done := func() {
		once.Do(func() {
			close(self)
			q.mu.Lock()
			defer q.mu.Unlock()
			if collection {
				if q.barrier == self {
					q.barrier = nil
				}
			} else if q.pending[key] == self {
				delete(q.pending, key)
			}
		})
	}
	return wait, done
}
