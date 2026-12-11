package app

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// maxConcurrentChecks bounds how many checks, from admission creates and
	// retries combined, run at the same time in this process.
	maxConcurrentChecks = 10
	// maxQueuedChecks bounds how many accepted checks may wait for a worker.
	// Admission is rejected once the queue is full.
	maxQueuedChecks = 1000
	// checkIdleTimeout cancels a check that makes no progress (an item listed,
	// fetched or run through a step) for this long.
	checkIdleTimeout = 3 * time.Second
	// checkMaxDuration is the hard limit for a single check, whatever its progress.
	checkMaxDuration = 10 * time.Minute
	// checkWriteTimeout bounds the status writes made after a check finished
	// or was cancelled, so the result can still be stored.
	checkWriteTimeout = 30 * time.Second
)

var errCheckQueueFull = errors.New("too many advisor checks are waiting to run, try again later")

// checkRunner runs advisor checks on a fixed number of workers fed by a
// bounded queue, so admission never starts unbounded background work.
type checkRunner struct {
	queue chan func()
	once  sync.Once
	size  int
}

func newCheckRunner(workers, queueSize int) *checkRunner {
	return &checkRunner{
		queue: make(chan func(), queueSize),
		size:  workers,
	}
}

func (r *checkRunner) start() {
	r.once.Do(func() {
		for i := 0; i < r.size; i++ {
			go func() {
				for job := range r.queue {
					job()
				}
			}()
		}
	})
}

// submit queues job without blocking and returns errCheckQueueFull when the
// queue has no room.
func (r *checkRunner) submit(job func()) error {
	r.start()
	select {
	case r.queue <- job:
		return nil
	default:
		return errCheckQueueFull
	}
}

type checkProgressKey struct{}

// withCheckDeadline returns a context that is cancelled after idle without a
// call to markCheckProgress, or after max in total.
func withCheckDeadline(parent context.Context, idle, max time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(parent, max)
	timer := time.AfterFunc(idle, cancel)
	touch := func() { timer.Reset(idle) }
	ctx = context.WithValue(ctx, checkProgressKey{}, touch)
	return ctx, func() {
		timer.Stop()
		cancel()
	}
}

func markCheckProgress(ctx context.Context) {
	if touch, ok := ctx.Value(checkProgressKey{}).(func()); ok {
		touch()
	}
}

// checkWriteContext keeps the values of ctx but not its cancellation, so the
// outcome of a cancelled check can still be written.
func checkWriteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), checkMaxDuration+checkWriteTimeout)
}
