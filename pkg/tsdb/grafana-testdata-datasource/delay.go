package testdatasource

import (
	"context"
	"sync"
	"time"
)

// Delays are requested by the caller, so they are bounded per request: every
// query in one request shares a single budget, otherwise stacking queries would
// multiply the cap.
const (
	maxRequestDelay   = 10 * time.Second
	maxStreamDuration = 10 * time.Second
)

type delayBudgetKey struct{}

type delayBudget struct {
	mu        sync.Mutex
	remaining time.Duration
}

func withDelayBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, delayBudgetKey{}, &delayBudget{remaining: maxRequestDelay})
}

func (b *delayBudget) take(d time.Duration) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d > b.remaining {
		d = b.remaining
	}
	b.remaining -= d
	return d
}

// waitQueryDelay waits for d, limited by the request's remaining delay budget,
// and returns early with the context error when the request is cancelled.
func waitQueryDelay(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	budget, ok := ctx.Value(delayBudgetKey{}).(*delayBudget)
	if !ok {
		budget = &delayBudget{remaining: maxRequestDelay}
	}
	return sleepContext(ctx, budget.take(d))
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
