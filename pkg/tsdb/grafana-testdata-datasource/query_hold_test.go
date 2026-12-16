package testdatasource

import (
	"context"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
)

// A single TestData query or resource call must not keep its handler goroutine
// for a caller-chosen duration. The bound is only long enough that a short cap
// still passes and an hour-long (or longer) sleep fails. Cancelling the request
// context must also end the wait while the requested duration is still running,
// which a sleep that only checks the context before waiting will not do.
const (
	excessiveDelay = "2562047h"
	maxHandlerHold = 15 * time.Second
	cancelAfter    = 200 * time.Millisecond
	cancelGrace    = time.Second
)

func TestQueryDelaysReleaseTheHandler(t *testing.T) {
	svc := ProvideService()

	t.Run("slow query via scenarioId", func(t *testing.T) {
		assertQueryReleases(t, svc, backend.DataQuery{
			RefID: "A",
			JSON:  []byte(`{"scenarioId":"slow_query","stringInput":"` + excessiveDelay + `"}`),
			TimeRange: backend.TimeRange{
				From: time.Now().Add(-time.Minute),
				To:   time.Now(),
			},
			Interval: time.Second,
		})
	})

	t.Run("slow query via query type", func(t *testing.T) {
		assertQueryReleases(t, svc, backend.DataQuery{
			RefID:     "A",
			QueryType: "slow_query",
			JSON:      []byte(`{"stringInput":"` + excessiveDelay + `"}`),
			TimeRange: backend.TimeRange{
				From: time.Now().Add(-time.Minute),
				To:   time.Now(),
			},
			Interval: time.Second,
		})
	})

	t.Run("chunked slow query", func(t *testing.T) {
		q := backend.DataQuery{
			RefID: "A",
			JSON:  []byte(`{"scenarioId":"slow_query","stringInput":"` + excessiveDelay + `"}`),
			TimeRange: backend.TimeRange{
				From: time.Now().Add(-time.Minute),
				To:   time.Now(),
			},
			Interval: time.Second,
		}
		assertReleases(t, excessiveDelay, func(ctx context.Context) {
			_ = svc.QueryChunkedData(ctx, &backend.QueryChunkedDataRequest{Queries: []backend.DataQuery{q}}, nopChunkedWriter{})
		})
	})

	t.Run("flaky query delay", func(t *testing.T) {
		assertQueryReleases(t, svc, backend.DataQuery{
			RefID: "A",
			JSON:  []byte(`{"scenarioId":"flaky_query","queryDelay":"` + excessiveDelay + `","queryDelayVariability":0}`),
			TimeRange: backend.TimeRange{
				From: time.Now().Add(-time.Minute),
				To:   time.Now(),
			},
			Interval: time.Second,
		})
	})

	t.Run("stream resource speed", func(t *testing.T) {
		assertReleases(t, excessiveDelay, func(ctx context.Context) {
			_ = svc.CallResource(ctx, &backend.CallResourceRequest{
				Path:   "stream",
				Method: "GET",
				URL:    "stream?count=1&speed=" + excessiveDelay,
			}, backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error { return nil }))
		})
	})

	// count and speed are both caller-controlled, so a cap on one sleep still
	// holds the handler when they are multiplied together.
	t.Run("stream resource repeated sleep", func(t *testing.T) {
		assertReleases(t, "10000x1s", func(ctx context.Context) {
			_ = svc.CallResource(ctx, &backend.CallResourceRequest{
				Path:   "stream",
				Method: "GET",
				URL:    "stream?count=10000&speed=1s",
			}, backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error { return nil }))
		})
	})
}

func assertQueryReleases(t *testing.T, svc *Service, q backend.DataQuery) {
	t.Helper()
	assertReleases(t, excessiveDelay, func(ctx context.Context) {
		_, _ = svc.QueryData(ctx, &backend.QueryDataRequest{Queries: []backend.DataQuery{q}})
	})
}

func assertReleases(t *testing.T, requested string, call func(context.Context)) {
	t.Helper()

	t.Run("excessive delay", func(t *testing.T) {
		finished := runCall(call, context.Background())
		select {
		case <-finished:
		case <-time.After(maxHandlerHold):
			t.Fatalf("handler still running after %s for caller-supplied delay %s", maxHandlerHold, requested)
		}
	})

	// Cancel only once the wait has had time to start. Returning before that
	// still satisfies the property: there is no wait left to interrupt.
	t.Run("cancelled request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		finished := runCall(call, ctx)
		select {
		case <-finished:
			return
		case <-time.After(cancelAfter):
		}

		cancel()
		select {
		case <-finished:
		case <-time.After(cancelGrace):
			t.Fatal("handler kept running after the request context was cancelled")
		}
	})
}

func runCall(call func(context.Context), ctx context.Context) <-chan struct{} {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		call(ctx)
	}()
	return finished
}

type nopChunkedWriter struct{}

func (nopChunkedWriter) WriteFrame(context.Context, string, string, *data.Frame) error { return nil }
func (nopChunkedWriter) WriteError(context.Context, string, backend.Status, error) error {
	return nil
}
