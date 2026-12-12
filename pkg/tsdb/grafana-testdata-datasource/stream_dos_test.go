package testdatasource

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource/kinds"
)

// Bounds a later fix must enforce. They still allow the stream example
// (10 lines at 100ms) and the slow-query scenario default (5s).
const (
	maxStreamCount = 1000
	maxStreamSpeed = time.Second
	maxStreamTotal = 10 * time.Second
	maxQueryDelay  = 30 * time.Second

	// Long enough for an in-policy wait to still be running, short enough that
	// an uncapped sleep fails the test.
	attackReturnLimit = 300 * time.Millisecond
	cancelAfter       = 50 * time.Millisecond
	cancelReturnLimit = 400 * time.Millisecond
)

func TestStreamResourceBounds(t *testing.T) {
	require.Greater(t, 1001*time.Millisecond, maxStreamSpeed)
	require.Greater(t, 11*time.Second, maxStreamTotal)
	require.LessOrEqual(t, 20*100*time.Millisecond, maxStreamTotal)
	require.LessOrEqual(t, 100*time.Millisecond, maxStreamSpeed)
	require.LessOrEqual(t, 10*10*time.Millisecond, maxStreamTotal)

	t.Run("rejects speed above the cap", func(t *testing.T) {
		for _, speed := range []string{"1001ms", "1h", "1.5s"} {
			t.Run(speed, func(t *testing.T) {
				before := runtime.NumGoroutine()
				status, body, err := streamWithin(t, attackReturnLimit, fmt.Sprintf("count=1&start=1&speed=%s", speed))
				require.NoError(t, err)
				require.Equal(t, http.StatusBadRequest, status, "body=%q", body)
				require.NotContains(t, body, "Message #")
				requireNoGoroutineLeak(t, before)
			})
		}
	})

	t.Run("rejects non-positive speed before streaming", func(t *testing.T) {
		for _, speed := range []string{"0s", "-1ms", "-1h"} {
			t.Run(speed, func(t *testing.T) {
				before := runtime.NumGoroutine()
				status, body, err := streamWithin(t, attackReturnLimit, "count=1&start=1&speed="+speed)
				require.NoError(t, err)
				require.Equal(t, http.StatusBadRequest, status, "body=%q", body)
				require.NotContains(t, body, "Message #")
				requireNoGoroutineLeak(t, before)
			})
		}
	})

	t.Run("rejects a count above the cap", func(t *testing.T) {
		before := runtime.NumGoroutine()
		status, body, err := streamWithin(t, attackReturnLimit, fmt.Sprintf("count=%d&start=1&speed=1ms", maxStreamCount+1))
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, status, "body=%q", body)
		require.NotContains(t, body, "Message #")
		requireNoGoroutineLeak(t, before)
	})

	t.Run("rejects a total wait above the cap", func(t *testing.T) {
		// 11 * 1s is over the total cap. Each value alone is within its cap.
		before := runtime.NumGoroutine()
		status, body, err := streamWithin(t, attackReturnLimit, "count=11&start=1&speed=1s")
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, status, "body=%q", body)
		require.NotContains(t, body, "Message #")
		requireNoGoroutineLeak(t, before)
	})

	t.Run("rejects a start below 1", func(t *testing.T) {
		before := runtime.NumGoroutine()
		status, body, err := streamWithin(t, attackReturnLimit, "count=1&start=0&speed=1ms")
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, status, "body=%q", body)
		require.NotContains(t, body, "Message #")
		requireNoGoroutineLeak(t, before)
	})

	t.Run("rejects a negative start that widens the loop", func(t *testing.T) {
		before := runtime.NumGoroutine()
		status, body, err := streamWithin(t, attackReturnLimit, "count=1&start=-5&speed=1ms")
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, status, "body=%q", body)
		require.NotContains(t, body, "Message #")
		requireNoGoroutineLeak(t, before)
	})

	t.Run("stops an in-policy stream when the request is cancelled", func(t *testing.T) {
		// 20 * 100ms is inside every cap, so rejection is not a valid fix.
		before := runtime.NumGoroutine()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan streamOutcome, 1)
		go func() {
			status, body, err := callStream(ctx, "count=20&start=1&speed=100ms&flush=100")
			done <- streamOutcome{status: status, body: body, err: err}
		}()

		time.Sleep(cancelAfter)
		cancel()

		select {
		case got := <-done:
			require.NoError(t, got.err)
			require.Less(t, got.status, 400, "in-policy stream was rejected: status=%d body=%q", got.status, got.body)
		case <-time.After(cancelReturnLimit):
			t.Fatal("stream kept sleeping after the request context was cancelled")
		}
		requireNoGoroutineLeak(t, before)
	})

	t.Run("serves a small stream", func(t *testing.T) {
		before := runtime.NumGoroutine()
		status, body, err := streamWithin(t, time.Second, "count=3&start=1&speed=1ms&flush=100")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, status, "body=%q", body)
		for i := 1; i <= 3; i++ {
			require.Contains(t, body, fmt.Sprintf("Message #%d", i))
		}
		requireNoGoroutineLeak(t, before)
	})

	t.Run("serves the default stream", func(t *testing.T) {
		before := runtime.NumGoroutine()
		status, body, err := streamWithin(t, time.Second, "")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, status, "body=%q", body)
		require.Contains(t, body, "Message #1")
		require.Contains(t, body, "Message #10")
		requireNoGoroutineLeak(t, before)
	})
}

func TestSlowAndFlakyQueryBounds(t *testing.T) {
	dispatches := []struct {
		name      string
		queryType func(scenario kinds.TestDataQueryType) string
	}{
		{name: "scenario id", queryType: func(kinds.TestDataQueryType) string { return "" }},
		{name: "query type", queryType: func(scenario kinds.TestDataQueryType) string { return string(scenario) }},
	}

	require.Greater(t, 31*time.Second, maxQueryDelay)
	require.LessOrEqual(t, 5*time.Second, maxQueryDelay)

	for _, dispatch := range dispatches {
		t.Run(dispatch.name, func(t *testing.T) {
			t.Run("slow query rejects an excessive delay", func(t *testing.T) {
				for _, delay := range []string{"31s", "1h"} {
					t.Run(delay, func(t *testing.T) {
						assertQueryRejected(t, kinds.TestDataQueryTypeSlowQuery, dispatch.queryType(kinds.TestDataQueryTypeSlowQuery), fmt.Sprintf(`,"stringInput":%q`, delay))
					})
				}
			})

			t.Run("slow query rejects a negative delay", func(t *testing.T) {
				assertQueryRejected(t, kinds.TestDataQueryTypeSlowQuery, dispatch.queryType(kinds.TestDataQueryTypeSlowQuery), `,"stringInput":"-1s"`)
			})

			t.Run("flaky query rejects an excessive delay", func(t *testing.T) {
				for _, delay := range []string{"31s", "1h"} {
					t.Run(delay, func(t *testing.T) {
						assertQueryRejected(t, kinds.TestDataQueryTypeFlakyQuery, dispatch.queryType(kinds.TestDataQueryTypeFlakyQuery), fmt.Sprintf(`,"queryDelay":%q,"queryDelayVariability":0`, delay))
					})
				}
			})

			t.Run("flaky query rejects a negative delay", func(t *testing.T) {
				assertQueryRejected(t, kinds.TestDataQueryTypeFlakyQuery, dispatch.queryType(kinds.TestDataQueryTypeFlakyQuery), `,"queryDelay":"-1s","queryDelayVariability":0`)
			})

			t.Run("slow query stops when the request is cancelled", func(t *testing.T) {
				assertQueryCancelled(t, kinds.TestDataQueryTypeSlowQuery, dispatch.queryType(kinds.TestDataQueryTypeSlowQuery), `,"stringInput":"5s"`)
			})

			t.Run("flaky query stops when the request is cancelled", func(t *testing.T) {
				assertQueryCancelled(t, kinds.TestDataQueryTypeFlakyQuery, dispatch.queryType(kinds.TestDataQueryTypeFlakyQuery), `,"queryDelay":"5s","queryDelayVariability":0`)
			})

			t.Run("slow query allows a short delay", func(t *testing.T) {
				assertQueryAllowed(t, kinds.TestDataQueryTypeSlowQuery, dispatch.queryType(kinds.TestDataQueryTypeSlowQuery), `,"stringInput":"1ms"`)
			})

			t.Run("flaky query allows a short delay", func(t *testing.T) {
				assertQueryAllowed(t, kinds.TestDataQueryTypeFlakyQuery, dispatch.queryType(kinds.TestDataQueryTypeFlakyQuery), `,"queryDelay":"1ms","queryDelayVariability":0`)
			})
		})
	}
}

type streamOutcome struct {
	status int
	body   string
	err    error
}

type streamCapture struct {
	mu        sync.Mutex
	status    int
	body      bytes.Buffer
	sawStatus bool
}

func (c *streamCapture) Send(resp *backend.CallResourceResponse) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.sawStatus && resp.Status != 0 {
		c.status = int(resp.Status)
		c.sawStatus = true
	}
	_, _ = c.body.Write(resp.Body)
	return nil
}

func (c *streamCapture) result() (int, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status, c.body.String()
}

func callStream(ctx context.Context, rawQuery string) (int, string, error) {
	svc := ProvideService()
	sender := &streamCapture{}
	url := "stream"
	if rawQuery != "" {
		url += "?" + rawQuery
	}
	err := svc.CallResource(ctx, &backend.CallResourceRequest{
		Path:   "stream",
		Method: http.MethodGet,
		URL:    url,
	}, sender)
	status, body := sender.result()
	return status, body, err
}

func streamWithin(t *testing.T, limit time.Duration, rawQuery string) (int, string, error) {
	t.Helper()
	done := make(chan streamOutcome, 1)
	go func() {
		status, body, err := callStream(context.Background(), rawQuery)
		done <- streamOutcome{status: status, body: body, err: err}
	}()
	select {
	case got := <-done:
		return got.status, got.body, got.err
	case <-time.After(limit):
		t.Fatalf("stream did not return within %s (query %q)", limit, rawQuery)
		return 0, "", nil
	}
}

func assertQueryRejected(t *testing.T, scenario kinds.TestDataQueryType, queryType, fields string) {
	t.Helper()
	before := runtime.NumGoroutine()
	resp, err := queryWithin(t, attackReturnLimit, scenario, queryType, fields)
	require.True(t, queryFailed(resp, err), "excessive delay was accepted: err=%v resp=%v", err, resp)
	requireNoGoroutineLeak(t, before)
}

func assertQueryAllowed(t *testing.T, scenario kinds.TestDataQueryType, queryType, fields string) {
	t.Helper()
	before := runtime.NumGoroutine()
	resp, err := queryWithin(t, time.Second, scenario, queryType, fields)
	require.False(t, queryFailed(resp, err), "short delay was rejected: err=%v resp=%v", err, resp)
	require.NotEmpty(t, resp.Responses["A"].Frames)
	requireNoGoroutineLeak(t, before)
}

func assertQueryCancelled(t *testing.T, scenario kinds.TestDataQueryType, queryType, fields string) {
	t.Helper()
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{}, 1)
	go func() {
		_, _ = callQuery(ctx, scenario, queryType, fields)
		done <- struct{}{}
	}()

	time.Sleep(cancelAfter)
	cancel()

	select {
	case <-done:
	case <-time.After(cancelReturnLimit):
		t.Fatalf("%s kept sleeping after the request context was cancelled", scenario)
	}
	requireNoGoroutineLeak(t, before)
}

func queryWithin(t *testing.T, limit time.Duration, scenario kinds.TestDataQueryType, queryType, fields string) (*backend.QueryDataResponse, error) {
	t.Helper()
	type queryOutcome struct {
		resp *backend.QueryDataResponse
		err  error
	}
	done := make(chan queryOutcome, 1)
	go func() {
		resp, err := callQuery(context.Background(), scenario, queryType, fields)
		done <- queryOutcome{resp: resp, err: err}
	}()
	select {
	case got := <-done:
		return got.resp, got.err
	case <-time.After(limit):
		t.Fatalf("%s did not return within %s (fields %s)", scenario, limit, fields)
		return nil, nil
	}
}

func callQuery(ctx context.Context, scenario kinds.TestDataQueryType, queryType, fields string) (*backend.QueryDataResponse, error) {
	svc := ProvideService()
	raw := fmt.Sprintf(`{"scenarioId":%q%s}`, scenario, fields)
	return svc.QueryData(ctx, &backend.QueryDataRequest{
		Queries: []backend.DataQuery{{
			RefID:         "A",
			QueryType:     queryType,
			JSON:          []byte(raw),
			Interval:      time.Second,
			MaxDataPoints: 10,
			TimeRange: backend.TimeRange{
				From: time.Now().Add(-5 * time.Minute),
				To:   time.Now(),
			},
		}},
	})
}

func queryFailed(resp *backend.QueryDataResponse, err error) bool {
	if err != nil || resp == nil {
		return true
	}
	result, ok := resp.Responses["A"]
	if !ok {
		return true
	}
	return result.Error != nil
}

func requireNoGoroutineLeak(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		now := runtime.NumGoroutine()
		if now <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("call left goroutines running: before=%d after=%d", before, now)
		}
		runtime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
}
