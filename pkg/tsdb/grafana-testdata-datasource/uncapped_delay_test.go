package testdatasource

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/stretchr/testify/require"
)

// The durations below are attacker-controlled query inputs. They are long
// enough to pin a request goroutine (hours to centuries). The deadlines are
// only how long a caller may be blocked: far below those inputs, so these
// tests fail while the server sleeps for the supplied duration and pass when
// that wait can no longer outlive a short request or a cancelled context.
const (
	yearsLongDelay          = "2540400h"
	scaledBaseDelay         = "1000000h"
	handlerMustReturnWithin = 45 * time.Second
	cancelMustReturnWithin  = 2 * time.Second
)

func TestFlakyQueryDoesNotHoldCallerForSuppliedDelay(t *testing.T) {
	t.Parallel()
	parsed := mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	// Variability 0 keeps the computed delay equal to the parsed duration
	// (the float factor is exactly 1), which is centuries.
	req := flakyQueryRequest("", `{"scenarioId":"flaky_query","queryDelay":"`+yearsLongDelay+`","queryDelayVariability":0,"errorProbability":0}`)
	require.Greater(t, parsed, handlerMustReturnWithin)

	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		_, err := svc.QueryData(context.Background(), req)
		return err
	})
}

func TestFlakyQueryTypeDoesNotHoldCallerForSuppliedDelay(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	req := flakyQueryRequest("flaky_query", `{"scenarioId":"flaky_query","queryDelay":"`+yearsLongDelay+`","queryDelayVariability":0,"errorProbability":0}`)

	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		_, err := svc.QueryData(context.Background(), req)
		return err
	})
}

func TestFlakyQueryScaledDelayDoesNotHoldCaller(t *testing.T) {
	t.Parallel()
	base := mustBeLongerThanDeadline(t, scaledBaseDelay)
	// Variability 50 scales the delay into [0.5*base, 1.5*base]. Both ends
	// stay positive and far beyond the deadline, so a random sample cannot
	// make this return early.
	minDelay := time.Duration(float64(base) * 0.5)
	maxDelay := time.Duration(float64(base) * 1.5)
	require.Greater(t, minDelay, handlerMustReturnWithin)
	require.Greater(t, maxDelay, minDelay)

	svc := ProvideService()
	req := flakyQueryRequest("", `{"scenarioId":"flaky_query","queryDelay":"`+scaledBaseDelay+`","queryDelayVariability":50,"errorProbability":0}`)

	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		_, err := svc.QueryData(context.Background(), req)
		return err
	})
}

func TestFlakyQueryReleasesCallerWhenRequestIsCancelled(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	// Two queries share one request. Cancelling after the handler has started
	// must release the caller even if an earlier check already passed.
	req := flakyQueryRequest("", `{"scenarioId":"flaky_query","queryDelay":"`+yearsLongDelay+`","queryDelayVariability":0,"errorProbability":0}`)
	req.Queries = append(req.Queries, req.Queries[0])
	req.Queries[1].RefID = "B"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	assertCallReturnsWithin(t, cancelMustReturnWithin, func() error {
		_, err := svc.QueryData(ctx, req)
		return err
	})
}

func TestSlowQueryDoesNotHoldCallerForSuppliedDelay(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	req := flakyQueryRequest("", `{"scenarioId":"slow_query","stringInput":"`+yearsLongDelay+`"}`)

	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		_, err := svc.QueryData(context.Background(), req)
		return err
	})
}

func TestSlowQueryTypeDoesNotHoldCallerForSuppliedDelay(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	req := flakyQueryRequest("slow_query", `{"scenarioId":"slow_query","stringInput":"`+yearsLongDelay+`"}`)

	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		_, err := svc.QueryData(context.Background(), req)
		return err
	})
}

func TestSlowQueryReleasesCallerWhenRequestIsCancelled(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	req := flakyQueryRequest("slow_query", `{"scenarioId":"slow_query","stringInput":"`+yearsLongDelay+`"}`)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	assertCallReturnsWithin(t, cancelMustReturnWithin, func() error {
		_, err := svc.QueryData(ctx, req)
		return err
	})
}

func TestChunkedFlakyQueryDoesNotHoldCallerForSuppliedDelay(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	query := flakyQueryRequest("", `{"scenarioId":"flaky_query","queryDelay":"`+yearsLongDelay+`","queryDelayVariability":0,"errorProbability":0}`).Queries[0]

	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		return svc.QueryChunkedData(context.Background(), &backend.QueryChunkedDataRequest{
			Queries: []backend.DataQuery{query},
		}, discardChunkedWriter{})
	})
}

func TestChunkedSlowQueryReleasesCallerWhenRequestIsCancelled(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	query := flakyQueryRequest("slow_query", `{"scenarioId":"slow_query","stringInput":"`+yearsLongDelay+`"}`).Queries[0]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	assertCallReturnsWithin(t, cancelMustReturnWithin, func() error {
		return svc.QueryChunkedData(ctx, &backend.QueryChunkedDataRequest{
			Queries: []backend.DataQuery{query},
		}, discardChunkedWriter{})
	})
}

func TestStreamResourceDoesNotHoldCallerForSuppliedDelay(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	assertCallReturnsWithin(t, handlerMustReturnWithin, func() error {
		return svc.CallResource(context.Background(), streamRequest(yearsLongDelay, 1), backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error {
			return nil
		}))
	})
}

func TestStreamResourceReleasesCallerWhenRequestIsCancelled(t *testing.T) {
	t.Parallel()
	mustBeLongerThanDeadline(t, yearsLongDelay)

	svc := ProvideService()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	// Several iterations: cancelling during the first wait must not leave
	// the rest of the loop running.
	assertCallReturnsWithin(t, cancelMustReturnWithin, func() error {
		return svc.CallResource(ctx, streamRequest(yearsLongDelay, 5), backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error {
			return nil
		}))
	})
}

func flakyQueryRequest(queryType, raw string) *backend.QueryDataRequest {
	now := time.Now()
	return &backend.QueryDataRequest{
		Queries: []backend.DataQuery{{
			RefID:         "A",
			QueryType:     queryType,
			Interval:      time.Second,
			MaxDataPoints: 10,
			TimeRange: backend.TimeRange{
				From: now.Add(-time.Minute),
				To:   now,
			},
			JSON: []byte(raw),
		}},
	}
}

func streamRequest(speed string, count int) *backend.CallResourceRequest {
	return &backend.CallResourceRequest{
		PluginContext: backend.PluginContext{},
		Path:          "/stream",
		Method:        "GET",
		URL:           "/stream?speed=" + speed + "&count=" + strconv.Itoa(count),
	}
}

func mustBeLongerThanDeadline(t *testing.T, raw string) time.Duration {
	t.Helper()
	parsed, err := time.ParseDuration(raw)
	require.NoError(t, err)
	require.Greater(t, parsed, handlerMustReturnWithin)
	return parsed
}

func assertCallReturnsWithin(t *testing.T, limit time.Duration, call func() error) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = call()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("call still blocked after %s while the supplied delay is still running", limit)
	}
}

type discardChunkedWriter struct{}

func (discardChunkedWriter) WriteFrame(context.Context, string, string, *data.Frame) error {
	return nil
}

func (discardChunkedWriter) WriteError(context.Context, string, backend.Status, error) error {
	return nil
}
