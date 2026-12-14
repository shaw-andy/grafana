package testdatasource

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/live/runstream"
	"github.com/grafana/grafana/pkg/services/user"
)

// Zero and sub-nanosecond flight periods become a zero divisor in getNextPoint.
// These tests exercise the query, resource, subscribe, and live-stream tick paths
// that share that division. They fail while a zero period panics, including when
// the panic is on the stream manager goroutine, which has no recovery handler.

func TestFlightZeroPeriodQueryDoesNotPanic(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		period    any
		queryType string
	}{
		{name: "zero via simulation query type", period: 0, queryType: "simulation"},
		{name: "zero via scenario fallback", period: 0, queryType: ""},
		{name: "sub-nanosecond via simulation query type", period: 1e-12, queryType: "simulation"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := ProvideService()
			path := "sim/flight/10hz/from-query"

			raw, err := json.Marshal(map[string]any{
				"scenarioId": "simulation",
				"sim": map[string]any{
					"key":    map[string]any{"type": "flight", "tick": 10, "uid": "from-query"},
					"config": map[string]any{"period": tc.period},
					"last":   true,
				},
			})
			require.NoError(t, err)

			assertNoPanic(t, "query", func() {
				_, _ = svc.QueryData(context.Background(), &backend.QueryDataRequest{
					Queries: []backend.DataQuery{{
						RefID:         "A",
						QueryType:     tc.queryType,
						JSON:          raw,
						Interval:      time.Second,
						MaxDataPoints: 10,
						TimeRange: backend.TimeRange{
							From: time.Unix(1_700_000_000, 0).UTC(),
							To:   time.Unix(1_700_000_010, 0).UTC(),
						},
					}},
				})
			})

			// Creation stores the instance before the point is computed. A later
			// subscribe must not panic on that stored period.
			assertNoPanic(t, "subscribe after query", func() {
				_, _ = svc.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: path})
			})
		})
	}
}

func TestFlightZeroPeriodResourceAndStreamDoNotPanic(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		period any
	}{
		{name: "zero", period: 0},
		{name: "sub-nanosecond", period: 1e-12},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := ProvideService()
			path := "sim/flight/10hz/attacker"

			// A live subscription starts against the default period.
			sub, err := svc.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: path})
			require.NoError(t, err)
			require.NotNil(t, sub)
			require.Equal(t, backend.SubscribeStreamStatusOK, sub.Status)

			body, err := json.Marshal(map[string]any{"period": tc.period})
			require.NoError(t, err)

			// Same handler the plugin and datasource resource routes dispatch to.
			assertNoPanic(t, "resource post", func() {
				err := svc.CallResource(context.Background(), &backend.CallResourceRequest{
					Path:   path,
					Method: http.MethodPost,
					Body:   body,
				}, nopResourceSender{})
				require.NoError(t, err)
			})

			assertNoPanic(t, "subscribe after resource update", func() {
				_, _ = svc.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: path})
			})

			runCtx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()
			assertNoPanic(t, "stream tick", func() {
				_ = svc.RunStream(runCtx, &backend.RunStreamRequest{Path: path}, backend.NewStreamSender(nopPacketSender{}))
			})
		})
	}
}

// TestFlightZeroPeriodLiveStreamProcessSurvives runs the stream inside the live
// stream manager. An unrecovered panic on that goroutine exits the process.
func TestFlightZeroPeriodLiveStreamProcessSurvives(t *testing.T) {
	if os.Getenv("GRAFANA_FLIGHT_ZERO_PERIOD_CHILD") == "1" {
		runFlightZeroPeriodChild()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestFlightZeroPeriodLiveStreamProcessSurvives$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "GRAFANA_FLIGHT_ZERO_PERIOD_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("live stream process did not survive a zero flight period: %v\n%s", err, out)
	}
	require.Contains(t, string(out), "stream-ticked-before-zero-period")
	require.Contains(t, string(out), "survived-zero-period")
}

func runFlightZeroPeriodChild() {
	svc := ProvideService()
	path := "sim/flight/10hz/attacker"

	sub, err := svc.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: path})
	if err != nil || sub == nil || sub.Status != backend.SubscribeStreamStatusOK {
		fmt.Printf("subscribe failed: status=%v err=%v\n", sub, err)
		os.Exit(2)
	}

	publisher := &countingPublisher{}
	manager := runstream.NewManager(publisher, nopPresence{}, nopPluginContext{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = manager.Run(ctx)
	}()

	viewer := &user.SignedInUser{UserID: 1, OrgID: 1, OrgRole: identity.RoleViewer}
	if _, err := manager.SubmitStream(ctx, viewer, "plugin/grafana-testdata-datasource/"+path, path, nil, backend.PluginContext{
		PluginID: "grafana-testdata-datasource",
		OrgID:    1,
	}, svc, false); err != nil {
		fmt.Printf("submit stream failed: %v\n", err)
		os.Exit(2)
	}

	deadline := time.Now().Add(2 * time.Second)
	for publisher.count() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if publisher.count() < 1 {
		fmt.Printf("stream never ticked before the period change (count=%d)\n", publisher.count())
		os.Exit(2)
	}
	fmt.Printf("stream-ticked-before-zero-period count=%d\n", publisher.count())

	body, err := json.Marshal(map[string]any{"period": 0})
	if err != nil {
		fmt.Printf("marshal failed: %v\n", err)
		os.Exit(2)
	}
	if err := svc.CallResource(context.Background(), &backend.CallResourceRequest{
		Path:   path,
		Method: http.MethodPost,
		Body:   body,
	}, nopResourceSender{}); err != nil {
		fmt.Printf("resource post failed: %v\n", err)
		os.Exit(2)
	}

	time.Sleep(500 * time.Millisecond)
	fmt.Printf("survived-zero-period count=%d\n", publisher.count())
	cancel()
	time.Sleep(50 * time.Millisecond)
}

func assertNoPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Errorf("%s panicked: %v", name, recovered)
		}
	}()
	fn()
}

type nopResourceSender struct{}

func (nopResourceSender) Send(*backend.CallResourceResponse) error { return nil }

type nopPacketSender struct{}

func (nopPacketSender) Send(*backend.StreamPacket) error { return nil }

type countingPublisher struct {
	mu sync.Mutex
	n  int
}

func (p *countingPublisher) PublishLocal(string, []byte) error {
	p.mu.Lock()
	p.n++
	p.mu.Unlock()
	return nil
}

func (p *countingPublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

type nopPresence struct{}

func (nopPresence) GetNumLocalSubscribers(string) (int, error) { return 1, nil }

type nopPluginContext struct{}

func (nopPluginContext) GetPluginContext(context.Context, identity.Requester, string, string, bool) (backend.PluginContext, error) {
	return backend.PluginContext{}, nil
}
