package sims

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
)

func TestCoreSimulationRegistry(t *testing.T) {
	sims, err := NewSimulationEngine()
	require.NoError(t, err)
	v, err := sims.Lookup(simulationState{
		Key: simulationKey{
			Type:   "flight",
			TickHZ: 1,
		},
		Config: map[string]any{
			"period": 100,
			"radius": 0.05,
		},
	})
	require.NoError(t, err)

	cfg, err := json.MarshalIndent(v.GetState(), "", "  ")
	require.NoError(t, err)
	require.JSONEq(t, `{
		"key": {
			"type": "flight",
			"tick": 1
		},
		"config": {
			"centerLat":37.83, 
			"centerLng":-122.42487, 
			"altitudeMax":400,
			"altitudeMin":350, 
			"period":100, 
			"radius":0.05
		}
	}`, string(cfg))

	path := v.GetState().Key.String()
	found, err := sims.getSimFromPath("sim/" + path)
	require.NoError(t, err)
	require.Equal(t, v, found)

	found, err = sims.getSimFromPath("/sim/" + path)
	require.NoError(t, err)
	require.Equal(t, v, found)

	found, err = sims.getSimFromPath(path)
	require.NoError(t, err)
	require.Equal(t, v, found)

	// In valid paths
	_, err = sims.getSimFromPath("flight/1.00hz")
	require.Error(t, err)

	_, err = sims.getSimFromPath("flight/1")
	require.Error(t, err)

	_, err = sims.getSimFromPath("flight/1/")
	require.Error(t, err)
}

type discardSender struct{}

func (discardSender) Send(*backend.StreamPacket) error { return nil }

func TestSimulationStreamsAreCapped(t *testing.T) {
	sims, err := NewSimulationEngine()
	require.NoError(t, err)
	sims.maxStreams = 2

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sender := backend.NewStreamSender(discardSender{})

	var wg sync.WaitGroup
	for _, path := range []string{"sim/sine/50hz/a", "sim/sine/50hz/b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sims.RunStream(ctx, &backend.RunStreamRequest{Path: path}, sender)
		}()
	}
	require.Eventually(t, func() bool {
		sims.mutex.Lock()
		defer sims.mutex.Unlock()
		return sims.streamCount == 2
	}, 5*time.Second, 10*time.Millisecond)

	resp, err := sims.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: "sim/sine/50hz/c"})
	require.NoError(t, err)
	require.Equal(t, backend.SubscribeStreamStatusPermissionDenied, resp.Status)

	resp, err = sims.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: "sim/sine/50hz/a"})
	require.NoError(t, err)
	require.Equal(t, backend.SubscribeStreamStatusOK, resp.Status, "an already running stream can still be joined")

	err = sims.RunStream(context.Background(), &backend.RunStreamRequest{Path: "sim/sine/50hz/c"}, sender)
	require.ErrorIs(t, err, errTooManyStreams)

	cancel()
	wg.Wait()

	resp, err = sims.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{Path: "sim/sine/50hz/c"})
	require.NoError(t, err)
	require.Equal(t, backend.SubscribeStreamStatusOK, resp.Status, "slots are released when streams stop")
}
