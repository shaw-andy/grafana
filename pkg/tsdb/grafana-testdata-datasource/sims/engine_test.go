package sims

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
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

func simulationQueryRequest(t *testing.T, simType, uid string, period float64) *backend.QueryDataRequest {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"sim": map[string]any{
			"key":    map[string]any{"type": simType, "tick": 10, "uid": uid},
			"config": map[string]any{"period": period},
			"last":   true,
		},
	})
	require.NoError(t, err)
	return &backend.QueryDataRequest{
		Queries: []backend.DataQuery{{
			RefID:    "A",
			Interval: time.Second,
			TimeRange: backend.TimeRange{
				From: time.Now().Add(-time.Minute),
				To:   time.Now(),
			},
			JSON: raw,
		}},
	}
}

func TestSimulationRejectsUnusablePeriod(t *testing.T) {
	cases := []struct {
		simType string
		period  float64
	}{
		{"sine", 0.0001},
		{"sine", 0.000999},
		{"sine", 1e-6},
		{"sine", 0},
		{"sine", -1},
		{"flight", 1e-10},
		{"flight", 0},
		{"flight", -1},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/%v", tc.simType, tc.period), func(t *testing.T) {
			engine, err := NewSimulationEngine()
			require.NoError(t, err)

			_, err = engine.QueryData(context.Background(), simulationQueryRequest(t, tc.simType, "custom", tc.period))
			require.ErrorContains(t, err, "invalid period")

			// The rejected config is not kept, so subscribing starts from the defaults.
			sub, err := engine.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{
				Path: fmt.Sprintf("sim/%s/10hz/custom", tc.simType),
			})
			require.NoError(t, err)
			require.Equal(t, backend.SubscribeStreamStatusOK, sub.Status)
		})
	}
}

func TestSinePeriodOfOneMillisecondOrMoreSamples(t *testing.T) {
	for _, period := range []float64{0.001, 10} {
		t.Run(fmt.Sprintf("%v", period), func(t *testing.T) {
			engine, err := NewSimulationEngine()
			require.NoError(t, err)

			resp, err := engine.QueryData(context.Background(), simulationQueryRequest(t, "sine", "custom", period))
			require.NoError(t, err)
			frame := resp.Responses["A"].Frames[0]
			require.Equal(t, 1, frame.Rows())

			sub, err := engine.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{
				Path: "sim/sine/10hz/custom",
			})
			require.NoError(t, err)
			require.Equal(t, backend.SubscribeStreamStatusOK, sub.Status)
			require.NotNil(t, sub.InitialData)
		})
	}
}

func TestWaveformGetValuesWithSubMillisecondPeriod(t *testing.T) {
	s := &waveformSim{
		cfg:        waveformConfig{Period: 0.0001, Amplitude: 1},
		calculator: sinewaveCalculator,
	}
	require.NotPanics(t, func() {
		v := s.GetValues(time.Now())
		require.Equal(t, 0.0, v[data.TimeSeriesValueFieldName])
	})
}
