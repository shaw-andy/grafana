package sims

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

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

func TestLongSimulationUIDIsNotRetained(t *testing.T) {
	sims, err := NewSimulationEngine()
	require.NoError(t, err)

	uid := strings.Repeat("x", 64*1024)
	v, err := sims.Lookup(simulationState{Key: simulationKey{Type: "flight", TickHZ: 10, UID: uid}})
	require.NoError(t, err)

	key := v.GetState().Key
	require.Len(t, key.UID, maxSimulationUIDLength)
	for k := range sims.running {
		require.LessOrEqual(t, len(k), 128)
	}

	again, err := sims.Lookup(simulationState{Key: simulationKey{Type: "flight", TickHZ: 10, UID: uid}})
	require.NoError(t, err)
	require.Same(t, v, again)

	fromPath, err := sims.getSimFromPath("sim/" + key.String())
	require.NoError(t, err)
	require.Same(t, v, fromPath)
}

func TestRunningSimulationsAreBounded(t *testing.T) {
	sims, err := NewSimulationEngine()
	require.NoError(t, err)

	for i := 0; i < maxRunningSimulations+50; i++ {
		_, err := sims.Lookup(simulationState{Key: simulationKey{Type: "sine", TickHZ: 10, UID: fmt.Sprintf("u%d", i)}})
		require.NoError(t, err)
	}
	require.LessOrEqual(t, len(sims.running), maxRunningSimulations)
	require.Equal(t, len(sims.running), len(sims.lastUsed))
}

func TestIdleSimulationsAreEvicted(t *testing.T) {
	sims, err := NewSimulationEngine()
	require.NoError(t, err)

	_, err = sims.Lookup(simulationState{Key: simulationKey{Type: "tank", TickHZ: 10, UID: "old"}})
	require.NoError(t, err)
	for k := range sims.lastUsed {
		sims.lastUsed[k] = time.Now().Add(-2 * simulationIdleTimeout)
	}

	_, err = sims.Lookup(simulationState{Key: simulationKey{Type: "tank", TickHZ: 10, UID: "new"}})
	require.NoError(t, err)
	require.Len(t, sims.running, 1)
	_, ok := sims.running["tank/10hz/new"]
	require.True(t, ok)
}
