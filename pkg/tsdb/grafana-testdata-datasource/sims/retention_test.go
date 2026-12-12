package sims

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
)

// retainedCallerKeyBytes is the caller-controlled identity material the engine
// still holds after a request has returned. The map key and the instance both
// keep the uid the caller sent.
func retainedCallerKeyBytes(s *SimulationEngine) int {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	n := 0
	for key, sim := range s.running {
		n += len(key)
		if sim == nil {
			continue
		}
		n += len(sim.GetState().Key.UID)
	}
	return n
}

func distinctSimUID(i, size int) string {
	prefix := fmt.Sprintf("uid-%04d-", i)
	if size <= len(prefix) {
		return prefix
	}
	return prefix + strings.Repeat("a", size-len(prefix))
}

// requireCallerKeysReleased fails while every distinct uid stays allocated for
// the life of the engine. A fix may drop the key, bound how much of it is kept,
// or stop accepting it; any of those leaves retained bytes well below the sum
// of the uids the caller submitted.
func requireCallerKeysReleased(t *testing.T, submitted, retained int) {
	t.Helper()
	if retained >= submitted/2 {
		t.Fatalf("simulation engine kept %d bytes of caller-supplied identities after the request finished (submitted %d uid bytes)", retained, submitted)
	}
}

func TestQueryDataDoesNotKeepCallerSimulationUIDs(t *testing.T) {
	eng, err := NewSimulationEngine()
	require.NoError(t, err)

	const uidSize = 64 * 1024
	types := []string{"flight", "sine", "tank"}
	var submitted int
	queries := make([]backend.DataQuery, 0, len(types))
	for i, simType := range types {
		uid := distinctSimUID(i, uidSize)
		submitted += len(uid)
		raw := fmt.Sprintf(`{"sim":{"last":true,"key":{"type":%q,"tick":10,"uid":%q}}}`, simType, uid)
		queries = append(queries, backend.DataQuery{
			RefID: fmt.Sprintf("q%d", i),
			TimeRange: backend.TimeRange{
				From: time.Unix(0, 0).UTC(),
				To:   time.Unix(30, 0).UTC(),
			},
			Interval: time.Second,
			JSON:     []byte(raw),
		})
	}

	resp, err := eng.QueryData(context.Background(), &backend.QueryDataRequest{Queries: queries})
	require.NoError(t, err)
	require.NotNil(t, resp)
	requireCallerKeysReleased(t, submitted, retainedCallerKeyBytes(eng))
}

func TestPathLookupDoesNotKeepCallerSimulationUIDs(t *testing.T) {
	eng, err := NewSimulationEngine()
	require.NoError(t, err)

	const n = 4
	const uidSize = 32 * 1024
	var submitted int
	for i := 0; i < n; i++ {
		uid := distinctSimUID(i, uidSize)
		submitted += len(uid)
		path := "sim/flight/10hz/" + uid
		sim, err := eng.getSimFromPath(path)
		require.NoError(t, err)
		require.NotNil(t, sim)
	}

	requireCallerKeysReleased(t, submitted, retainedCallerKeyBytes(eng))
}

func TestSubscribeStreamDoesNotKeepCallerSimulationUIDs(t *testing.T) {
	eng, err := NewSimulationEngine()
	require.NoError(t, err)

	uid := distinctSimUID(1, 128*1024)
	_, err = eng.SubscribeStream(context.Background(), &backend.SubscribeStreamRequest{
		Path: "sim/sine/10hz/" + uid,
	})
	require.NoError(t, err)

	requireCallerKeysReleased(t, len(uid), retainedCallerKeyBytes(eng))
}

func TestRunStreamDoesNotKeepCallerSimulationUIDs(t *testing.T) {
	eng, err := NewSimulationEngine()
	require.NoError(t, err)

	uid := distinctSimUID(2, 64*1024)
	// Slowest accepted tick, with the context already cancelled, so Lookup runs
	// and the publish loop returns without sending a frame.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = eng.RunStream(ctx, &backend.RunStreamRequest{
		Path: "sim/flight/0.02hz/" + uid,
	}, backend.NewStreamSender(nil))
	require.ErrorIs(t, err, context.Canceled)

	requireCallerKeysReleased(t, len(uid), retainedCallerKeyBytes(eng))
}
