package testdatasource

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
)

// maxRandomWalkSeries is the most series one random_walk query may build.
// A few dozen covers the scenario's demos. Larger counts must be rejected
// before any frame for that query is allocated.
const maxRandomWalkSeries = 32

// TestRandomWalkSeriesCountIsCapped fails while seriesCount is unbounded.
// QueryData is the entry the core plugin uses for POST /api/ds/query: the
// query service copies scenarioId and seriesCount into DataQuery.JSON and
// leaves QueryType empty unless the client set queryType. Both that fallback
// and an explicit random_walk query type must enforce the cap. QueryChunkedData
// dispatches to the same handler and must enforce it too.
func TestRandomWalkSeriesCountIsCapped(t *testing.T) {
	s := ProvideService()
	ctx := context.Background()

	t.Run("accepts a count at the cap", func(t *testing.T) {
		for _, qt := range randomWalkQueryTypes() {
			t.Run(qt.name, func(t *testing.T) {
				for _, count := range []int{1, maxRandomWalkSeries} {
					resp, err := s.QueryData(ctx, randomWalkRequest(qt.queryType, "A", count))
					require.NoError(t, err)
					require.Len(t, responseFrames(t, resp, "A"), count)
				}
			})
		}
	})

	t.Run("rejects a count above the cap before allocating frames", func(t *testing.T) {
		for _, qt := range randomWalkQueryTypes() {
			t.Run(qt.name, func(t *testing.T) {
				for _, count := range []int{maxRandomWalkSeries + 1, 2000} {
					resp, err := s.QueryData(ctx, randomWalkRequest(qt.queryType, "A", count))
					requireRejectedWithoutFrames(t, resp, err, "A")
				}
			})
		}
	})

	t.Run("rejects one oversized query without building its series", func(t *testing.T) {
		// The second query is the one that must be refused. Checking only the
		// first query, or building every series and then dropping them, still fails.
		req := &backend.QueryDataRequest{
			Queries: []backend.DataQuery{
				randomWalkQuery("", "A", 1),
				randomWalkQuery("", "B", 2000),
			},
		}

		baseline := bytesAllocated(func() {
			resp, err := s.QueryData(ctx, randomWalkRequest("", "A", 1))
			require.NoError(t, err)
			require.Len(t, responseFrames(t, resp, "A"), 1)
		})

		var resp *backend.QueryDataResponse
		var err error
		used := bytesAllocated(func() {
			resp, err = s.QueryData(ctx, req)
		})
		requireRejectedWithoutFrames(t, resp, err, "B")

		// One accepted series plus JSON parsing. Not one walk per requested series.
		limit := baseline*4 + 256*1024
		require.LessOrEqualf(t, used, limit, "oversized random_walk allocated %d bytes (baseline %d)", used, baseline)
	})

	t.Run("chunked query rejects a count above the cap", func(t *testing.T) {
		for _, qt := range randomWalkQueryTypes() {
			t.Run(qt.name, func(t *testing.T) {
				writer := &captureChunkWriter{}
				err := s.QueryChunkedData(ctx, &backend.QueryChunkedDataRequest{
					Queries: []backend.DataQuery{randomWalkQuery(qt.queryType, "A", 2000)},
				}, writer)
				require.Zero(t, writer.frames, "chunked query wrote frames for an oversized seriesCount")
				if err == nil {
					require.NotZero(t, writer.errs, "chunked query neither failed nor wrote an error")
				}
			})
		}
	})
}

type queryTypeCase struct {
	name      string
	queryType string
}

func randomWalkQueryTypes() []queryTypeCase {
	return []queryTypeCase{
		{name: "scenarioId fallback", queryType: ""},
		{name: "query type random_walk", queryType: "random_walk"},
	}
}

func randomWalkRequest(queryType, refID string, seriesCount int) *backend.QueryDataRequest {
	return &backend.QueryDataRequest{
		Queries: []backend.DataQuery{randomWalkQuery(queryType, refID, seriesCount)},
	}
}

// randomWalkQuery matches the DataQuery the query service builds for /api/ds/query.
// seriesCount and scenarioId stay in the JSON model. Interval and the time range
// are taken from the request so each series would contain a point if it were built.
func randomWalkQuery(queryType, refID string, seriesCount int) backend.DataQuery {
	from := time.Unix(1_700_000_000, 0).UTC()
	return backend.DataQuery{
		RefID:     refID,
		QueryType: queryType,
		TimeRange: backend.TimeRange{
			From: from,
			To:   from.Add(time.Second),
		},
		Interval: time.Second,
		JSON: []byte(fmt.Sprintf(
			`{"scenarioId":"random_walk","seriesCount":%d}`,
			seriesCount,
		)),
	}
}

func responseFrames(t *testing.T, resp *backend.QueryDataResponse, refID string) data.Frames {
	t.Helper()
	require.NotNil(t, resp)
	dr, ok := resp.Responses[refID]
	require.Truef(t, ok, "missing response for %s", refID)
	require.NoError(t, dr.Error)
	return dr.Frames
}

func requireRejectedWithoutFrames(t *testing.T, resp *backend.QueryDataResponse, err error, refID string) {
	t.Helper()
	if err != nil {
		if resp != nil {
			if dr, ok := resp.Responses[refID]; ok {
				require.Empty(t, dr.Frames)
			}
		}
		return
	}
	require.NotNil(t, resp)
	dr, ok := resp.Responses[refID]
	require.Truef(t, ok, "oversized query %s was dropped without an error", refID)
	require.Errorf(t, dr.Error, "seriesCount above %d was accepted", maxRandomWalkSeries)
	require.Empty(t, dr.Frames, "frames were built before the oversized seriesCount was rejected")
}

func bytesAllocated(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

type captureChunkWriter struct {
	frames int
	errs   int
}

func (c *captureChunkWriter) WriteFrame(_ context.Context, _ string, _ string, _ *data.Frame) error {
	c.frames++
	return nil
}

func (c *captureChunkWriter) WriteError(_ context.Context, _ string, _ backend.Status, _ error) error {
	c.errs++
	return nil
}
