package testdatasource

import (
	"context"
	"encoding/json"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource/kinds"
)

// TestUSACallerSuppliedSeriesListsStayBounded is the security spec for the USA
// scenario. maxUSAResults limits how many points a query may allocate, but the
// handler still builds one frame or field per caller-supplied state and field
// name. A later fix may reject the query or clamp the lists; either is fine.
// Building the objects and then dropping them is not.
func TestUSACallerSuppliedSeriesListsStayBounded(t *testing.T) {
	svc := ProvideService()

	t.Run("small lists still produce one series per state", func(t *testing.T) {
		for _, mode := range usaModesUnderTest() {
			t.Run(mode, func(t *testing.T) {
				got := runUSA(t, svc, "scenarioId", mode, 3, 1)
				require.NoError(t, got.err)
				require.NoError(t, got.refErr)
				switch mode {
				case modeValueAsRow, "":
					require.Equal(t, 3, got.widest)
					require.Equal(t, 3, got.points)
				default:
					require.Equal(t, 3, got.series)
				}
			})
		}
	})

	for _, entry := range []string{"scenarioId", "queryType"} {
		for _, mode := range usaModesUnderTest() {
			t.Run(entry+"/"+modeLabel(mode), func(t *testing.T) {
				// Both sizes are at least the scenario's own result budget, so a
				// cap at that budget clamps them to the same shape.
				low := runUSA(t, svc, entry, mode, int(maxUSAResults), 1)
				high := runUSA(t, svc, entry, mode, int(maxUSAResults)*2, 1)
				assertUSAListDidNotScale(t, low, high, int(maxUSAResults))
			})
		}
	}

	t.Run("states times fields", func(t *testing.T) {
		const states = 100
		fieldsAtBudget := int(maxUSAResults) / states
		require.Greater(t, fieldsAtBudget, 1)
		for _, mode := range []string{modeTimeseries, modeValueAsFields, modeValueAsRow} {
			t.Run(modeLabel(mode), func(t *testing.T) {
				low := runUSA(t, svc, "scenarioId", mode, states, fieldsAtBudget)
				high := runUSA(t, svc, "scenarioId", mode, states, fieldsAtBudget*2)
				assertUSAListDidNotScale(t, low, high, states*(fieldsAtBudget))
			})
		}
	})
}

func usaModesUnderTest() []string {
	return []string{
		modeTimeseries,
		modeTimeseriesWide,
		modeValueAsFields,
		modeValueAsLabeledFields,
		modeValueAsRow,
		"", // doStateQuery default is the row layout
	}
}

func modeLabel(mode string) string {
	if mode == "" {
		return "default"
	}
	return mode
}

type usaLoad struct {
	series int
	points int
	widest int
	alloc  uint64
	err    error
	refErr error
}

func runUSA(t *testing.T, svc *Service, entry, mode string, states, fields int) usaLoad {
	t.Helper()
	req := &backend.QueryDataRequest{
		Queries: []backend.DataQuery{
			usaDataQuery(t, entry, mode, states, fields),
		},
	}

	var (
		resp *backend.QueryDataResponse
		err  error
	)
	alloc := allocDuring(func() {
		resp, err = svc.QueryData(context.Background(), req)
	})
	load := usaLoad{alloc: alloc, err: err}
	if err != nil || resp == nil {
		return load
	}
	dr, ok := resp.Responses["A"]
	if !ok {
		return load
	}
	load.refErr = dr.Error
	load.series, load.points, load.widest = seriesShape(dr.Frames)
	return load
}

func usaDataQuery(t *testing.T, entry, mode string, states, fields int) backend.DataQuery {
	t.Helper()
	body := map[string]any{
		"usa": map[string]any{
			"mode":   mode,
			"period": "30m",
			"fields": repeatedNames("f", fields),
			"states": repeatedNames("s", states),
		},
	}
	q := backend.DataQuery{
		RefID: "A",
		TimeRange: backend.TimeRange{
			From: time.Date(2020, time.January, 10, 0, 0, 0, 0, time.UTC),
			To:   time.Date(2020, time.January, 10, 1, 0, 0, 0, time.UTC),
		},
		Interval:      time.Second,
		MaxDataPoints: 100,
	}
	switch entry {
	case "queryType":
		q.QueryType = string(kinds.TestDataQueryTypeUsa)
	default:
		body["scenarioId"] = string(kinds.TestDataQueryTypeUsa)
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	q.JSON = raw
	return q
}

func repeatedNames(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = prefix + strconv.Itoa(i)
	}
	return out
}

func seriesShape(frames data.Frames) (series, points, widest int) {
	for _, frame := range frames {
		if frame == nil {
			continue
		}
		for _, field := range frame.Fields {
			if field == nil || field.Type().Time() {
				continue
			}
			series++
			if n := field.Len(); n > widest {
				widest = n
			}
			if field.Type().Numeric() {
				points += field.Len()
			}
		}
	}
	return series, points, widest
}

func assertUSAListDidNotScale(t *testing.T, low, high usaLoad, added int) {
	t.Helper()
	t.Logf("low series=%d points=%d widest=%d alloc=%d err=%v refErr=%v", low.series, low.points, low.widest, low.alloc, low.err, low.refErr)
	t.Logf("high series=%d points=%d widest=%d alloc=%d err=%v refErr=%v", high.series, high.points, high.widest, high.alloc, high.err, high.refErr)

	// A refusal is a successful mitigation only when the larger list did not
	// already materialize more series, points, or column width than the smaller one.
	require.LessOrEqual(t, high.series, low.series, "series objects grew with the caller-supplied list")
	require.LessOrEqual(t, high.points, low.points, "numeric points grew with the caller-supplied list")
	require.LessOrEqual(t, high.widest, low.widest, "column width grew with the caller-supplied list")

	if high.alloc > low.alloc && added > 0 {
		extra := high.alloc - low.alloc
		// Room for copying the extra names out of the query JSON, not for another frame or field each.
		const perNameOverhead = 128
		require.Less(t, extra, uint64(added)*perNameOverhead, "alloc grew as if one series object was built per extra name")
	}
}

func allocDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}
