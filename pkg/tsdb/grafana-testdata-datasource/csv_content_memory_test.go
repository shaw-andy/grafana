package testdatasource

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
)

// TestCSVQueryMemoryDoesNotTrackRowCount guards the csv_content and
// csv_metric_values scenarios. A query must not keep every supplied value,
// and the memory spent building the result must not grow in step with extra
// rows once the input is already large. Both the query-type route and the
// empty query-type route (scenarioId fallback) are covered, as is chunked
// query execution, which dispatches to the same scenario handlers.
func TestCSVQueryMemoryDoesNotTrackRowCount(t *testing.T) {
	svc := ProvideService()
	ctx := context.Background()

	// Warm one-time handler setup so it is not charged to the first measurement.
	warmup := csvContentQuery(t, 8, "csv_content")
	if _, err := svc.QueryData(ctx, &backend.QueryDataRequest{Queries: []backend.DataQuery{warmup}}); err != nil {
		t.Fatalf("warmup query: %v", err)
	}

	const smaller = 20_000
	const larger = 100_000

	t.Run("csv content by scenario id", func(t *testing.T) {
		assertCSVQueryIsBounded(t, svc, smaller, larger, func(rows int) backend.DataQuery {
			return csvContentQuery(t, rows, "")
		})
	})

	t.Run("csv content by query type", func(t *testing.T) {
		assertCSVQueryIsBounded(t, svc, smaller, larger, func(rows int) backend.DataQuery {
			return csvContentQuery(t, rows, "csv_content")
		})
	})

	t.Run("csv metric values", func(t *testing.T) {
		assertCSVQueryIsBounded(t, svc, smaller, larger, func(rows int) backend.DataQuery {
			return csvMetricValuesQuery(t, rows)
		})
	})

	t.Run("chunked csv content", func(t *testing.T) {
		assertChunkedCSVQueryIsBounded(t, svc, smaller, larger)
	})
}

func assertCSVQueryIsBounded(t *testing.T, svc *Service, smaller, larger int, makeQuery func(int) backend.DataQuery) {
	t.Helper()
	ctx := context.Background()

	smallQuery := makeQuery(smaller)
	largeQuery := makeQuery(larger)

	// Second sample avoids one-time allocator noise.
	smallAlloc, smallResp, smallErr := measureQuery(ctx, svc, smallQuery)
	smallAlloc, smallResp, smallErr = measureQuery(ctx, svc, smallQuery)
	largeAlloc, largeResp, largeErr := measureQuery(ctx, svc, largeQuery)
	largeAlloc, largeResp, largeErr = measureQuery(ctx, svc, largeQuery)

	smallRows := materializedRows(smallResp)
	largeRows := materializedRows(largeResp)
	if smallErr == nil && smallRows >= smaller {
		t.Errorf("smaller csv query materialized %d rows from %d supplied values", smallRows, smaller)
	}
	if largeErr == nil && largeRows >= larger {
		t.Errorf("larger csv query materialized %d rows from %d supplied values", largeRows, larger)
	}
	// A refusal that still built the full series is the same exhaustion.
	if smallRows >= smaller || largeRows >= larger {
		t.Errorf("response retained the full input (smaller=%d/%d, larger=%d/%d)", smallRows, smaller, largeRows, larger)
	}

	smallExp := expansionBeyondInput(smallAlloc, smallQuery.JSON)
	largeExp := expansionBeyondInput(largeAlloc, largeQuery.JSON)
	if !expansionStaysBounded(smallExp, largeExp, smaller, larger) {
		t.Errorf("memory spent building the frame tracked the extra rows: smaller=%d bytes over the json copy, larger=%d bytes (rows %d -> %d)",
			smallExp, largeExp, smaller, larger)
	}
}

func assertChunkedCSVQueryIsBounded(t *testing.T, svc *Service, smaller, larger int) {
	t.Helper()
	ctx := context.Background()

	measure := func(rows int) (uint64, int) {
		q := csvContentQuery(t, rows, "csv_content")
		req := &backend.QueryChunkedDataRequest{Queries: []backend.DataQuery{q}}
		var got int
		writer := &recordingChunkWriter{onFrame: func(frame *data.Frame) {
			n := frameRowCount(frame)
			if n > got {
				got = n
			}
		}}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := svc.QueryChunkedData(ctx, req, writer)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		if err == nil && got >= rows {
			t.Errorf("chunked csv query materialized %d rows from %d supplied values", got, rows)
		}
		if got >= rows {
			t.Errorf("chunked response retained the full input (%d/%d)", got, rows)
		}
		return expansionBeyondInput(alloc, q.JSON), got
	}

	measure(smaller)
	smallExp, _ := measure(smaller)
	measure(larger)
	largeExp, _ := measure(larger)
	if !expansionStaysBounded(smallExp, largeExp, smaller, larger) {
		t.Errorf("chunked query memory tracked the extra rows: smaller=%d bytes over the json copy, larger=%d bytes (rows %d -> %d)",
			smallExp, largeExp, smaller, larger)
	}
}

// expansionStaysBounded is true when making the CSV several times longer does
// not multiply the memory spent after the query JSON has already been copied.
// A ceiling, or a refusal before the rows are stored, stays flat. Reading
// every row grows in proportion to the added rows.
func expansionStaysBounded(smallExp, largeExp uint64, smaller, larger int) bool {
	if larger <= smaller {
		return false
	}
	added := larger - smaller
	var perRow uint64
	if smaller > 0 {
		perRow = smallExp / uint64(smaller)
	}
	// The larger input may cost as much as the smaller one, plus a fraction of
	// what it would cost to store every additional row the way the smaller
	// input was stored. Slack covers allocator noise.
	const slack = 256 << 10
	allowed := smallExp + perRow*uint64(added)/2 + slack
	return largeExp <= allowed
}

func expansionBeyondInput(queryAlloc uint64, payload []byte) uint64 {
	copied := allocatedDuring(func() {
		var dest map[string]any
		_ = json.Unmarshal(payload, &dest)
	})
	if queryAlloc <= copied {
		return 0
	}
	return queryAlloc - copied
}

func measureQuery(ctx context.Context, svc *Service, q backend.DataQuery) (uint64, *backend.QueryDataResponse, error) {
	req := &backend.QueryDataRequest{Queries: []backend.DataQuery{q}}
	var resp *backend.QueryDataResponse
	var err error
	alloc := allocatedDuring(func() {
		resp, err = svc.QueryData(ctx, req)
	})
	return alloc, resp, err
}

func allocatedDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

func materializedRows(resp *backend.QueryDataResponse) int {
	if resp == nil {
		return 0
	}
	maxRows := 0
	for _, result := range resp.Responses {
		for _, frame := range result.Frames {
			n := frameRowCount(frame)
			if n > maxRows {
				maxRows = n
			}
		}
	}
	return maxRows
}

func frameRowCount(frame *data.Frame) int {
	if frame == nil {
		return 0
	}
	n := 0
	for _, field := range frame.Fields {
		if field != nil && field.Len() > n {
			n = field.Len()
		}
	}
	return n
}

func csvContentQuery(t *testing.T, rows int, queryType string) backend.DataQuery {
	t.Helper()
	var b strings.Builder
	b.Grow(rows*2 + 2)
	b.WriteString("v\n")
	for i := 0; i < rows; i++ {
		b.WriteString("1\n")
	}
	payload, err := json.Marshal(map[string]string{
		"refId":      "A",
		"scenarioId": "csv_content",
		"csvContent": b.String(),
	})
	if err != nil {
		t.Fatalf("marshal csv query: %v", err)
	}
	return backend.DataQuery{
		RefID:     "A",
		QueryType: queryType,
		JSON:      payload,
		TimeRange: backend.TimeRange{From: time.Unix(0, 0).UTC(), To: time.Unix(3600, 0).UTC()},
	}
}

func csvMetricValuesQuery(t *testing.T, rows int) backend.DataQuery {
	t.Helper()
	var b strings.Builder
	b.Grow(rows * 2)
	for i := 0; i < rows; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('1')
	}
	payload, err := json.Marshal(map[string]string{
		"refId":       "A",
		"scenarioId":  "csv_metric_values",
		"stringInput": b.String(),
	})
	if err != nil {
		t.Fatalf("marshal metric query: %v", err)
	}
	return backend.DataQuery{
		RefID: "A",
		JSON:  payload,
		TimeRange: backend.TimeRange{
			From: time.Unix(0, 0).UTC(),
			To:   time.Unix(int64(rows), 0).UTC(),
		},
	}
}

type recordingChunkWriter struct {
	onFrame func(*data.Frame)
}

func (w *recordingChunkWriter) WriteFrame(_ context.Context, _ string, _ string, frame *data.Frame) error {
	if w.onFrame != nil {
		w.onFrame(frame)
	}
	return nil
}

func (w *recordingChunkWriter) WriteError(context.Context, string, backend.Status, error) error {
	return nil
}
