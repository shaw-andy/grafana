package testdatasource

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/web"
)

// liveHeap reports heap still reachable after a GC. keep must include the
// service under test so the collector cannot treat it as unused.
func liveHeap(keep any) uint64 {
	runtime.GC()
	runtime.GC()
	debug.FreeOSMemory()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	runtime.KeepAlive(keep)
	return m.HeapAlloc
}

// requireBoundedRetention fails when memory still held after the call tracks
// the caller-supplied simulation uids. The check is a fraction of what was
// submitted so it does not encode a particular cache size or uid length.
func requireBoundedRetention(t *testing.T, submitted int, before uint64, keep any) {
	t.Helper()
	after := liveHeap(keep)
	if after < before {
		return
	}
	growth := after - before
	if growth >= uint64(submitted)/2 {
		t.Fatalf("retained %d heap bytes after submitting %d bytes of simulation uids", growth, submitted)
	}
}

func distinctUID(i, size int) string {
	prefix := fmt.Sprintf("uid-%04d-", i)
	if size <= len(prefix) {
		return prefix
	}
	return prefix + strings.Repeat("b", size-len(prefix))
}

func simulationQuery(refID, simType, uid string, queryType string) backend.DataQuery {
	raw := fmt.Sprintf(`{"scenarioId":"simulation","sim":{"last":true,"key":{"type":%q,"tick":10,"uid":%q}}}`, simType, uid)
	return backend.DataQuery{
		RefID:     refID,
		QueryType: queryType,
		TimeRange: backend.TimeRange{
			From: time.Unix(0, 0).UTC(),
			To:   time.Unix(30, 0).UTC(),
		},
		Interval: time.Second,
		JSON:     []byte(raw),
	}
}

func TestServiceQueryReleasesSimulationUIDs(t *testing.T) {
	svc := ProvideService()
	before := liveHeap(svc)

	const n = 6
	const uidSize = 96 * 1024
	types := []string{"flight", "sine", "tank"}
	var submitted int
	for i := 0; i < n; i++ {
		uid := distinctUID(i, uidSize)
		submitted += len(uid)
		resp, err := svc.QueryData(context.Background(), &backend.QueryDataRequest{
			Queries: []backend.DataQuery{
				simulationQuery("A", types[i%len(types)], uid, ""),
			},
		})
		require.NoError(t, err)
		require.NotNil(t, resp)
		resp = nil
	}

	requireBoundedRetention(t, submitted, before, svc)
}

func TestServiceQueryTypeSimulationReleasesUID(t *testing.T) {
	svc := ProvideService()
	before := liveHeap(svc)

	uid := distinctUID(1, 256*1024)
	resp, err := svc.QueryData(context.Background(), &backend.QueryDataRequest{
		Queries: []backend.DataQuery{
			simulationQuery("A", "flight", uid, "simulation"),
		},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	requireBoundedRetention(t, len(uid), before, svc)
}

func TestServiceOneRequestManySimulationUIDs(t *testing.T) {
	svc := ProvideService()
	before := liveHeap(svc)

	const n = 8
	const uidSize = 64 * 1024
	queries := make([]backend.DataQuery, 0, n)
	var submitted int
	for i := 0; i < n; i++ {
		uid := distinctUID(i, uidSize)
		submitted += len(uid)
		queries = append(queries, simulationQuery(fmt.Sprintf("A%d", i), "flight", uid, ""))
	}
	resp, err := svc.QueryData(context.Background(), &backend.QueryDataRequest{Queries: queries})
	require.NoError(t, err)
	require.NotNil(t, resp)

	requireBoundedRetention(t, submitted, before, svc)
}

func TestServiceResourcePathReleasesSimulationUID(t *testing.T) {
	svc := ProvideService()
	before := liveHeap(svc)

	uid := distinctUID(2, 256*1024)
	path := "sim/flight/10hz/" + uid
	err := svc.CallResource(context.Background(), &backend.CallResourceRequest{
		Path:   path,
		Method: http.MethodGet,
		URL:    "/" + path,
	}, backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error { return nil }))
	require.NoError(t, err)

	requireBoundedRetention(t, len(uid), before, svc)
}

type discardChunks struct{}

func (discardChunks) WriteFrame(context.Context, string, string, *data.Frame) error { return nil }
func (discardChunks) WriteError(context.Context, string, backend.Status, error) error {
	return nil
}

func TestServiceChunkedQueryReleasesSimulationUID(t *testing.T) {
	svc := ProvideService()
	before := liveHeap(svc)

	uid := distinctUID(5, 256*1024)
	err := svc.QueryChunkedData(context.Background(), &backend.QueryChunkedDataRequest{
		Queries: []backend.DataQuery{
			simulationQuery("A", "sine", uid, ""),
		},
	}, discardChunks{})
	require.NoError(t, err)

	requireBoundedRetention(t, len(uid), before, svc)
}

func TestBoundQueryBodyReleasesSimulationUID(t *testing.T) {
	uid := distinctUID(6, 256*1024)
	body := fmt.Sprintf(`{"from":"now-5m","to":"now","queries":[{"refId":"A","intervalMs":1000,"maxDataPoints":1,"scenarioId":"simulation","datasource":{"type":"grafana-testdata-datasource","uid":"testdata"},"sim":{"last":true,"key":{"type":"flight","tick":10,"uid":%q}}}]}`, uid)
	req := httptest.NewRequest(http.MethodPost, "/api/ds/query", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	var parsed dtos.MetricRequest
	if err := web.Bind(req, &parsed); err != nil {
		// Refusing the body before a simulation is created does not retain the uid.
		return
	}
	require.NotEmpty(t, parsed.Queries)
	raw, err := parsed.Queries[0].MarshalJSON()
	require.NoError(t, err)

	svc := ProvideService()
	before := liveHeap(svc)
	resp, err := svc.QueryData(context.Background(), &backend.QueryDataRequest{
		Queries: []backend.DataQuery{{
			RefID: "A",
			TimeRange: backend.TimeRange{
				From: time.Unix(0, 0).UTC(),
				To:   time.Unix(30, 0).UTC(),
			},
			Interval: time.Second,
			JSON:     raw,
		}},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	requireBoundedRetention(t, len(uid), before, svc)
}
