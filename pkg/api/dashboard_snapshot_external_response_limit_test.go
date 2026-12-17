package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db/dbtest"
	"github.com/grafana/grafana/pkg/services/org"
)

// Covers DELETE /api/snapshots/:key, which calls DeleteExternalDashboardSnapshot
// with the stored external delete URL. The body sizes match the service-level
// cases: large enough that a short delete error cannot legitimately need them,
// and far enough apart that an unbounded read grows with the body.
func TestDeleteDashboardSnapshot_ExternalErrorBodyIsBounded(t *testing.T) {
	sqlmock := dbtest.NewFakeDB()
	loggedInUserScenarioWithRole(t,
		"does not ingest an oversized external snapshot delete body when calling DELETE on",
		"DELETE", "/api/snapshots/12345", "/api/snapshots/:key", org.RoleEditor,
		func(sc *scenarioContext) {
			small := snapshotDeleteErrorBody(4 << 20)
			large := snapshotDeleteErrorBody(16 << 20)

			statusSmall, readSmall := deleteSnapshotAgainstPayload(t, sc, small)
			statusLarge, readLarge := deleteSnapshotAgainstPayload(t, sc, large)

			require.Greater(t, readSmall, int64(64), "delete handler did not read the smaller response")
			require.Greater(t, readLarge, int64(64), "delete handler did not read the larger response")

			if statusSmall == http.StatusOK || statusLarge == http.StatusOK {
				t.Errorf("oversized external delete body was accepted (small status %d, %d bytes read; large status %d, %d bytes read)",
					statusSmall, readSmall, statusLarge, readLarge)
			}

			growth := readLarge - readSmall
			if growth < 0 {
				growth = -growth
			}
			sizeDelta := int64(len(large) - len(small))
			if growth > sizeDelta/4 {
				t.Errorf("bytes read from the snapshot server grew with the hostile delete body (%d then %d, body grew by %d)",
					readSmall, readLarge, sizeDelta)
			}
		}, sqlmock)
}

func deleteSnapshotAgainstPayload(t *testing.T, sc *scenarioContext, payload []byte) (int, int64) {
	t.Helper()

	var code int
	read := serveSnapshotDeletePayload(t, payload, func(serverBase string) {
		d := setUpSnapshotTest(t, testUserID, serverBase)
		hs := buildHttpServer(d, true)
		sc.handlerFunc = hs.DeleteDashboardSnapshot
		sc.fakeReqWithParams("DELETE", sc.url, map[string]string{"key": "12345"}).exec()
		code = sc.resp.Code
	})
	return code, read
}

func serveSnapshotDeletePayload(t *testing.T, payload []byte, do func(serverBase string)) int64 {
	t.Helper()

	var written atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wg.Done()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		flusher, _ := w.(http.Flusher)
		var n int64
		const chunk = 32 << 10
		for off := 0; off < len(payload); off += chunk {
			end := off + chunk
			if end > len(payload) {
				end = len(payload)
			}
			nw, err := w.Write(payload[off:end])
			n += int64(nw)
			if flusher != nil {
				flusher.Flush()
			}
			if err != nil {
				break
			}
		}
		written.Store(n)
	}))
	t.Cleanup(func() {
		server.CloseClientConnections()
		server.Close()
	})

	do(server.URL)
	server.CloseClientConnections()
	wg.Wait()
	return written.Load()
}

func snapshotDeleteErrorBody(padding int) []byte {
	const prefix = `{"message":"Failed to get dashboard snapshot","pad":"`
	const suffix = `"}`
	var body bytes.Buffer
	body.Grow(len(prefix) + padding + len(suffix))
	body.WriteString(prefix)
	body.Write(bytes.Repeat([]byte{'a'}, padding))
	body.WriteString(suffix)
	return body.Bytes()
}
