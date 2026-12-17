package dashboardsnapshots

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	snapshot "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// Hostile snapshot-server bodies used below are one JSON value, so decoding
// has to read the whole value. Four response fields (key, deleteKey, url,
// deleteUrl) or a short delete error message cannot legitimately be this large.
// The two sizes differ enough that an unbounded read grows with the body, while
// any bound that stays under the smaller body does not.
const (
	externalResponsePadSmall = 4 << 20
	externalResponsePadLarge = 16 << 20
)

func TestExternalSnapshotResponsesAreBounded(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		assertSnapshotResponseBounded(t, func(t *testing.T, baseURL string, payload []byte) (int, int64) {
			return postExternalSnapshot(t, baseURL, payload, http.StatusOK)
		})
	})

	t.Run("create follows redirect", func(t *testing.T) {
		assertSnapshotResponseBounded(t, func(t *testing.T, targetBase string, payload []byte) (int, int64) {
			return postExternalSnapshotViaRedirect(t, targetBase, payload)
		})
	})

	t.Run("delete error body", func(t *testing.T) {
		assertSnapshotResponseBounded(t, func(t *testing.T, baseURL string, payload []byte) (int, int64) {
			return getExternalSnapshotDelete(t, baseURL, payload)
		})
	})

	t.Run("delete by key", func(t *testing.T) {
		assertSnapshotResponseBounded(t, func(t *testing.T, baseURL string, payload []byte) (int, int64) {
			return deleteExternalSnapshotWithKey(t, baseURL, payload)
		})
	})
}

func TestExternalSnapshotSmallResponseStillAccepted(t *testing.T) {
	payload := []byte(`{"key":"k","deleteKey":"dk","url":"https://snapshots.example/s","deleteUrl":"https://snapshots.example/api/snapshots-delete/dk"}`)
	status, read := postExternalSnapshot(t, "", payload, http.StatusOK)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, int64(len(payload)), read)

	deletePayload := []byte(`{"message":"Failed to get dashboard snapshot"}`)
	status, read = getExternalSnapshotDelete(t, "", deletePayload)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, int64(len(deletePayload)), read)
}

func assertSnapshotResponseBounded(t *testing.T, invoke func(t *testing.T, baseURL string, payload []byte) (status int, bytesRead int64)) {
	t.Helper()

	small := oversizedSnapshotBody(externalResponsePadSmall)
	large := oversizedSnapshotBody(externalResponsePadLarge)

	statusSmall, readSmall := invoke(t, "", small)
	statusLarge, readLarge := invoke(t, "", large)

	// A client that never reaches the server would also report a short read.
	require.Greater(t, readSmall, int64(64), "snapshot client did not read the smaller response")
	require.Greater(t, readLarge, int64(64), "snapshot client did not read the larger response")

	if statusSmall == http.StatusOK || statusLarge == http.StatusOK {
		t.Errorf("oversized snapshot server response was accepted (small status %d, %d bytes read; large status %d, %d bytes read)",
			statusSmall, readSmall, statusLarge, readLarge)
	}

	growth := readLarge - readSmall
	if growth < 0 {
		growth = -growth
	}
	sizeDelta := int64(len(large) - len(small))
	// Unbounded decoding consumes the extra padding. A size cap stops both
	// reads at the same ceiling, so the bytes read stay nearly flat.
	if growth > sizeDelta/4 {
		t.Errorf("bytes read from the snapshot server grew with the hostile body (%d then %d, body grew by %d)",
			readSmall, readLarge, sizeDelta)
	}
}

func postExternalSnapshot(t *testing.T, baseURL string, payload []byte, status int) (int, int64) {
	t.Helper()
	var got int
	read := serveSnapshotPayload(t, status, payload, func(serverBase string) {
		if baseURL != "" {
			serverBase = baseURL
		}
		got = callCreateExternalSnapshot(t, serverBase)
	})
	return got, read
}

func postExternalSnapshotViaRedirect(t *testing.T, targetBase string, payload []byte) (int, int64) {
	t.Helper()
	var got int
	var redirector *httptest.Server
	read := serveSnapshotPayload(t, http.StatusOK, payload, func(serverBase string) {
		if targetBase != "" {
			serverBase = targetBase
		}
		redirector = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, serverBase+"/api/snapshots", http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirector.Close)
		got = callCreateExternalSnapshot(t, redirector.URL)
	})
	return got, read
}

func getExternalSnapshotDelete(t *testing.T, baseURL string, payload []byte) (int, int64) {
	t.Helper()
	// StatusOK here means Grafana treated the remote result as success.
	grafanaStatus := http.StatusInternalServerError
	read := serveSnapshotPayload(t, http.StatusInternalServerError, payload, func(serverBase string) {
		if baseURL != "" {
			serverBase = baseURL
		}
		err := DeleteExternalDashboardSnapshot(serverBase + "/api/snapshots-delete/abc123")
		if err == nil {
			grafanaStatus = http.StatusOK
		}
	})
	return grafanaStatus, read
}

func deleteExternalSnapshotWithKey(t *testing.T, baseURL string, payload []byte) (int, int64) {
	t.Helper()
	grafanaStatus := http.StatusInternalServerError
	read := serveSnapshotPayload(t, http.StatusInternalServerError, payload, func(serverBase string) {
		if baseURL != "" {
			serverBase = baseURL
		}
		mockService := NewMockService(t)
		mockService.On("GetDashboardSnapshot", mock.Anything, mock.Anything).Return(&DashboardSnapshot{
			External:          true,
			ExternalDeleteURL: serverBase + "/api/snapshots-delete/abc123",
			DeleteKey:         "abc123",
		}, nil).Maybe()
		mockService.On("DeleteDashboardSnapshot", mock.Anything, mock.Anything).Return(nil).Maybe()

		err := DeleteWithKey(context.Background(), "abc123", mockService)
		if err == nil {
			grafanaStatus = http.StatusOK
		}
	})
	return grafanaStatus, read
}

func callCreateExternalSnapshot(t *testing.T, externalURL string) int {
	t.Helper()

	mockService := NewMockService(t)
	testUser := createTestUser()
	dashboard := createTestDashboard(t)
	cmd := CreateDashboardSnapshotCommand{
		DashboardCreateCommand: snapshot.DashboardCreateCommand{
			Dashboard: dashboard,
			Name:      "External snapshot",
			External:  true,
		},
	}
	cfg := snapshot.SnapshotSharingOptions{
		SnapshotsEnabled:    true,
		ExternalEnabled:     true,
		ExternalSnapshotURL: externalURL,
	}
	mockService.On("ValidateDashboardExists", mock.Anything, int64(1), "test-dashboard-uid").Return(nil).Maybe()
	mockService.On("CreateDashboardSnapshot", mock.Anything, mock.Anything).
		Return(&DashboardSnapshot{Key: "k", DeleteKey: "dk"}, nil).Maybe()

	req, err := http.NewRequest(http.MethodPost, "/api/snapshots", nil)
	require.NoError(t, err)
	req = req.WithContext(identity.WithRequester(req.Context(), testUser))
	ctx, recorder := createReqContext(t, req, testUser)

	CreateDashboardSnapshot(ctx, cfg, cmd, mockService)
	return recorder.Code
}

func serveSnapshotPayload(t *testing.T, status int, payload []byte, do func(serverBase string)) int64 {
	t.Helper()

	var written atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wg.Done()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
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

func oversizedSnapshotBody(padding int) []byte {
	// One JSON object so the decoder has to consume the padding before it
	// can finish the value. The fixed fields stay at the front.
	const prefix = `{"key":"k","deleteKey":"dk","url":"https://snapshots.example/s","deleteUrl":"https://snapshots.example/api/snapshots-delete/dk","message":"Failed to get dashboard snapshot","pad":"`
	const suffix = `"}`
	var body bytes.Buffer
	body.Grow(len(prefix) + padding + len(suffix))
	body.WriteString(prefix)
	body.Write(bytes.Repeat([]byte{'a'}, padding))
	body.WriteString(suffix)
	return body.Bytes()
}
