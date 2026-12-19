package notifications

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
)

// TestSendWebhookSyncDoesNotRetainResponseBody exercises NotificationService.SendWebhookSync,
// the synchronous webhook client. A response much larger than a short status prefix must
// not be retained, and the amount retained must not grow with the body the server sends.
func TestSendWebhookSyncDoesNotRetainResponseBody(t *testing.T) {
	const (
		smallBody = 64 << 10
		largeBody = 4 << 20
	)

	for _, status := range []int{http.StatusOK, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			small := sendWebhook(t, status, smallBody)
			large := sendWebhook(t, status, largeBody)

			extraSent := large.sent - small.sent
			require.Greater(t, extraSent, int64(largeBody-smallBody)/2)
			growth := int64(large.alloc) - int64(small.alloc)
			require.Less(t, growth, extraSent/2, "SendWebhookSync retained a response that grew with the remote body (small=%d large=%d)", small.alloc, large.alloc)
		})
	}
}

type webhookSendResult struct {
	sent  int64
	alloc uint64
	err   error
}

func sendWebhook(t *testing.T, status int, bodySize int64) webhookSendResult {
	t.Helper()

	var sent int64
	chunk := make([]byte, 32<<10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(bodySize, 10))
		w.WriteHeader(status)
		var wrote int64
		for wrote < bodySize {
			n := chunk
			if remain := bodySize - wrote; remain < int64(len(n)) {
				n = n[:remain]
			}
			nw, err := w.Write(n)
			wrote += int64(nw)
			sent = wrote
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)

	ns := &NotificationService{log: log.NewNopLogger()}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	err := ns.SendWebhookSync(ctx, &SendWebhookSync{
		Url:        server.URL,
		HttpMethod: http.MethodPost,
		Body:       `{"alert":"test"}`,
	})
	runtime.KeepAlive(err)
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	t.Logf("status=%d body=%d sent=%d alloc=%d err=%v", status, bodySize, sent, after.TotalAlloc-before.TotalAlloc, err)
	return webhookSendResult{sent: sent, alloc: after.TotalAlloc - before.TotalAlloc, err: err}
}
