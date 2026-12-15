package pushws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/live/livecontext"
	"github.com/grafana/grafana/pkg/services/live/managedstream"
)

type recordingPublisher struct {
	mu   sync.Mutex
	data []string
}

func (p *recordingPublisher) publish(_ string, _ string, data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.data = append(p.data, string(data))
	return nil
}

func (p *recordingPublisher) PublishLocal(channel string, data []byte) error {
	return p.publish("", channel, data)
}

func (p *recordingPublisher) contains(marker string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.data {
		if strings.Contains(d, marker) {
			return true
		}
	}
	return false
}

func TestHandlerStopsAcceptingFramesWhenSessionEnds(t *testing.T) {
	publisher := &recordingPublisher{}
	runner := managedstream.NewRunner(publisher.publish, publisher, managedstream.NewMemoryFrameCache())
	handler := NewHandler(runner, Config{})

	var sessionValid atomic.Bool
	sessionValid.Store(true)
	check := authn.SessionCheck(func(context.Context) error {
		if sessionValid.Load() {
			return nil
		}
		return authn.ErrSessionNotValid
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := identity.WithRequester(r.Context(), &identity.StaticRequester{Namespace: "default", OrgID: 1})
		ctx = livecontext.SetContextStreamID(ctx, "telem")
		ctx = authn.WithSessionCheck(ctx, check)
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(server.Close)

	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"?gf_live_frame_format=labels_column", nil)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	defer func() { _ = conn.Close() }()

	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte("cpu,phase=whilevalid value=1 1616403089000000000\n")))
	require.Eventually(t, func() bool { return publisher.contains("whilevalid") }, 2*time.Second, 10*time.Millisecond)

	sessionValid.Store(false)
	_ = conn.WriteMessage(websocket.TextMessage, []byte("cpu,phase=revoked value=1 1616403090000000000\n"))

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err = conn.ReadMessage()
	require.Error(t, err)
	var closeErr *websocket.CloseError
	require.ErrorAs(t, err, &closeErr, "the server should close the connection once the session ends")
	require.False(t, publisher.contains("revoked"))
}

func TestSessionStillValid(t *testing.T) {
	require.True(t, sessionStillValid(context.Background()), "connections not opened with a session are not checked")

	valid := authn.WithSessionCheck(context.Background(), func(context.Context) error { return nil })
	require.True(t, sessionStillValid(valid))

	revoked := authn.WithSessionCheck(context.Background(), func(context.Context) error { return authn.ErrSessionNotValid })
	require.False(t, sessionStillValid(revoked))
}
