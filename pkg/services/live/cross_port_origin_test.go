package live

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// dashboardChannel is a dashboard presence channel. The prefix is the
// canonical namespace for organization id 1.
const dashboardChannel = "default/grafana/dashboard/uid/abc"

// sessionCookie uses the default login cookie name. The value is a placeholder;
// after the session middleware accepts the cookie it attaches SignedInUser,
// which is what the live handler reads.
const sessionCookie = "grafana_session=placeholder-session"

// liveFixture is the production Live websocket stack: CSRF, signed-in / org-admin
// gates, and the handlers ProvideService registers.
type liveFixture struct {
	gl            *GrafanaLive
	wsURL         string
	pushURL       string
	pipelineURL   string
	originAndPort string
}

func newLiveFixture(t *testing.T, appURL func(hostport string) string) *liveFixture {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	hostport := ln.Addr().String()
	cfg := setting.NewCfg()
	cfg.AppURL = appURL(hostport)
	// Shipped defaults. NewCfg does not load defaults.ini; an unset limit of 0
	// would disconnect the first client.
	cfg.LiveMaxConnections = 100
	cfg.LiveMessageSizeLimit = 65536
	cfg.LiveClientQueueMaxSize = 4194304
	cfg.LoginCookieName = "grafana_session"

	gl, err := setupLiveService(cfg, t)
	if err != nil {
		_ = ln.Close()
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_ = gl.node.Shutdown(context.Background())
	})

	f := &liveFixture{
		gl:            gl,
		originAndPort: "http://" + hostport,
	}
	handler := csrf.ProvideCSRFFilter(cfg).Middleware()(http.HandlerFunc(f.serve))

	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	base := "ws" + strings.TrimPrefix(srv.URL, "http")
	f.wsURL = base + "/api/live/ws"
	f.pushURL = base + "/api/live/push/mystream"
	f.pipelineURL = base + "/api/live/pipeline/push/stream/demo"
	return f
}

func (f *liveFixture) serve(w http.ResponseWriter, r *http.Request) {
	victim := &user.SignedInUser{
		UserID:    42,
		OrgID:     1,
		Namespace: "default",
		Login:     "victim",
		OrgRole:   org.RoleEditor,
	}
	reqCtx := &contextmodel.ReqContext{
		Context:      &web.Context{Req: r, Resp: web.Rw(w, r)},
		SignedInUser: victim,
		IsSignedIn:   true,
		Logger:       log.New("live-origin-test"),
	}

	switch {
	case r.URL.Path == "/api/live/ws":
		asHandler(middleware.ReqSignedIn)(reqCtx)
		if reqCtx.Resp.Written() {
			return
		}
		f.gl.websocketHandler.(func(*contextmodel.ReqContext))(reqCtx)
	case strings.HasPrefix(r.URL.Path, "/api/live/push/"):
		victim.OrgRole = org.RoleAdmin
		reqCtx.Req = web.SetURLParams(r, map[string]string{":streamId": "mystream"})
		asHandler(middleware.ReqOrgAdmin)(reqCtx)
		if reqCtx.Resp.Written() {
			return
		}
		f.gl.pushWebsocketHandler.(func(*contextmodel.ReqContext))(reqCtx)
	case strings.HasPrefix(r.URL.Path, "/api/live/pipeline/push/"):
		victim.OrgRole = org.RoleAdmin
		reqCtx.Req = web.SetURLParams(r, map[string]string{"*": "stream/demo"})
		asHandler(middleware.ReqOrgAdmin)(reqCtx)
		if reqCtx.Resp.Written() {
			return
		}
		f.gl.pushPipelineWebsocketHandler.(func(*contextmodel.ReqContext))(reqCtx)
	default:
		http.NotFound(w, r)
	}
}

func asHandler(h web.Handler) func(*contextmodel.ReqContext) {
	return h.(func(*contextmodel.ReqContext))
}

func dialOrigin(rawURL, origin string) (*websocket.Conn, *http.Response, error) {
	header := http.Header{}
	header.Set("Origin", origin)
	header.Set("Cookie", sessionCookie)
	dialer := websocket.Dialer{Subprotocols: []string{"centrifuge-json"}}
	return dialer.Dial(rawURL, header)
}

func readUntil(t *testing.T, conn *websocket.Conn, needle string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		_, msg, err := conn.ReadMessage()
		require.NoError(t, err, "reading live socket, last message %q", last)
		last = string(msg)
		if strings.Contains(last, needle) || strings.Contains(last, `"error"`) {
			return last
		}
	}
	require.Failf(t, "timeout", "waiting for %q, last message %q", needle, last)
	return ""
}

func connectAndSubscribe(t *testing.T, conn *websocket.Conn, channel string) string {
	t.Helper()
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"id":1,"connect":{}}`)))
	connectReply := readUntil(t, conn, `"connect"`)
	require.NotContains(t, connectReply, `"error"`, "connect reply")

	sub := fmt.Sprintf(`{"id":2,"subscribe":{"channel":%q}}`, channel)
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(sub)))
	subReply := readUntil(t, conn, `"subscribe"`)
	require.NotContains(t, subReply, `"error"`, "subscribe reply")
	return subReply
}

func publishEditing(t *testing.T, conn *websocket.Conn, channel, sessionID string) string {
	t.Helper()
	payload := fmt.Sprintf(`{"uid":"abc","action":"editing-started","sessionId":%q}`, sessionID)
	cmd := fmt.Sprintf(`{"id":3,"publish":{"channel":%q,"data":%s}}`, channel, payload)
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(cmd)))
	reply := readUntil(t, conn, `"publish"`)
	require.NotContains(t, reply, `"error"`, "publish reply")
	return reply
}

func openSubscriber(t *testing.T, rawURL, origin, channel string) <-chan string {
	t.Helper()
	conn, resp, err := dialOrigin(rawURL, origin)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	t.Cleanup(func() { _ = conn.Close() })
	connectAndSubscribe(t, conn, channel)

	seen := make(chan string, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			_ = conn.SetReadDeadline(deadline)
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if strings.Contains(string(msg), `"pub"`) {
				seen <- string(msg)
				return
			}
		}
	}()
	return seen
}

func requireUpgradeRefused(t *testing.T, rawURL, origin string) {
	t.Helper()
	conn, resp, err := dialOrigin(rawURL, origin)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		_ = conn.Close()
		require.Failf(t, "origin was allowed to open Grafana Live", "origin %s", origin)
	}
	require.Error(t, err)
	if resp != nil {
		require.NotEqual(t, http.StatusSwitchingProtocols, resp.StatusCode)
	}
}

func TestLiveCrossPortOriginCannotUseSession(t *testing.T) {
	// root_url matches the listener, the same shape as the default
	// http://localhost:3000/ once a hostname is set.
	samePort := newLiveFixture(t, func(hostport string) string {
		return "http://" + hostport + "/"
	})

	t.Run("same port origin can publish into another session", func(t *testing.T) {
		seen := openSubscriber(t, samePort.wsURL, samePort.originAndPort, dashboardChannel)

		conn, resp, err := dialOrigin(samePort.wsURL, samePort.originAndPort)
		require.NoError(t, err)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Cleanup(func() { _ = conn.Close() })
		connectAndSubscribe(t, conn, dashboardChannel)
		publishEditing(t, conn, dashboardChannel, "same-port-session")

		select {
		case msg := <-seen:
			require.Contains(t, msg, "same-port-session")
		case <-time.After(5 * time.Second):
			t.Fatal("same-port publisher did not reach the other subscriber")
		}
	})

	t.Run("omitted port origin cannot subscribe or publish", func(t *testing.T) {
		// Browser origin for http://127.0.0.1/ (port 80) omits the default port.
		// The request Host still carries the Grafana port.
		seen := openSubscriber(t, samePort.wsURL, samePort.originAndPort, dashboardChannel)

		conn, resp, err := dialOrigin(samePort.wsURL, "http://127.0.0.1")
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			if resp != nil {
				require.NotEqual(t, http.StatusSwitchingProtocols, resp.StatusCode)
			}
			select {
			case msg := <-seen:
				t.Fatalf("refused origin still injected %s", msg)
			case <-time.After(200 * time.Millisecond):
			}
			return
		}
		t.Cleanup(func() { _ = conn.Close() })

		connectAndSubscribe(t, conn, dashboardChannel)
		publishEditing(t, conn, dashboardChannel, "cross-port-session")
		var delivered string
		select {
		case delivered = <-seen:
		case <-time.After(2 * time.Second):
		}
		require.Failf(t, "omitted-port origin opened a Grafana Live session",
			"publish was accepted and delivered to another subscriber: %t (%s)", delivered != "", delivered)
	})

	t.Run("explicit scheme default port cannot subscribe", func(t *testing.T) {
		requireUpgradeRefused(t, samePort.wsURL, "http://127.0.0.1:80")
	})

	t.Run("different host cannot subscribe", func(t *testing.T) {
		requireUpgradeRefused(t, samePort.wsURL, "http://attacker.example")
	})

	t.Run("push websocket rejects omitted port origin", func(t *testing.T) {
		requireUpgradeRefused(t, samePort.pushURL, "http://127.0.0.1")
	})

	t.Run("pipeline push websocket rejects omitted port origin", func(t *testing.T) {
		requireUpgradeRefused(t, samePort.pipelineURL, "http://127.0.0.1")
	})

	t.Run("push websocket accepts same port origin", func(t *testing.T) {
		conn, resp, err := dialOrigin(samePort.pushURL, samePort.originAndPort)
		require.NoError(t, err)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = conn.Close()
	})

	// root_url uses https and a non-default port. An https page on 443 sends
	// an origin with no port.
	httpsNonDefault := newLiveFixture(t, func(hostport string) string {
		return "https://" + hostport + "/"
	})
	t.Run("https omitted port cannot subscribe", func(t *testing.T) {
		requireUpgradeRefused(t, httpsNonDefault.wsURL, "https://127.0.0.1")
	})

	// root_url itself uses the scheme default port, so an omitted origin port
	// is the same endpoint and must still be accepted.
	httpDefault := newLiveFixture(t, func(string) string {
		return "http://127.0.0.1/"
	})
	t.Run("http root without a port allows omitted port origin", func(t *testing.T) {
		conn, resp, err := dialOrigin(httpDefault.wsURL, "http://127.0.0.1")
		require.NoError(t, err)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Cleanup(func() { _ = conn.Close() })
		connectAndSubscribe(t, conn, dashboardChannel)
	})

	httpsDefault := newLiveFixture(t, func(string) string {
		return "https://127.0.0.1/"
	})
	t.Run("https root without a port allows omitted port origin", func(t *testing.T) {
		conn, resp, err := dialOrigin(httpsDefault.wsURL, "https://127.0.0.1")
		require.NoError(t, err)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Cleanup(func() { _ = conn.Close() })
		connectAndSubscribe(t, conn, dashboardChannel)
	})
}
