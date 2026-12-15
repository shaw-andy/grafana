package live

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

const (
	liveNamespace = "default"
	liveOrgID     = int64(1)
)

// TestIntegrationLiveSessionRevocation checks that a Grafana Live connection
// opened with a valid session stops receiving and publishing organization data
// once that session is logged out or revoked. HTTP requests with the same
// cookie are the control: they must already fail before the socket is checked.
func TestIntegrationLiveSessionRevocation(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	env := newLiveSessionEnv(t)

	t.Run("logout", func(t *testing.T) {
		sess := env.newSession(t, 1101)
		conn := env.dialLive(t, sess)
		defer conn.Close()

		dashboard := dashboardChannel("dash-logout")
		requireLiveCommandOK(t, conn, 1, map[string]any{"connect": map[string]any{}})
		requireLiveCommandOK(t, conn, 2, map[string]any{
			"subscribe": map[string]any{"channel": dashboard},
		})
		require.Equal(t, http.StatusOK, env.probe(t, sess))

		env.logout(t, sess)

		require.Equal(t, http.StatusUnauthorized, env.probe(t, sess))
		requireLiveCommandRefused(t, conn, 3, map[string]any{
			"subscribe": map[string]any{"channel": streamChannel("metrics", "cpu")},
		})
		requireLiveCommandRefused(t, conn, 4, map[string]any{
			"publish": map[string]any{
				"channel": dashboard,
				"data": map[string]any{
					"uid":    "dash-logout",
					"action": "editing-started",
				},
			},
		})
		requireNoLiveDelivery(t, conn, env.live, dashboard, "org-data-after-logout")
	})

	t.Run("administrator revokes every session for the user", func(t *testing.T) {
		sess := env.newSession(t, 1102)
		conn := env.dialLive(t, sess)
		defer conn.Close()

		dashboard := dashboardChannel("dash-revoke")
		requireLiveCommandOK(t, conn, 1, map[string]any{"connect": map[string]any{}})
		requireLiveCommandOK(t, conn, 2, map[string]any{
			"subscribe": map[string]any{"channel": dashboard},
		})
		require.Equal(t, http.StatusOK, env.probe(t, sess))

		require.NoError(t, env.tokens.RevokeAllUserTokens(context.Background(), sess.userID))

		require.Equal(t, http.StatusUnauthorized, env.probe(t, sess))
		requireLiveCommandRefused(t, conn, 3, map[string]any{
			"subscribe": map[string]any{"channel": streamChannel("metrics", "mem")},
		})
		requireLiveCommandRefused(t, conn, 4, map[string]any{
			"publish": map[string]any{
				"channel": dashboard,
				"data": map[string]any{
					"uid":    "dash-revoke",
					"action": "editing-started",
				},
			},
		})
		requireNoLiveDelivery(t, conn, env.live, dashboard, "org-data-after-revoke")
	})

	t.Run("push websocket", func(t *testing.T) {
		publisher := env.newSession(t, 1103)
		reader := env.newSession(t, 1104)
		pushConn := env.dialPush(t, publisher, "telem")
		defer pushConn.Close()
		readConn := env.dialLive(t, reader)
		defer readConn.Close()

		channel := streamChannel("telem", "cpu")
		requireLiveCommandOK(t, readConn, 1, map[string]any{"connect": map[string]any{}})
		require.NoError(t, pushConn.WriteMessage(websocket.TextMessage, []byte("cpu,phase=whilevalid value=1 1616403089000000000\n")))
		sub := requireLiveCommandOK(t, readConn, 2, map[string]any{
			"subscribe": map[string]any{"channel": channel},
		})
		require.Contains(t, string(sub), "whilevalid")

		require.NoError(t, env.tokens.RevokeToken(context.Background(), publisher.token, false))
		require.Equal(t, http.StatusUnauthorized, env.probe(t, publisher))
		require.Equal(t, http.StatusOK, env.probe(t, reader))

		_ = pushConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = pushConn.WriteMessage(websocket.TextMessage, []byte("cpu,phase=revokedpush value=1 1616403090000000000\n"))

		requireNoLiveDelivery(t, readConn, nil, "", "revokedpush")
		again := requireLiveCommandOK(t, readConn, 3, map[string]any{
			"subscribe": map[string]any{"channel": channel},
		})
		require.NotContains(t, string(again), "revokedpush")
	})
}

type liveSessionEnv struct {
	t      *testing.T
	cfg    *setting.Cfg
	tokens *authimpl.UserAuthTokenService
	authn  *authnimpl.Service
	live   *GrafanaLive
	server *httptest.Server
}

type liveSession struct {
	userID int64
	token  *auth.UserToken
}

func newLiveSessionEnv(t *testing.T) *liveSessionEnv {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	cfg.LoginCookieName = "grafana_session"
	cfg.LoginMaxLifetime = 24 * time.Hour
	cfg.LoginMaxInactiveLifetime = 7 * 24 * time.Hour
	cfg.TokenRotationIntervalMinutes = 10
	cfg.SecretKey = "test-secret-key"
	cfg.LiveMaxConnections = 100
	cfg.LiveMessageSizeLimit = 8 * 1024 * 1024
	cfg.LiveClientQueueMaxSize = 4 * 1024 * 1024

	sqlStore := db.InitTestDB(t)
	tracer := tracing.InitializeTracerForTest()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	sqlProvider := legacysql.NewDatabaseProvider(sqlStore)
	tokenService, err := authimpl.ProvideUserAuthTokenService(
		context.Background(),
		sqlProvider,
		serverlock.ProvideService(sqlProvider, tracer),
		quotatest.New(false, nil),
		fakes.NewFakeSecretsService(),
		cfgProvider,
		tracer,
		featuremgmt.WithFeatures(),
	)
	require.NoError(t, err)

	authInfo := &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound}
	authenticator := authnimpl.ProvideService(
		cfg, tracer, tokenService, &usagestats.UsageStatsMock{T: t},
		prometheus.NewRegistry(), authInfo,
	)
	authenticator.RegisterClient(clients.ProvideSession(cfgProvider, tokenService, authInfo, tracer))
	authenticator.RegisterPostAuthHook(func(_ context.Context, ident *authn.Identity, _ *authn.Request) error {
		ident.OrgID = liveOrgID
		ident.Namespace = liveNamespace
		ident.OrgRoles = map[int64]org.RoleType{liveOrgID: org.RoleAdmin}
		ident.Login = "live-user"
		return nil
	}, 0)

	routeRegister := routing.NewRouteRegister(middleware.ProvideRouteOperationName)
	grafanaLive, err := ProvideService(
		cfg, routeRegister, nil, nil, nil, nil,
		&usagestats.UsageStatsMock{T: t},
		featuremgmt.WithFeatures(),
		&dashboards.FakeDashboardService{},
		nil,
	)
	require.NoError(t, err)

	routeRegister.Get("/api/whoami", middleware.ReqSignedIn, func(c *contextmodel.ReqContext) {
		c.JSON(http.StatusOK, map[string]bool{"ok": true})
	})

	m := web.New()
	m.Use(contexthandler.ProvideService(cfg, authenticator, featuremgmt.WithFeatures()).Middleware)
	routeRegister.Register(m)

	server := httptest.NewServer(m)
	t.Cleanup(server.Close)

	return &liveSessionEnv{
		t:      t,
		cfg:    cfg,
		tokens: tokenService,
		authn:  authenticator,
		live:   grafanaLive,
		server: server,
	}
}

func (e *liveSessionEnv) newSession(t *testing.T, userID int64) liveSession {
	t.Helper()
	token, err := e.tokens.CreateToken(context.Background(), &auth.CreateTokenCommand{
		User:      &user.User{ID: userID},
		ClientIP:  net.ParseIP("192.0.2.10"),
		UserAgent: "live-session-revocation-test",
	})
	require.NoError(t, err)
	require.NotNil(t, token)
	return liveSession{userID: userID, token: token}
}

func (e *liveSessionEnv) logout(t *testing.T, sess liveSession) {
	t.Helper()
	_, err := e.authn.Logout(context.Background(), &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    sess.userID,
		OrgID:     liveOrgID,
		Namespace: liveNamespace,
	}, sess.token)
	require.NoError(t, err)
}

func (e *liveSessionEnv) probe(t *testing.T, sess liveSession) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.server.URL+"/api/whoami", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: e.cfg.LoginCookieName, Value: sess.token.UnhashedToken})
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (e *liveSessionEnv) dialLive(t *testing.T, sess liveSession) *websocket.Conn {
	t.Helper()
	return e.dial(t, sess, "/api/live/ws")
}

func (e *liveSessionEnv) dialPush(t *testing.T, sess liveSession, streamID string) *websocket.Conn {
	t.Helper()
	return e.dial(t, sess, "/api/live/push/"+streamID+"?gf_live_frame_format=labels_column")
}

func (e *liveSessionEnv) dial(t *testing.T, sess liveSession, path string) *websocket.Conn {
	t.Helper()
	header := http.Header{}
	header.Add("Cookie", e.cfg.LoginCookieName+"="+sess.token.UnhashedToken)
	wsURL := "ws" + strings.TrimPrefix(e.server.URL, "http") + path
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, header)
	if resp != nil {
		defer resp.Body.Close()
	}
	require.NoError(t, err)
	return conn
}

func dashboardChannel(uid string) string {
	return orgchannel.PrependK8sNamespace(liveNamespace, "grafana/dashboard/uid/"+uid)
}

func streamChannel(streamID, path string) string {
	return orgchannel.PrependK8sNamespace(liveNamespace, "stream/"+streamID+"/"+path)
}

type liveCommandReply struct {
	ID        uint32          `json:"id"`
	Error     *liveReplyError `json:"error"`
	Connect   json.RawMessage `json:"connect"`
	Subscribe json.RawMessage `json:"subscribe"`
	Publish   json.RawMessage `json:"publish"`
	raw       []byte
}

type liveReplyError struct {
	Code    uint32 `json:"code"`
	Message string `json:"message"`
}

func requireLiveCommandOK(t *testing.T, conn *websocket.Conn, id uint32, command map[string]any) []byte {
	t.Helper()
	reply, open := roundTripLive(t, conn, id, command)
	require.True(t, open, "connection closed while the session was still valid")
	require.Nil(t, reply.Error, "live command failed while the session was still valid: %+v", reply.Error)
	return reply.raw
}

func requireLiveCommandRefused(t *testing.T, conn *websocket.Conn, id uint32, command map[string]any) {
	t.Helper()
	reply, open := roundTripLive(t, conn, id, command)
	if !open {
		return
	}
	require.NotNil(t, reply.Error, "live command was accepted after the session ended")
}

func requireNoLiveDelivery(t *testing.T, conn *websocket.Conn, gl *GrafanaLive, channel, marker string) {
	t.Helper()
	if gl != nil {
		require.NoError(t, gl.Publish(liveNamespace, strings.TrimPrefix(channel, liveNamespace+"/"), []byte(marker)))
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		require.NotContains(t, string(data), marker)
	}
}

func roundTripLive(t *testing.T, conn *websocket.Conn, id uint32, command map[string]any) (liveCommandReply, bool) {
	t.Helper()
	command["id"] = id
	payload, err := json.Marshal(command)
	require.NoError(t, err)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, payload); err != nil {
		return liveCommandReply{}, false
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = conn.SetReadDeadline(deadline)
		_, data, err := conn.ReadMessage()
		if err != nil {
			return liveCommandReply{}, false
		}
		for _, frame := range bytesSplit(data) {
			var reply liveCommandReply
			if err := json.Unmarshal(frame, &reply); err != nil || reply.ID != id {
				continue
			}
			reply.raw = frame
			return reply, true
		}
		if time.Now().After(deadline) {
			return liveCommandReply{}, false
		}
	}
}

func bytesSplit(data []byte) [][]byte {
	parts := strings.Split(string(data), "\n")
	out := make([][]byte, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "{}" {
			continue
		}
		out = append(out, []byte(part))
	}
	return out
}
