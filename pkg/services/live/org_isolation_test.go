package live

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/centrifugal/centrifuge"
	"github.com/centrifugal/protocol"
	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	livedto "github.com/grafana/grafana-plugin-sdk-go/live"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/authn"
	authsync "github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live/convert"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	liveMetricName    = "crossorgprobe"
	liveStreamID      = "probe"
	liveMetricChannel = "stream/" + liveStreamID + "/" + liveMetricName
	liveDashUID       = "shared-dash"
	liveDashChannel   = "grafana/dashboard/uid/" + liveDashUID
	liveEditSession   = "editing-session-org-a-only"
)

// orgDashboards mirrors DashboardServiceImpl.HasDashboardAccess: the namespace
// argument is parsed, the dashboard is resolved in that organization, and the
// caller must hold the verb for a dashboard in their own organization.
type orgDashboards struct {
	// orgID -> dashboard uid -> verbs
	allow map[int64]map[string]map[string]struct{}
}

func (d orgDashboards) HasDashboardAccess(_ context.Context, user identity.Requester, verb string, namespace string, name string) (bool, error) {
	info, err := claims.ParseNamespace(namespace)
	if err != nil {
		return false, err
	}
	verbs := d.allow[info.OrgID][name]
	if _, ok := verbs[verb]; !ok {
		return false, nil
	}
	if info.OrgID != user.GetOrgID() {
		return false, nil
	}
	return true, nil
}

func TestLiveOrganizationsStayIsolated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stackID string
	}{
		{name: "without stack id", stackID: ""},
		{name: "with stack id", stackID: "4242"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := liveConfig(t, tc.stackID)
			access := orgDashboards{allow: map[int64]map[string]map[string]struct{}{
				2: {liveDashUID: verbSet(utils.VerbGet, utils.VerbUpdate)},
				3: {liveDashUID: verbSet(utils.VerbGet, utils.VerbUpdate)},
			}}
			g, err := ProvideService(cfg, routing.NewRouteRegister(), nil, nil, nil, nil,
				&usagestats.UsageStatsMock{T: t}, featuremgmt.WithFeatures(), access, nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = g.node.Shutdown(context.Background()) })

			mapper := request.GetNamespaceMapper(cfg)
			nsSync := authsync.ProvideNamespaceSync(cfg)
			editor := signedInUser(t, nsSync, 11, 2, org.RoleEditor)
			sameOrgViewer := signedInUser(t, nsSync, 12, 2, org.RoleViewer)
			otherOrgViewer := signedInUser(t, nsSync, 21, 3, org.RoleViewer)

			t.Run("managed stream", func(t *testing.T) {
				assertManagedStreamIsolated(t, g, mapper, editor, sameOrgViewer, otherOrgViewer)
			})
			t.Run("dashboard presence", func(t *testing.T) {
				assertDashboardPresenceIsolated(t, g, mapper, editor, sameOrgViewer, otherOrgViewer)
			})
		})
	}
}

func assertManagedStreamIsolated(t *testing.T, g *GrafanaLive, mapper request.NamespaceMapper, editor, sameOrgViewer, otherOrgViewer *user.SignedInUser) {
	t.Helper()

	// Same steps as pushhttp.Gateway.Handle: namespace from the signed-in user,
	// default labels_column conversion, then Stream.Push into that namespace.
	frames, err := convert.NewConverter().Convert([]byte(liveMetricName+" value=424242"), "labels_column")
	require.NoError(t, err)
	require.NotEmpty(t, frames)
	stream, err := g.ManagedStreamRunner.GetOrCreateStream(editor.GetNamespace(), livedto.ScopeStream, liveStreamID)
	require.NoError(t, err)
	for _, frame := range frames {
		require.NoError(t, stream.Push(context.Background(), frame.Key(), frame.Frame()))
	}

	require.Contains(t, listChannels(t, g, sameOrgViewer), liveMetricName)
	require.NotContains(t, listChannels(t, g, otherOrgViewer), liveMetricName)

	sameChannel := mapper(sameOrgViewer.GetOrgID()) + "/" + liveMetricChannel
	otherChannel := mapper(otherOrgViewer.GetOrgID()) + "/" + liveMetricChannel

	sameClient, sameTransport, sameClose := dialLive(t, g, sameOrgViewer)
	defer sameClose()
	otherClient, otherTransport, otherClose := dialLive(t, g, otherOrgViewer)
	defer otherClose()

	subscribeLive(t, sameClient, sameChannel)
	subscribeLive(t, otherClient, otherChannel)

	require.Eventually(t, func() bool {
		return strings.Contains(sameTransport.text(), liveMetricName)
	}, 3*time.Second, 10*time.Millisecond)
	require.NotContains(t, otherTransport.text(), liveMetricName)
}

func assertDashboardPresenceIsolated(t *testing.T, g *GrafanaLive, mapper request.NamespaceMapper, editor, sameOrgViewer, otherOrgViewer *user.SignedInUser) {
	t.Helper()

	sameChannel := mapper(sameOrgViewer.GetOrgID()) + "/" + liveDashChannel
	otherChannel := mapper(otherOrgViewer.GetOrgID()) + "/" + liveDashChannel

	editorClient, _, editorClose := dialLive(t, g, editor)
	defer editorClose()
	sameClient, sameTransport, sameClose := dialLive(t, g, sameOrgViewer)
	defer sameClose()
	otherClient, otherTransport, otherClose := dialLive(t, g, otherOrgViewer)
	defer otherClose()

	subscribeLive(t, sameClient, sameChannel)
	subscribeLive(t, otherClient, otherChannel)
	require.Eventually(t, func() bool {
		return sameClient.IsSubscribed(sameChannel)
	}, 3*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		return otherClient.IsSubscribed(otherChannel) || strings.Contains(otherTransport.text(), `"error"`)
	}, 3*time.Second, 10*time.Millisecond)

	payload := []byte(`{"uid":"` + liveDashUID + `","action":"editing-started","sessionId":"` + liveEditSession + `"}`)
	require.True(t, editorClient.HandleCommand(&protocol.Command{
		Id:      3,
		Publish: &protocol.PublishRequest{Channel: sameChannel, Data: payload},
	}, len(payload)))

	require.Eventually(t, func() bool {
		return strings.Contains(sameTransport.text(), liveEditSession)
	}, 3*time.Second, 10*time.Millisecond)
	require.NotContains(t, otherTransport.text(), liveEditSession)

	if otherClient.IsSubscribed(otherChannel) {
		presence, err := g.node.Presence(otherChannel)
		require.NoError(t, err)
		editorID, err := editor.GetInternalID()
		require.NoError(t, err)
		for _, info := range presence.Presence {
			require.NotEqual(t, strconv.FormatInt(editorID, 10), info.UserID)
		}
	}
}

func liveConfig(t *testing.T, stackID string) *setting.Cfg {
	t.Helper()
	body := "app_mode = development\n\n[server]\nroot_url = http://localhost:3000/\n\n[live]\nmax_connections = 100\n"
	if stackID != "" {
		body += "\n[environment]\nstack_id = " + stackID + "\n"
	}
	cfg, err := setting.NewCfgFromBytes([]byte(body))
	require.NoError(t, err)
	require.Equal(t, stackID, cfg.StackID)
	require.Equal(t, 100, cfg.LiveMaxConnections)
	return cfg
}

func signedInUser(t *testing.T, nsSync *authsync.NamespaceSync, userID, orgID int64, role org.RoleType) *user.SignedInUser {
	t.Helper()
	ident := &authn.Identity{
		ID:       strconv.FormatInt(userID, 10),
		UID:      "uid-" + strconv.FormatInt(userID, 10),
		Type:     claims.TypeUser,
		OrgID:    orgID,
		OrgRoles: map[int64]org.RoleType{orgID: role},
		Login:    "user-" + strconv.FormatInt(userID, 10),
	}
	require.NoError(t, nsSync.SyncNamespace(context.Background(), ident, nil))
	signedIn := ident.SignedInUser()
	require.NotEmpty(t, signedIn.GetNamespace())
	return signedIn
}

func verbSet(verbs ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(verbs))
	for _, verb := range verbs {
		out[verb] = struct{}{}
	}
	return out
}

func liveHTTPContext(t *testing.T, method, target string, body io.Reader, signedIn *user.SignedInUser, params map[string]string) (*contextmodel.ReqContext, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if params != nil {
		req = web.SetURLParams(req, params)
	}
	rec := httptest.NewRecorder()
	return &contextmodel.ReqContext{
		Context:      &web.Context{Req: req, Resp: web.NewResponseWriter(method, rec)},
		SignedInUser: signedIn,
		IsSignedIn:   true,
		Logger:       log.New("live-test"),
	}, rec
}

func listChannels(t *testing.T, g *GrafanaLive, signedIn *user.SignedInUser) string {
	t.Helper()
	reqCtx, rec := liveHTTPContext(t, http.MethodGet, "/api/live/list", nil, signedIn, nil)
	g.HandleListHTTP(reqCtx).WriteTo(reqCtx)
	require.Equal(t, http.StatusOK, rec.Code)
	return rec.Body.String()
}

type captureTransport struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (t *captureTransport) Name() string                      { return "test" }
func (t *captureTransport) AcceptProtocol() string            { return "" }
func (t *captureTransport) Protocol() centrifuge.ProtocolType { return centrifuge.ProtocolTypeJSON }
func (t *captureTransport) ProtocolVersion() centrifuge.ProtocolVersion {
	return centrifuge.ProtocolVersion2
}
func (t *captureTransport) Emulation() bool           { return false }
func (t *captureTransport) Unidirectional() bool      { return false }
func (t *captureTransport) DisabledPushFlags() uint64 { return 0 }
func (t *captureTransport) PingPongConfig() centrifuge.PingPongConfig {
	return centrifuge.PingPongConfig{}
}
func (t *captureTransport) Write(data []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf.Write(data)
	return nil
}
func (t *captureTransport) WriteMany(chunks ...[]byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, chunk := range chunks {
		t.buf.Write(chunk)
	}
	return nil
}
func (t *captureTransport) Close(centrifuge.Disconnect) error { return nil }
func (t *captureTransport) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.String()
}

func dialLive(t *testing.T, g *GrafanaLive, signedIn *user.SignedInUser) (*centrifuge.Client, *captureTransport, func()) {
	t.Helper()
	client, transport := dialClient(t, g, signedIn, nil)
	return client, transport, func() { client.Disconnect() }
}

func dialClient(t *testing.T, g *GrafanaLive, signedIn *user.SignedInUser, transport *captureTransport) (*centrifuge.Client, *captureTransport) {
	t.Helper()
	if transport == nil {
		transport = &captureTransport{}
	}
	userID, err := signedIn.GetInternalID()
	require.NoError(t, err)
	ctx := centrifuge.SetCredentials(context.Background(), &centrifuge.Credentials{
		UserID: strconv.FormatInt(userID, 10),
	})
	ctx = identity.WithRequester(ctx, signedIn)
	client, _, err := centrifuge.NewClient(ctx, g.node, transport)
	require.NoError(t, err)
	require.True(t, client.HandleCommand(&protocol.Command{Id: 1, Connect: &protocol.ConnectRequest{}}, 1))
	return client, transport
}

func subscribeLive(t *testing.T, client *centrifuge.Client, channel string) {
	t.Helper()
	require.True(t, client.HandleCommand(&protocol.Command{
		Id:        2,
		Subscribe: &protocol.SubscribeRequest{Channel: channel},
	}, len(channel)))
}
