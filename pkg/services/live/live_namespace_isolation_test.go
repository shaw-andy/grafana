package live

import (
	"context"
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
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/authn"
	authsync "github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live/convert"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

type nsTestDashboards struct {
	allow map[int64]map[string]bool
}

func (d nsTestDashboards) HasDashboardAccess(_ context.Context, u identity.Requester, _ string, namespace string, name string) (bool, error) {
	info, err := claims.ParseNamespace(namespace)
	if err != nil {
		return false, err
	}
	return info.OrgID == u.GetOrgID() && d.allow[info.OrgID][name], nil
}

type nsTestTransport struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (t *nsTestTransport) Name() string                      { return "test" }
func (t *nsTestTransport) AcceptProtocol() string            { return "" }
func (t *nsTestTransport) Protocol() centrifuge.ProtocolType { return centrifuge.ProtocolTypeJSON }
func (t *nsTestTransport) ProtocolVersion() centrifuge.ProtocolVersion {
	return centrifuge.ProtocolVersion2
}
func (t *nsTestTransport) Emulation() bool           { return false }
func (t *nsTestTransport) Unidirectional() bool      { return false }
func (t *nsTestTransport) DisabledPushFlags() uint64 { return 0 }
func (t *nsTestTransport) PingPongConfig() centrifuge.PingPongConfig {
	return centrifuge.PingPongConfig{}
}
func (t *nsTestTransport) Write(data []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf.Write(data)
	return nil
}
func (t *nsTestTransport) WriteMany(chunks ...[]byte) error {
	for _, c := range chunks {
		_ = t.Write(c)
	}
	return nil
}
func (t *nsTestTransport) Close(centrifuge.Disconnect) error { return nil }
func (t *nsTestTransport) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.buf.String()
}

func TestLiveNamespaceIsolatesOrgsSharingStackNamespace(t *testing.T) {
	const (
		metric  = "nsisolationprobe"
		dashUID = "shared-dash"
		session = "editing-session-org-2"
	)

	cfg, err := setting.NewCfgFromBytes([]byte("app_mode = development\n\n[server]\nroot_url = http://localhost:3000/\n\n[live]\nmax_connections = 100\n\n[environment]\nstack_id = 4242\n"))
	require.NoError(t, err)

	access := nsTestDashboards{allow: map[int64]map[string]bool{
		1: {dashUID: true}, 2: {dashUID: true}, 3: {dashUID: true},
	}}
	g, err := ProvideService(cfg, routing.NewRouteRegister(), nil, nil, nil, nil,
		&usagestats.UsageStatsMock{T: t}, featuremgmt.WithFeatures(), access, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = g.node.Shutdown(context.Background()) })

	nsSync := authsync.ProvideNamespaceSync(cfg)
	newUser := func(userID, orgID int64, role org.RoleType) *user.SignedInUser {
		ident := &authn.Identity{
			ID: strconv.FormatInt(userID, 10), UID: "uid-" + strconv.FormatInt(userID, 10),
			Type: claims.TypeUser, OrgID: orgID, OrgRoles: map[int64]org.RoleType{orgID: role},
		}
		require.NoError(t, nsSync.SyncNamespace(context.Background(), ident, nil))
		return ident.SignedInUser()
	}
	stackEditor := newUser(1, 1, org.RoleEditor)
	editor := newUser(11, 2, org.RoleEditor)
	sameOrg := newUser(12, 2, org.RoleViewer)
	otherOrg := newUser(21, 3, org.RoleViewer)

	require.Equal(t, "stacks-4242", editor.GetNamespace())
	require.Equal(t, "stacks-4242", otherOrg.GetNamespace())
	require.Equal(t, "stacks-4242", orgchannel.LiveNamespaceFor(stackEditor))
	require.Equal(t, "org-2", orgchannel.LiveNamespaceFor(editor))
	require.Equal(t, "org-3", orgchannel.LiveNamespaceFor(otherOrg))

	dial := func(u *user.SignedInUser) (*centrifuge.Client, *nsTestTransport) {
		tr := &nsTestTransport{}
		id, err := u.GetInternalID()
		require.NoError(t, err)
		ctx := centrifuge.SetCredentials(context.Background(), &centrifuge.Credentials{UserID: strconv.FormatInt(id, 10)})
		ctx = identity.WithRequester(ctx, u)
		c, _, err := centrifuge.NewClient(ctx, g.node, tr)
		require.NoError(t, err)
		require.True(t, c.HandleCommand(&protocol.Command{Id: 1, Connect: &protocol.ConnectRequest{}}, 1))
		t.Cleanup(func() { c.Disconnect() })
		return c, tr
	}
	subscribe := func(c *centrifuge.Client, id uint32, channel string) {
		require.True(t, c.HandleCommand(&protocol.Command{Id: id, Subscribe: &protocol.SubscribeRequest{Channel: channel}}, len(channel)))
	}
	list := func(u *user.SignedInUser) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/live/list", nil)
		c := &contextmodel.ReqContext{Context: &web.Context{Req: req, Resp: web.NewResponseWriter(http.MethodGet, rec)}, SignedInUser: u, IsSignedIn: true, Logger: log.New("test")}
		g.HandleListHTTP(c).WriteTo(c)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	t.Run("managed stream", func(t *testing.T) {
		frames, err := convert.NewConverter().Convert([]byte(metric+" value=1"), "labels_column")
		require.NoError(t, err)
		stream, err := g.ManagedStreamRunner.GetOrCreateStream(orgchannel.LiveNamespaceFor(editor), livedto.ScopeStream, "probe")
		require.NoError(t, err)
		for _, f := range frames {
			require.NoError(t, stream.Push(context.Background(), f.Key(), f.Frame()))
		}

		require.Contains(t, list(sameOrg), metric)
		require.NotContains(t, list(otherOrg), metric)
		require.NotContains(t, list(stackEditor), metric)

		path := "stream/probe/" + metric
		sameClient, sameTr := dial(sameOrg)
		subscribe(sameClient, 2, orgchannel.LiveNamespaceFor(sameOrg)+"/"+path)
		require.Eventually(t, func() bool { return strings.Contains(sameTr.text(), metric) }, 3*time.Second, 10*time.Millisecond)

		for i, prefix := range []string{"stacks-4242", "org-2", "2", "org-3"} {
			otherClient, otherTr := dial(otherOrg)
			channel := prefix + "/" + path
			subscribe(otherClient, uint32(10+i), channel)
			if prefix != "org-3" {
				require.False(t, otherClient.IsSubscribed(channel), channel)
			}
			require.NotContains(t, otherTr.text(), metric, channel)
		}
	})

	t.Run("dashboard presence", func(t *testing.T) {
		path := "grafana/dashboard/uid/" + dashUID
		editorClient, _ := dial(editor)
		sameClient, sameTr := dial(sameOrg)
		otherClient, otherTr := dial(otherOrg)
		stackClient, stackTr := dial(stackEditor)

		sameChannel := orgchannel.LiveNamespaceFor(sameOrg) + "/" + path
		subscribe(sameClient, 2, sameChannel)
		subscribe(otherClient, 2, orgchannel.LiveNamespaceFor(otherOrg)+"/"+path)
		subscribe(otherClient, 3, "stacks-4242/"+path)
		subscribe(otherClient, 4, "org-2/"+path)
		subscribe(stackClient, 2, "stacks-4242/"+path)
		require.Eventually(t, func() bool { return sameClient.IsSubscribed(sameChannel) }, 3*time.Second, 10*time.Millisecond)
		require.True(t, stackClient.IsSubscribed("stacks-4242/"+path))
		require.False(t, otherClient.IsSubscribed("stacks-4242/"+path))
		require.False(t, otherClient.IsSubscribed("org-2/"+path))

		payload := []byte(`{"uid":"` + dashUID + `","action":"editing-started","sessionId":"` + session + `"}`)
		require.True(t, editorClient.HandleCommand(&protocol.Command{Id: 3, Publish: &protocol.PublishRequest{Channel: sameChannel, Data: payload}}, len(payload)))
		require.True(t, editorClient.HandleCommand(&protocol.Command{Id: 4, Publish: &protocol.PublishRequest{Channel: "stacks-4242/" + path, Data: payload}}, len(payload)))

		require.Eventually(t, func() bool { return strings.Contains(sameTr.text(), session) }, 3*time.Second, 10*time.Millisecond)
		require.NotContains(t, otherTr.text(), session)
		require.NotContains(t, stackTr.text(), session)
		require.NotContains(t, otherTr.text(), `"user":"11"`)
		require.NotContains(t, otherTr.text(), `"user":"12"`)

		presence, err := g.node.Presence("stacks-4242/" + path)
		require.NoError(t, err)
		for _, info := range presence.Presence {
			require.Equal(t, "1", info.UserID)
		}
	})
}
