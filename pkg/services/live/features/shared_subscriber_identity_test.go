package features

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/centrifugal/centrifuge"
	"github.com/centrifugal/protocol"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/handlertest"
	sdkLive "github.com/grafana/grafana-plugin-sdk-go/live"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/live/liveplugin"
	"github.com/grafana/grafana/pkg/services/live/model"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/live/runstream"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/adapters"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util/proxyutil"
)

// placeholderIdentityA and placeholderIdentityB stand in for the signed identity
// tokens Grafana forwards to plugins. They are not credentials.
const (
	placeholderIdentityA = "placeholder-identity-a"
	placeholderIdentityB = "placeholder-identity-b"
	subscriberLoginA     = "subscriber-a"
	subscriberLoginB     = "subscriber-b"
	testNamespace        = "org-2"
	testDatasourceUID    = "prom"
	testPluginID         = "stream-plugin"
)

// scopedStreamFrame is what a streaming datasource returns when it authorizes the
// RunStream call with the forwarded identity header and the plugin user.
type scopedStreamFrame struct {
	ForwardedIdentity string `json:"forwardedIdentity"`
	PluginUser        string `json:"pluginUser"`
	UpdatedUnix       int64  `json:"updatedUnix"`
	Run               int    `json:"run"`
}

// identityScopedStream models a datasource that allows every subscriber
// (SubscribeStream) and then fetches upstream data as the identity attached to
// RunStream. The built-in testdata stream handler allows every subscriber the
// same way; this handler also scopes the frame to the forwarded identity, which
// is the contract of ForwardIDMiddleware.
type identityScopedStream struct {
	handlertest.Handler

	mu             sync.Mutex
	runsByIdentity map[string]int
	reconnect      bool
}

func (s *identityScopedStream) SubscribeStream(_ context.Context, _ *backend.SubscribeStreamRequest) (*backend.SubscribeStreamResponse, error) {
	return &backend.SubscribeStreamResponse{Status: backend.SubscribeStreamStatusOK}, nil
}

func (s *identityScopedStream) RunStream(ctx context.Context, req *backend.RunStreamRequest, sender *backend.StreamSender) error {
	frame := scopedStreamFrame{
		ForwardedIdentity: req.GetHTTPHeader(proxyutil.IDHeaderName),
		Run:               s.nextRun(req.GetHTTPHeader(proxyutil.IDHeaderName)),
	}
	if req.PluginContext.User != nil {
		frame.PluginUser = req.PluginContext.User.Login
	}
	if req.PluginContext.DataSourceInstanceSettings != nil {
		frame.UpdatedUnix = req.PluginContext.DataSourceInstanceSettings.Updated.Unix()
	}
	payload, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	if err := sender.SendJSON(payload); err != nil {
		return err
	}
	if s.reconnect && frame.Run == 1 {
		return errors.New("stream reset")
	}

	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := sender.SendJSON(payload); err != nil {
				return err
			}
		}
	}
}

func (s *identityScopedStream) nextRun(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runsByIdentity == nil {
		s.runsByIdentity = map[string]int{}
	}
	s.runsByIdentity[id]++
	return s.runsByIdentity[id]
}

// subscriberPluginContext builds the plugin context from the requester it is
// given, matching GetBasePluginContext plus datasource instance settings.
type subscriberPluginContext struct {
	mu      sync.Mutex
	updated time.Time
}

func (g *subscriberPluginContext) GetPluginContext(_ context.Context, user identity.Requester, pluginID string, datasourceUID string, _ bool) (backend.PluginContext, error) {
	g.mu.Lock()
	updated := g.updated
	g.mu.Unlock()

	pCtx := backend.PluginContext{
		PluginID: pluginID,
		OrgID:    user.GetOrgID(),
		User:     adapters.BackendUserFromSignedInUser(user),
	}
	if datasourceUID != "" {
		pCtx.DataSourceInstanceSettings = &backend.DataSourceInstanceSettings{
			UID:     datasourceUID,
			Updated: updated,
		}
	}
	return pCtx, nil
}

func (g *subscriberPluginContext) setUpdated(ts time.Time) {
	g.mu.Lock()
	g.updated = ts
	g.mu.Unlock()
}

type captureTransport struct {
	mu   sync.Mutex
	bufs [][]byte
}

func (t *captureTransport) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, b := range t.bufs {
		n += len(b)
	}
	out := make([]byte, 0, n)
	for _, b := range t.bufs {
		out = append(out, b...)
	}
	return string(out)
}

func (t *captureTransport) Write(data []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	t.bufs = append(t.bufs, cp)
	return nil
}

func (t *captureTransport) WriteMany(messages ...[]byte) error {
	for _, m := range messages {
		if err := t.Write(m); err != nil {
			return err
		}
	}
	return nil
}

func (t *captureTransport) Close(centrifuge.Disconnect) error { return nil }
func (t *captureTransport) Name() string                      { return "test" }
func (t *captureTransport) AcceptProtocol() string            { return "h1" }
func (t *captureTransport) Protocol() centrifuge.ProtocolType { return centrifuge.ProtocolTypeJSON }
func (t *captureTransport) ProtocolVersion() centrifuge.ProtocolVersion {
	return centrifuge.ProtocolVersion2
}
func (t *captureTransport) Unidirectional() bool      { return false }
func (t *captureTransport) Emulation() bool           { return false }
func (t *captureTransport) DisabledPushFlags() uint64 { return 0 }
func (t *captureTransport) PingPongConfig() centrifuge.PingPongConfig {
	return centrifuge.PingPongConfig{PingInterval: -1, PongTimeout: -1}
}

type liveIdentityHarness struct {
	node     *centrifuge.Node
	manager  *runstream.Manager
	getter   *subscriberPluginContext
	cancel   context.CancelFunc
	channel  string
	closeFns []centrifuge.ClientCloseFunc
}

func newLiveIdentityHarness(t *testing.T, logicalChannel string, datasourceUID string, reconnect bool) *liveIdentityHarness {
	t.Helper()

	node, err := centrifuge.New(centrifuge.Config{LogLevel: centrifuge.LogLevelError})
	require.NoError(t, err)

	getter := &subscriberPluginContext{updated: time.Unix(1_700_000_111, 0)}
	publisher := liveplugin.NewChannelLocalPublisher(node, nil)
	manager := runstream.NewManager(publisher, liveplugin.NewNumLocalSubscribersGetter(node), getter)

	inner := &identityScopedStream{reconnect: reconnect, runsByIdentity: map[string]int{}}
	handler, err := backend.HandlerFromMiddlewares(inner, clientmiddleware.NewForwardIDMiddleware())
	require.NoError(t, err)

	runner := NewPluginRunner(testPluginID, datasourceUID, manager, getter, handler)

	node.OnConnect(func(client *centrifuge.Client) {
		client.OnSubscribe(func(e centrifuge.SubscribeEvent, cb centrifuge.SubscribeCallback) {
			cb(subscribePluginChannel(client.Context(), runner, e))
		})
	})

	require.NoError(t, node.Run())

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = manager.Run(ctx)
	}()

	h := &liveIdentityHarness{
		node:    node,
		manager: manager,
		getter:  getter,
		cancel:  cancel,
		channel: orgchannel.PrependK8sNamespace(testNamespace, logicalChannel),
	}
	t.Cleanup(func() {
		cancel()
		for _, closeFn := range h.closeFns {
			_ = closeFn()
		}
		_ = node.Shutdown(context.Background())
	})
	return h
}

// subscribePluginChannel mirrors GrafanaLive.handleOnSubscribe for a plugin or
// datasource channel: the org namespace is checked, the channel is parsed, and
// PluginPathRunner.OnSubscribe starts or joins the background stream.
func subscribePluginChannel(ctx context.Context, runner *PluginRunner, e centrifuge.SubscribeEvent) (centrifuge.SubscribeReply, error) {
	user, err := identity.GetRequester(ctx)
	if err != nil {
		return centrifuge.SubscribeReply{}, centrifuge.ErrorInternal
	}
	info, channel, err := orgchannel.StripK8sNamespace(e.Channel)
	if err != nil {
		return centrifuge.SubscribeReply{}, centrifuge.ErrorInternal
	}
	if user.GetNamespace() != info.Value {
		return centrifuge.SubscribeReply{}, centrifuge.ErrorPermissionDenied
	}
	addr, err := sdkLive.ParseChannel(channel)
	if err != nil {
		return centrifuge.SubscribeReply{}, &centrifuge.Error{Code: 400, Message: "invalid channel ID"}
	}
	handler, err := runner.GetHandlerForPath(addr.Path)
	if err != nil {
		return centrifuge.SubscribeReply{}, centrifuge.ErrorInternal
	}
	reply, status, err := handler.OnSubscribe(ctx, user, model.SubscribeEvent{
		Channel: channel,
		Path:    addr.Path,
		Data:    e.Data,
	})
	if err != nil || status != backend.SubscribeStreamStatusOK {
		return centrifuge.SubscribeReply{}, centrifuge.ErrorPermissionDenied
	}
	return centrifuge.SubscribeReply{
		Options: centrifuge.SubscribeOptions{
			EmitPresence:   reply.Presence,
			EmitJoinLeave:  reply.JoinLeave,
			PushJoinLeave:  reply.JoinLeave,
			EnableRecovery: reply.Recover,
			Data:           reply.Data,
		},
	}, nil
}

func testSubscriber(id int64, login, idToken string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:    id,
		OrgID:     2,
		Login:     login,
		Namespace: testNamespace,
		IDToken:   idToken,
	}
}

func (h *liveIdentityHarness) connect(t *testing.T, u *user.SignedInUser) *captureTransport {
	t.Helper()
	internalID, err := u.GetInternalID()
	require.NoError(t, err)

	ctx := identity.WithRequester(context.Background(), u)
	ctx = centrifuge.SetCredentials(ctx, &centrifuge.Credentials{
		UserID: strconv.FormatInt(internalID, 10),
	})
	transport := &captureTransport{}
	client, closeFn, err := centrifuge.NewClient(ctx, h.node, transport)
	require.NoError(t, err)
	h.closeFns = append(h.closeFns, closeFn)

	require.True(t, client.HandleCommand(&protocol.Command{
		Id:      1,
		Connect: &protocol.ConnectRequest{},
	}, 64), "connect failed: %s", transport.text())
	require.True(t, client.HandleCommand(&protocol.Command{
		Id: 2,
		Subscribe: &protocol.SubscribeRequest{
			Channel: h.channel,
		},
	}, 64), "subscribe failed: %s", transport.text())
	return transport
}

func requireSubscriberCount(t *testing.T, node *centrifuge.Node, channel string, want int) {
	t.Helper()
	require.Eventually(t, func() bool {
		return node.Hub().NumSubscribers(channel) == want
	}, time.Second, 10*time.Millisecond, "channel %s subscribers", channel)
}

func requireFramesScopedTo(t *testing.T, transport *captureTransport, identityToken, login string, otherToken, otherLogin string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		body := transport.text()
		if containsAny(body, otherToken, otherLogin) {
			t.Fatalf("subscriber received a frame produced for another identity\nwant identity %s (%s)\nbuffer: %s", identityToken, login, trimForFailure(body))
		}
		if stringsContainsAll(body, identityToken, login) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for frames scoped to %s (%s)\nbuffer: %s", identityToken, login, trimForFailure(body))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func requireFramesScopedToRun(t *testing.T, transport *captureTransport, identityToken, login string, otherToken, otherLogin string, run int) {
	t.Helper()
	runMarker := `"run":` + strconv.Itoa(run)
	deadline := time.Now().Add(3 * time.Second)
	for {
		body := transport.text()
		if containsAny(body, otherToken, otherLogin) {
			t.Fatalf("subscriber received a frame produced for another identity\nwant identity %s (%s) run %d\nbuffer: %s", identityToken, login, run, trimForFailure(body))
		}
		if stringsContainsAll(body, identityToken, login, runMarker) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for run %d frames scoped to %s (%s)\nbuffer: %s", run, identityToken, login, trimForFailure(body))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func requireFramesScopedToUpdate(t *testing.T, transport *captureTransport, identityToken, login string, otherToken, otherLogin string, updatedUnix int64) {
	t.Helper()
	updatedMarker := `"updatedUnix":` + strconv.FormatInt(updatedUnix, 10)
	deadline := time.Now().Add(3 * time.Second)
	for {
		body := transport.text()
		if containsAny(body, otherToken, otherLogin) {
			t.Fatalf("subscriber received a frame produced for another identity\nwant identity %s (%s) updated %d\nbuffer: %s", identityToken, login, updatedUnix, trimForFailure(body))
		}
		if stringsContainsAll(body, identityToken, login, updatedMarker) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for updated %d frames scoped to %s (%s)\nbuffer: %s", updatedUnix, identityToken, login, trimForFailure(body))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func containsAny(body string, parts ...string) bool {
	for _, part := range parts {
		if part != "" && strings.Contains(body, part) {
			return true
		}
	}
	return false
}

func stringsContainsAll(body string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(body, part) {
			return false
		}
	}
	return true
}

func trimForFailure(body string) string {
	const limit = 1500
	if len(body) <= limit {
		return body
	}
	return body[len(body)-limit:]
}

func TestDatasourceStreamFramesStayScopedToSubscriber(t *testing.T) {
	h := newLiveIdentityHarness(t, "ds/"+testDatasourceUID+"/tail", testDatasourceUID, false)
	broad := testSubscriber(11, subscriberLoginA, placeholderIdentityA)
	narrow := testSubscriber(22, subscriberLoginB, placeholderIdentityB)

	broadTransport := h.connect(t, broad)
	narrowTransport := h.connect(t, narrow)
	requireSubscriberCount(t, h.node, h.channel, 2)

	requireFramesScopedTo(t, broadTransport, placeholderIdentityA, subscriberLoginA, placeholderIdentityB, subscriberLoginB)
	requireFramesScopedTo(t, narrowTransport, placeholderIdentityB, subscriberLoginB, placeholderIdentityA, subscriberLoginA)
}

func TestPluginScopeStreamFramesStayScopedToSubscriber(t *testing.T) {
	h := newLiveIdentityHarness(t, "plugin/testdata/tail", "", false)
	broad := testSubscriber(11, subscriberLoginA, placeholderIdentityA)
	narrow := testSubscriber(22, subscriberLoginB, placeholderIdentityB)

	broadTransport := h.connect(t, broad)
	narrowTransport := h.connect(t, narrow)
	requireSubscriberCount(t, h.node, h.channel, 2)

	requireFramesScopedTo(t, broadTransport, placeholderIdentityA, subscriberLoginA, placeholderIdentityB, subscriberLoginB)
	requireFramesScopedTo(t, narrowTransport, placeholderIdentityB, subscriberLoginB, placeholderIdentityA, subscriberLoginA)
}

func TestDatasourceStreamReconnectKeepsSubscriberIdentity(t *testing.T) {
	h := newLiveIdentityHarness(t, "ds/"+testDatasourceUID+"/tail", testDatasourceUID, true)
	broad := testSubscriber(11, subscriberLoginA, placeholderIdentityA)
	narrow := testSubscriber(22, subscriberLoginB, placeholderIdentityB)

	broadTransport := h.connect(t, broad)
	narrowTransport := h.connect(t, narrow)
	requireSubscriberCount(t, h.node, h.channel, 2)

	requireFramesScopedToRun(t, broadTransport, placeholderIdentityA, subscriberLoginA, placeholderIdentityB, subscriberLoginB, 2)
	requireFramesScopedToRun(t, narrowTransport, placeholderIdentityB, subscriberLoginB, placeholderIdentityA, subscriberLoginA, 2)
}

func TestDatasourceStreamResubmitKeepsSubscriberIdentity(t *testing.T) {
	h := newLiveIdentityHarness(t, "ds/"+testDatasourceUID+"/tail", testDatasourceUID, false)
	broad := testSubscriber(11, subscriberLoginA, placeholderIdentityA)
	narrow := testSubscriber(22, subscriberLoginB, placeholderIdentityB)

	broadTransport := h.connect(t, broad)
	narrowTransport := h.connect(t, narrow)
	requireSubscriberCount(t, h.node, h.channel, 2)

	const updatedUnix int64 = 1_700_000_222
	h.getter.setUpdated(time.Unix(updatedUnix, 0))
	require.NoError(t, h.manager.HandleDatasourceUpdate(broad.OrgID, testDatasourceUID))

	requireFramesScopedToUpdate(t, broadTransport, placeholderIdentityA, subscriberLoginA, placeholderIdentityB, subscriberLoginB, updatedUnix)
	requireFramesScopedToUpdate(t, narrowTransport, placeholderIdentityB, subscriberLoginB, placeholderIdentityA, subscriberLoginA, updatedUnix)
}

func TestSameSubscriberIdentityCanShareAStream(t *testing.T) {
	h := newLiveIdentityHarness(t, "ds/"+testDatasourceUID+"/tail", testDatasourceUID, false)
	first := testSubscriber(11, subscriberLoginA, placeholderIdentityA)
	second := testSubscriber(11, subscriberLoginA, placeholderIdentityA)

	firstTransport := h.connect(t, first)
	secondTransport := h.connect(t, second)
	requireSubscriberCount(t, h.node, h.channel, 2)

	requireFramesScopedTo(t, firstTransport, placeholderIdentityA, subscriberLoginA, placeholderIdentityB, subscriberLoginB)
	requireFramesScopedTo(t, secondTransport, placeholderIdentityA, subscriberLoginA, placeholderIdentityB, subscriberLoginB)
}
