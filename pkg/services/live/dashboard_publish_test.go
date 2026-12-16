package live

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/centrifugal/centrifuge"
	"github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// attackerWarning is text a dashboard editor adds to an editing-started event.
// The dashboard channel handler does not keep it, and the dashboard watcher
// shows a non-empty message under the other-session warning.
const attackerWarning = "ATTACKER-WARNING-9f3c1e follow the runbook at example.invalid"

// droppedFieldToken is a second value outside the fields the dashboard handler
// marshals. It must not be broadcast either.
const droppedFieldToken = "ATTACKER-DROPPED-7ab21d"

func TestHTTPLiveDashboardPublish_DoesNotBroadcastCallerWarningText(t *testing.T) {
	const (
		allowedUID = "dash-allowed"
		otherUID   = "dash-other"
		orgID      = int64(1)
	)

	access := &recordingDashboardAccess{
		allowUpdate: map[string]bool{allowedUID: true},
	}
	g := newLiveWithDashboardAccess(t, access)
	broker := attachRecordingBroker(t, g)

	editor := &user.SignedInUser{
		UserID:    20,
		OrgID:     orgID,
		OrgRole:   identity.RoleEditor,
		Login:     "editor",
		Namespace: types.OrgNamespaceFormatter(orgID),
	}
	allowedChannel := "grafana/dashboard/uid/" + allowedUID
	otherChannel := "grafana/dashboard/uid/" + otherUID

	t.Run("editing event with extra warning text is not delivered", func(t *testing.T) {
		access.reset()
		broker.reset()

		_ = postLivePublish(t, g, editor, allowedChannel, map[string]any{
			"uid":          allowedUID,
			"action":       "editing-started",
			"sessionId":    "editor-session",
			"message":      attackerWarning,
			"instructions": droppedFieldToken,
		})

		pubs := broker.snapshot()
		if len(pubs) > 0 {
			require.NotEmpty(t, access.updateChecks, "update permission must be checked before anything is broadcast")
			for _, checked := range access.updateChecks {
				require.Equal(t, allowedUID, checked, "permission check must be for the dashboard that is published")
			}
		}
		for _, pub := range pubs {
			assertPublicationIsAllowedDashboard(t, pub, editor.GetNamespace(), allowedUID, otherUID)
			assertNoCallerWarning(t, pub.data)
		}
	})

	t.Run("clean editing event is delivered for the authorized dashboard", func(t *testing.T) {
		access.reset()
		broker.reset()

		resp := postLivePublish(t, g, editor, allowedChannel, map[string]any{
			"uid":       allowedUID,
			"action":    "editing-started",
			"sessionId": "editor-session",
		})
		require.Equal(t, http.StatusOK, resp.Status())

		pubs := broker.snapshot()
		require.NotEmpty(t, pubs)
		for _, pub := range pubs {
			assertPublicationIsAllowedDashboard(t, pub, editor.GetNamespace(), allowedUID, otherUID)
			var event struct {
				UID     string `json:"uid"`
				Action  string `json:"action"`
				Message string `json:"message"`
			}
			require.NoError(t, json.Unmarshal(pub.data, &event))
			require.Equal(t, allowedUID, event.UID)
			require.Equal(t, "editing-started", event.Action)
			require.Empty(t, event.Message)
		}
	})

	t.Run("update permission does not publish a different dashboard", func(t *testing.T) {
		access.reset()
		broker.reset()

		resp := postLivePublish(t, g, editor, otherChannel, map[string]any{
			"uid":       otherUID,
			"action":    "editing-started",
			"sessionId": "editor-session",
			"message":   attackerWarning,
		})
		require.NotEqual(t, http.StatusOK, resp.Status())
		require.Empty(t, broker.snapshot())
		require.Contains(t, access.updateChecks, otherUID)
		require.NotContains(t, access.updateChecks, allowedUID)
	})

	t.Run("channel and event must name the same dashboard", func(t *testing.T) {
		access.reset()
		broker.reset()

		resp := postLivePublish(t, g, editor, allowedChannel, map[string]any{
			"uid":       otherUID,
			"action":    "editing-started",
			"sessionId": "editor-session",
			"message":   attackerWarning,
		})
		require.NotEqual(t, http.StatusOK, resp.Status())
		require.Empty(t, broker.snapshot())
	})

	t.Run("viewer without update permission publishes nothing", func(t *testing.T) {
		access.mu.Lock()
		access.allowUpdate = map[string]bool{}
		access.mu.Unlock()
		t.Cleanup(func() {
			access.mu.Lock()
			access.allowUpdate = map[string]bool{allowedUID: true}
			access.mu.Unlock()
		})
		access.reset()
		broker.reset()

		viewer := &user.SignedInUser{
			UserID:    21,
			OrgID:     orgID,
			OrgRole:   identity.RoleViewer,
			Login:     "viewer",
			Namespace: editor.Namespace,
		}
		resp := postLivePublish(t, g, viewer, allowedChannel, map[string]any{
			"uid":       allowedUID,
			"action":    "editing-started",
			"sessionId": "viewer-session",
			"message":   attackerWarning,
		})
		require.NotEqual(t, http.StatusOK, resp.Status())
		require.Empty(t, broker.snapshot())
		require.Equal(t, []string{allowedUID}, access.updateChecks)
	})
}

func assertPublicationIsAllowedDashboard(t *testing.T, pub recordedPublication, namespace, allowedUID, otherUID string) {
	t.Helper()
	require.Truef(t, strings.HasPrefix(pub.channel, namespace+"/"), "publication channel %q is outside the caller's namespace %q", pub.channel, namespace)
	require.Truef(t, strings.HasSuffix(pub.channel, "/grafana/dashboard/uid/"+allowedUID), "publication channel %q is not the authorized dashboard", pub.channel)
	require.NotContains(t, pub.channel, otherUID)
	want := orgchannel.PrependK8sNamespace(namespace, "grafana/dashboard/uid/"+allowedUID)
	require.Equal(t, want, pub.channel)
}

func assertNoCallerWarning(t *testing.T, data []byte) {
	t.Helper()
	raw := string(data)
	require.NotContains(t, raw, attackerWarning)
	require.NotContains(t, raw, droppedFieldToken)

	// Same fields the dashboard watcher reads before it emits the warning toast.
	var event struct {
		Action  string `json:"action"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(data, &event))
	if event.Action == "editing-started" {
		require.NotContains(t, event.Message, attackerWarning)
		require.NotContains(t, event.Message, droppedFieldToken)
		require.Empty(t, event.Message)
	}
}

func postLivePublish(t *testing.T, g *GrafanaLive, signedIn *user.SignedInUser, channel string, data any) response.Response {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"channel": channel,
		"data":    data,
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/live/publish", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodPost, httptest.NewRecorder()),
		},
		SignedInUser: signedIn,
		IsSignedIn:   true,
		Logger:       log.New("live-publish-test"),
	}
	return g.HandleHTTPPublish(reqCtx)
}

func newLiveWithDashboardAccess(t *testing.T, access dashboards.DashboardAccessService) *GrafanaLive {
	t.Helper()
	cfg := setting.NewCfg()
	g, err := ProvideService(
		cfg,
		routing.NewRouteRegister(),
		nil, nil, nil,
		nil,
		&usagestats.UsageStatsMock{T: t},
		featuremgmt.WithFeatures(),
		access,
		nil,
	)
	require.NoError(t, err)
	require.Nil(t, g.Pipeline)
	return g
}

type recordingDashboardAccess struct {
	mu           sync.Mutex
	allowUpdate  map[string]bool
	updateChecks []string
}

func (a *recordingDashboardAccess) HasDashboardAccess(_ context.Context, _ identity.Requester, verb string, _ string, name string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if verb != utils.VerbUpdate {
		return false, nil
	}
	a.updateChecks = append(a.updateChecks, name)
	return a.allowUpdate[name], nil
}

func (a *recordingDashboardAccess) reset() {
	a.mu.Lock()
	a.updateChecks = nil
	a.mu.Unlock()
}

type recordedPublication struct {
	channel string
	data    []byte
}

// recordingBroker taps the broker Grafana Live publishes to. MemoryBroker
// places these bytes on Publication.Data and hands them to the node unchanged.
type recordingBroker struct {
	inner centrifuge.Broker
	mu    sync.Mutex
	pubs  []recordedPublication
}

func attachRecordingBroker(t *testing.T, g *GrafanaLive) *recordingBroker {
	t.Helper()
	inner, err := centrifuge.NewMemoryBroker(g.node, centrifuge.MemoryBrokerConfig{})
	require.NoError(t, err)
	require.NoError(t, inner.RegisterBrokerEventHandler(g.node))
	t.Cleanup(func() {
		_ = inner.Close(context.Background())
	})
	broker := &recordingBroker{inner: inner}
	g.node.SetBroker(broker)
	return broker
}

func (b *recordingBroker) snapshot() []recordedPublication {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]recordedPublication, len(b.pubs))
	copy(out, b.pubs)
	return out
}

func (b *recordingBroker) reset() {
	b.mu.Lock()
	b.pubs = nil
	b.mu.Unlock()
}

func (b *recordingBroker) RegisterBrokerEventHandler(h centrifuge.BrokerEventHandler) error {
	return b.inner.RegisterBrokerEventHandler(h)
}

func (b *recordingBroker) Subscribe(channels ...string) error {
	return b.inner.Subscribe(channels...)
}

func (b *recordingBroker) Unsubscribe(channels ...string) error {
	return b.inner.Unsubscribe(channels...)
}

func (b *recordingBroker) Publish(ch string, data []byte, opts centrifuge.PublishOptions) (centrifuge.PublishResult, error) {
	copied := append([]byte(nil), data...)
	b.mu.Lock()
	b.pubs = append(b.pubs, recordedPublication{channel: ch, data: copied})
	b.mu.Unlock()
	return b.inner.Publish(ch, data, opts)
}

func (b *recordingBroker) PublishJoin(ch string, info *centrifuge.ClientInfo) error {
	return b.inner.PublishJoin(ch, info)
}

func (b *recordingBroker) PublishLeave(ch string, info *centrifuge.ClientInfo) error {
	return b.inner.PublishLeave(ch, info)
}

func (b *recordingBroker) History(ch string, opts centrifuge.HistoryOptions) ([]*centrifuge.Publication, centrifuge.StreamPosition, error) {
	return b.inner.History(ch, opts)
}

func (b *recordingBroker) RemoveHistory(ch string) error {
	return b.inner.RemoveHistory(ch)
}
