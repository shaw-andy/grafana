package live

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/centrifugal/centrifuge"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/handlertest"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/auth"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/live/features"
	"github.com/grafana/grafana/pkg/services/live/liveplugin"
	"github.com/grafana/grafana/pkg/services/live/managedstream"
	"github.com/grafana/grafana/pkg/services/live/orgchannel"
	"github.com/grafana/grafana/pkg/services/live/pipeline"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource"
	"github.com/grafana/grafana/pkg/web"
)

// Rejected Grafana Live channels must not stay in the process-wide handler
// cache. The cache is written from every subscribe and publish entry point
// before the channel handler accepts or rejects the path, and nothing deletes
// those entries. A signed-in viewer can therefore keep a new entry per request.

func TestRejectedLiveChannelHandlersAreNotRetained(t *testing.T) {
	g := newLiveForCacheTest(t)
	viewer := viewerUser()
	require.False(t, viewer.HasRole(identity.RoleAdmin), "fixture must be an ordinary viewer")
	require.False(t, viewer.IsGrafanaAdmin)

	dash := g.GrafanaScope.Features["dashboard"].(*features.DashboardHandler)
	dash.AccessControl = denyDashboardAccess{}

	const n = 8

	t.Run("http publish dashboard unknown path", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("grafana/dashboard/rejected-%d", i)
			resp := publishHTTP(t, g, viewer, channels[i], `{}`)
			require.Equal(t, http.StatusNotFound, resp.Status(), string(resp.Body()))
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("http publish dashboard uid without permission", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("grafana/dashboard/uid/dash%d", i)
			data := fmt.Sprintf(`{"uid":"dash%d","action":"editing-started"}`, i)
			resp := publishHTTP(t, g, viewer, channels[i], data)
			require.Equal(t, http.StatusNotFound, resp.Status(), string(resp.Body()))
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("http publish plugin path rejected by plugin", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("plugin/grafana-testdata-datasource/nope-%d", i)
			resp := publishHTTP(t, g, viewer, channels[i], `{}`)
			require.Equal(t, http.StatusForbidden, resp.Status(), string(resp.Body()))
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("http publish datasource path rejected by plugin", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("ds/promuid/nope-%d", i)
			resp := publishHTTP(t, g, viewer, channels[i], `{}`)
			require.Equal(t, http.StatusForbidden, resp.Status(), string(resp.Body()))
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("http publish stream path denied", func(t *testing.T) {
		channels := make([]string, n)
		beforeHandlers := channelHandlerCount(g)
		beforeStreams := managedStreamCount(g.ManagedStreamRunner)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("stream/stream%d/path", i)
			resp := publishHTTP(t, g, viewer, channels[i], `{}`)
			require.Equal(t, http.StatusForbidden, resp.Status(), string(resp.Body()))
		}
		require.Equal(t, beforeStreams, managedStreamCount(g.ManagedStreamRunner), "denied stream publish kept a managed stream")
		requireNoNewChannelHandlers(t, g, beforeHandlers, channels)
	})

	t.Run("http publish watch path denied", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("watch/provisioning.grafana.app/v0alpha1/nope-%d", i)
			resp := publishHTTP(t, g, viewer, channels[i], `{}`)
			require.GreaterOrEqual(t, resp.Status(), 400, string(resp.Body()))
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("http publish misses pipeline rule then still drops the channel", func(t *testing.T) {
		pipe, err := pipeline.New(noChannelRules{})
		require.NoError(t, err)
		g.Pipeline = pipe
		t.Cleanup(func() { g.Pipeline = nil })

		channel := "grafana/dashboard/pipeline-miss"
		before := channelHandlerCount(g)
		resp := publishHTTP(t, g, viewer, channel, `{}`)
		require.Equal(t, http.StatusNotFound, resp.Status(), string(resp.Body()))
		requireNoNewChannelHandlers(t, g, before, []string{channel})
	})

	client, _, err := centrifuge.NewClient(context.Background(), g.node, newDummyTransport("cache"))
	require.NoError(t, err)
	ctx := identity.WithRequester(context.Background(), viewer)

	t.Run("websocket subscribe dashboard unknown path", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("grafana/dashboard/ws-sub-%d", i)
			_, err := g.handleOnSubscribe(ctx, client, centrifuge.SubscribeEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
			})
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("websocket publish dashboard unknown path", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("grafana/dashboard/ws-pub-%d", i)
			_, err := g.handleOnPublish(ctx, client, centrifuge.PublishEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
				Data:    []byte(`{}`),
			})
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("websocket publish plugin path rejected by plugin", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("plugin/grafana-testdata-datasource/ws-%d", i)
			_, err := g.handleOnPublish(ctx, client, centrifuge.PublishEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
				Data:    []byte(`{}`),
			})
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("websocket publish datasource path rejected by plugin", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("ds/promuid/ws-%d", i)
			_, err := g.handleOnPublish(ctx, client, centrifuge.PublishEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
				Data:    []byte(`{}`),
			})
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("websocket publish stream path denied", func(t *testing.T) {
		channels := make([]string, n)
		beforeHandlers := channelHandlerCount(g)
		beforeStreams := managedStreamCount(g.ManagedStreamRunner)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("stream/wstream%d/path", i)
			_, err := g.handleOnPublish(ctx, client, centrifuge.PublishEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
				Data:    []byte(`{}`),
			})
			require.Error(t, err)
		}
		require.Equal(t, beforeStreams, managedStreamCount(g.ManagedStreamRunner), "denied stream publish kept a managed stream")
		requireNoNewChannelHandlers(t, g, beforeHandlers, channels)
	})

	t.Run("websocket subscribe watch path denied", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("watch/provisioning.grafana.app/v0alpha1/ws-%d", i)
			_, err := g.handleOnSubscribe(ctx, client, centrifuge.SubscribeEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
			})
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("websocket publish watch path denied", func(t *testing.T) {
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("watch/provisioning.grafana.app/v0alpha1/wspub-%d", i)
			_, err := g.handleOnPublish(ctx, client, centrifuge.PublishEvent{
				Channel: orgchannel.PrependK8sNamespace(viewer.GetNamespace(), channels[i]),
				Data:    []byte(`{}`),
			})
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("builtin pipeline subscriber", func(t *testing.T) {
		sub := pipeline.NewBuiltinSubscriber(g)
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("grafana/dashboard/builtin-sub-%d", i)
			_, status, err := sub.Subscribe(ctx, pipeline.Vars{
				NS:      viewer.GetNamespace(),
				Channel: channels[i],
				Path:    fmt.Sprintf("builtin-sub-%d", i),
			}, nil)
			require.NoError(t, err)
			require.NotEqual(t, backend.SubscribeStreamStatusOK, status)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})

	t.Run("builtin pipeline data output", func(t *testing.T) {
		out := pipeline.NewBuiltinDataOutput(g)
		channels := make([]string, n)
		before := channelHandlerCount(g)
		for i := 0; i < n; i++ {
			channels[i] = fmt.Sprintf("grafana/dashboard/builtin-out-%d", i)
			_, err := out.OutputData(ctx, pipeline.Vars{
				NS:      viewer.GetNamespace(),
				Channel: channels[i],
				Path:    fmt.Sprintf("builtin-out-%d", i),
			}, []byte(`{}`))
			require.Error(t, err)
		}
		requireNoNewChannelHandlers(t, g, before, channels)
	})
}

func TestLivePublishAllowsSignedInViewer(t *testing.T) {
	viewer := viewerUser()
	req := httptest.NewRequest(http.MethodPost, "/api/live/publish", nil)
	rec := httptest.NewRecorder()
	ctx := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req, Resp: web.NewResponseWriter(http.MethodPost, rec)},
		SignedInUser: viewer,
		IsSignedIn:   true,
	}
	signedIn := middleware.ReqSignedIn.(func(*contextmodel.ReqContext))
	signedIn(ctx)
	require.Empty(t, rec.Body.String(), "viewer session must pass the signed-in middleware that guards /api/live/publish")
	require.NotEqual(t, http.StatusUnauthorized, rec.Code)
	require.NotEqual(t, http.StatusForbidden, rec.Code)

	unsignedReq := httptest.NewRequest(http.MethodPost, "/api/live/publish", nil)
	unsignedRec := httptest.NewRecorder()
	unsigned := &contextmodel.ReqContext{
		Context:      &web.Context{Req: unsignedReq, Resp: web.NewResponseWriter(http.MethodPost, unsignedRec)},
		SignedInUser: &user.SignedInUser{},
	}
	signedIn(unsigned)
	require.Equal(t, http.StatusUnauthorized, unsignedRec.Code)
}

func newLiveForCacheTest(t *testing.T) *GrafanaLive {
	t.Helper()
	g, err := setupLiveService(nil, t)
	require.NoError(t, err)

	pluginID := "grafana-testdata-datasource"
	store := pluginstore.NewFakePluginStore(pluginWithStreaming(pluginID))
	td := testdatasource.ProvideService()
	g.pluginStore = store
	g.pluginClient = &handlertest.Handler{
		PublishStreamFunc:   td.PublishStream,
		SubscribeStreamFunc: td.SubscribeStream,
	}
	g.DataSourceCache = &dsfakes.FakeCacheService{DataSources: []*datasources.DataSource{{
		UID:   "promuid",
		Type:  pluginID,
		Name:  "Prom",
		OrgID: 1,
	}}}
	g.PluginContextProvider = plugincontext.ProvideService(
		g.Cfg,
		nil,
		store,
		g.DataSourceCache,
		&dsfakes.FakeDataSourceService{},
		nil,
		emptyPluginRequestConfig{},
	)
	g.contextGetter = liveplugin.NewContextGetter(g.PluginContextProvider, g.DataSourceCache)
	return g
}

func viewerUser() *user.SignedInUser {
	return &user.SignedInUser{
		UserID:    7,
		UserUID:   "viewer-user",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Login:     "viewer",
		Namespace: "default",
	}
}

func publishHTTP(t *testing.T, g *GrafanaLive, user *user.SignedInUser, channel string, data string) response.Response {
	t.Helper()
	body := fmt.Sprintf(`{"channel":%q,"data":%s}`, channel, data)
	req := httptest.NewRequest(http.MethodPost, "/api/live/publish", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: user,
		IsSignedIn:   true,
	}
	return g.HandleHTTPPublish(ctx)
}

func channelHandlerCount(g *GrafanaLive) int {
	g.channelsMu.RLock()
	defer g.channelsMu.RUnlock()
	return len(g.channels)
}

func requireNoNewChannelHandlers(t *testing.T, g *GrafanaLive, before int, channels []string) {
	t.Helper()
	g.channelsMu.RLock()
	defer g.channelsMu.RUnlock()
	require.Equal(t, before, len(g.channels), "rejected channels were kept: %d new entries", len(g.channels)-before)
	for _, channel := range channels {
		_, ok := g.channels[channel]
		require.False(t, ok, "rejected channel %s is still cached", channel)
	}
}

func managedStreamCount(r *managedstream.Runner) int {
	root := reflect.ValueOf(r).Elem().FieldByName("streams")
	streams := reflect.NewAt(root.Type(), unsafe.Pointer(root.UnsafeAddr())).Elem()
	total := 0
	for _, ns := range streams.MapKeys() {
		total += streams.MapIndex(ns).Len()
	}
	return total
}

func pluginWithStreaming(id string) pluginstore.Plugin {
	p := pluginstore.Plugin{JSONData: plugins.JSONData{ID: id}}
	field := reflect.ValueOf(&p).Elem().FieldByName("supportsStreaming")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().SetBool(true)
	return p
}

type denyDashboardAccess struct{}

func (denyDashboardAccess) HasDashboardAccess(context.Context, identity.Requester, string, string, string) (bool, error) {
	return false, nil
}

type noChannelRules struct{}

func (noChannelRules) Get(string, string) (*pipeline.LiveChannelRule, bool, error) {
	return nil, false, nil
}

type emptyPluginRequestConfig struct{}

func (emptyPluginRequestConfig) PluginRequestConfig(context.Context, string, *auth.ExternalService) map[string]string {
	return map[string]string{}
}

var _ pluginconfig.PluginRequestConfigProvider = emptyPluginRequestConfig{}
