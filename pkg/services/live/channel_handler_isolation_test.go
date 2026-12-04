package live

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/centrifugal/centrifuge"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/backendplugin/coreplugin"
	pluginlog "github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager/client"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live/pipeline"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	sharedDatasourceUID = "prom"
	streamPath          = "random-2s-stream"

	// Obvious placeholders. These stand in for decrypted datasource secure JSON.
	orgASecurePlaceholder = "placeholder-org-a"
	orgBSecurePlaceholder = "placeholder-org-b"

	secureJSONField = "secureJsonField"
)

// orgScopedDatasourceCache resolves a datasource by the caller's org and the uid,
// which is the lookup CacheServiceImpl.GetDatasourceByUID performs before it
// returns a datasource to the live handler.
type orgScopedDatasourceCache struct {
	byOrgUID map[int64]map[string]*datasources.DataSource
}

func (c *orgScopedDatasourceCache) GetDatasource(_ context.Context, datasourceID int64, user identity.Requester, _ bool) (*datasources.DataSource, error) {
	if user == nil || user.GetOrgID() == 0 {
		return nil, fmt.Errorf("can not get data source by uid, orgId is missing")
	}
	for _, ds := range c.byOrgUID[user.GetOrgID()] {
		if ds.ID == datasourceID {
			return ds, nil
		}
	}
	return nil, datasources.ErrDataSourceNotFound
}

func (c *orgScopedDatasourceCache) GetDatasourceByUID(_ context.Context, datasourceUID string, user identity.Requester, _ bool) (*datasources.DataSource, error) {
	if datasourceUID == "" {
		return nil, fmt.Errorf("can not get data source by uid, uid is empty")
	}
	if user == nil || user.GetOrgID() == 0 {
		return nil, fmt.Errorf("can not get data source by uid, orgId is missing")
	}
	ds, ok := c.byOrgUID[user.GetOrgID()][datasourceUID]
	if !ok {
		return nil, datasources.ErrDataSourceNotFound
	}
	return ds, nil
}

// instanceSecrets implements datasources.DataSourceService.DecryptedValues for the
// datasource instance it is given. The real service loads that instance's secrets
// by its org and name; the values here are placeholders selected the same way.
type instanceSecrets struct {
	*dsfakes.FakeDataSourceService
	values map[string]string
}

func (s *instanceSecrets) DecryptedValues(_ context.Context, ds *datasources.DataSource) (map[string]string, error) {
	if ds == nil {
		return nil, fmt.Errorf("nil datasource")
	}
	value, ok := s.values[fmt.Sprintf("%d/%s", ds.OrgID, ds.Name)]
	if !ok {
		return map[string]string{}, nil
	}
	return map[string]string{secureJSONField: value}, nil
}

type streamCall struct {
	op       string
	pluginID string
	orgID    int64
	dsType   string
	dsUID    string
	dsName   string
	secure   map[string]string
}

// recordingStream is the StreamHandler registered for one plugin id. Calls are
// dispatched to it by the real plugin client, which selects the plugin from
// PluginContext.PluginID.
type recordingStream struct {
	pluginID string
	mu       sync.Mutex
	calls    []streamCall
}

func (h *recordingStream) record(op string, pCtx backend.PluginContext) {
	call := streamCall{op: op, pluginID: pCtx.PluginID, orgID: pCtx.OrgID}
	if pCtx.DataSourceInstanceSettings != nil {
		call.dsType = pCtx.DataSourceInstanceSettings.Type
		call.dsUID = pCtx.DataSourceInstanceSettings.UID
		call.dsName = pCtx.DataSourceInstanceSettings.Name
		if pCtx.DataSourceInstanceSettings.DecryptedSecureJSONData != nil {
			call.secure = make(map[string]string, len(pCtx.DataSourceInstanceSettings.DecryptedSecureJSONData))
			for k, v := range pCtx.DataSourceInstanceSettings.DecryptedSecureJSONData {
				call.secure[k] = v
			}
		}
	}
	h.mu.Lock()
	h.calls = append(h.calls, call)
	h.mu.Unlock()
}

func (h *recordingStream) callsCopy() []streamCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]streamCall, len(h.calls))
	copy(out, h.calls)
	return out
}

func (h *recordingStream) reset() {
	h.mu.Lock()
	h.calls = nil
	h.mu.Unlock()
}

func (h *recordingStream) SubscribeStream(_ context.Context, req *backend.SubscribeStreamRequest) (*backend.SubscribeStreamResponse, error) {
	h.record("subscribe", req.PluginContext)
	return &backend.SubscribeStreamResponse{Status: backend.SubscribeStreamStatusOK}, nil
}

func (h *recordingStream) PublishStream(_ context.Context, req *backend.PublishStreamRequest) (*backend.PublishStreamResponse, error) {
	h.record("publish", req.PluginContext)
	return &backend.PublishStreamResponse{Status: backend.PublishStreamStatusOK}, nil
}

func (h *recordingStream) RunStream(_ context.Context, req *backend.RunStreamRequest, _ *backend.StreamSender) error {
	h.record("run", req.PluginContext)
	return nil
}

type streamingPluginStore struct {
	plugins map[string]pluginstore.Plugin
}

func (s streamingPluginStore) Plugin(_ context.Context, pluginID string) (pluginstore.Plugin, bool) {
	p, ok := s.plugins[pluginID]
	return p, ok
}

func (s streamingPluginStore) Plugins(_ context.Context, _ ...plugins.Type) []pluginstore.Plugin {
	return nil
}

type liveHarness struct {
	g        *GrafanaLive
	cache    *orgScopedDatasourceCache
	prom     *recordingStream
	testdata *recordingStream
	client   *centrifuge.Client
}

func newLiveHarness(t *testing.T) *liveHarness {
	t.Helper()

	prom := &recordingStream{pluginID: datasources.DS_PROMETHEUS}
	testdata := &recordingStream{pluginID: datasources.DS_TESTDATA}
	reg := registry.NewInMemory()
	store := streamingPluginStore{plugins: map[string]pluginstore.Plugin{}}
	for _, handler := range []*recordingStream{prom, testdata} {
		p := &plugins.Plugin{JSONData: plugins.JSONData{
			ID:   handler.pluginID,
			Type: plugins.TypeDataSource,
			Name: handler.pluginID,
			Info: plugins.Info{Version: "1.0.0"},
		}}
		backendPlugin, err := coreplugin.New(backend.ServeOpts{StreamHandler: handler})(
			handler.pluginID, pluginlog.New(handler.pluginID), otel.Tracer("live-isolation-test"), func() []string { return nil },
		)
		require.NoError(t, err)
		p.RegisterClient(backendPlugin)
		require.NoError(t, reg.Add(context.Background(), p))
		store.plugins[handler.pluginID] = pluginstore.ToGrafanaDTO(p)
		require.True(t, store.plugins[handler.pluginID].SupportsStreaming(), handler.pluginID)
	}

	cache := &orgScopedDatasourceCache{byOrgUID: map[int64]map[string]*datasources.DataSource{
		1: {
			sharedDatasourceUID: {
				ID:    1,
				OrgID: 1,
				UID:   sharedDatasourceUID,
				Name:  "org-a-prom",
				Type:  datasources.DS_PROMETHEUS,
			},
		},
		2: {
			sharedDatasourceUID: {
				ID:    2,
				OrgID: 2,
				UID:   sharedDatasourceUID,
				Name:  "org-b-testdata",
				Type:  datasources.DS_TESTDATA,
			},
		},
	}}
	secrets := &instanceSecrets{
		FakeDataSourceService: &dsfakes.FakeDataSourceService{},
		values: map[string]string{
			"1/org-a-prom":     orgASecurePlaceholder,
			"2/org-b-testdata": orgBSecurePlaceholder,
		},
	}

	cfg := setting.NewCfg()
	cfg.AppURL = "http://localhost:3000/"
	cfg.BuildVersion = "test"
	cfg.LiveMaxConnections = 100
	provider := plugincontext.ProvideService(
		cfg,
		localcache.ProvideService(),
		store,
		cache,
		secrets,
		nil,
		pluginconfig.NewFakePluginRequestConfigProvider(),
	)

	g, err := ProvideService(
		cfg,
		routing.NewRouteRegister(),
		provider,
		store,
		client.ProvideService(reg),
		cache,
		&usagestats.UsageStatsMock{T: t},
		featuremgmt.WithFeatures(),
		&dashboards.FakeDashboardService{},
		nil,
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = g.Run(ctx)
	}()

	wsClient, _, err := centrifuge.NewClient(context.Background(), g.node, newDummyTransport("isolation"))
	require.NoError(t, err)

	return &liveHarness{g: g, cache: cache, prom: prom, testdata: testdata, client: wsClient}
}

func orgUser(orgID, userID int64, namespace, login string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:    userID,
		OrgID:     orgID,
		Namespace: namespace,
		OrgRole:   identity.RoleAdmin,
		Login:     login,
		Name:      login,
	}
}

func (h *liveHarness) orgAUser() *user.SignedInUser {
	return orgUser(1, 11, "default", "org-a-user")
}

func (h *liveHarness) orgBUser() *user.SignedInUser {
	return orgUser(2, 22, "org-2", "org-b-admin")
}

func channelFor(namespace string) string {
	return namespace + "/ds/" + sharedDatasourceUID + "/" + streamPath
}

func bareChannel() string {
	return "ds/" + sharedDatasourceUID + "/" + streamPath
}

func (h *liveHarness) subscribe(t *testing.T, u *user.SignedInUser) centrifuge.SubscribeReply {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), u)
	reply, err := h.g.handleOnSubscribe(ctx, h.client, centrifuge.SubscribeEvent{Channel: channelFor(u.GetNamespace())})
	require.NoError(t, err)
	return reply
}

func (h *liveHarness) publish(t *testing.T, u *user.SignedInUser) {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), u)
	_, err := h.g.handleOnPublish(ctx, h.client, centrifuge.PublishEvent{
		Channel: channelFor(u.GetNamespace()),
		Data:    []byte(`{}`),
	})
	require.NoError(t, err)
}

func (h *liveHarness) httpPublish(t *testing.T, u *user.SignedInUser) {
	t.Helper()
	body, err := json.Marshal(modelLivePublish(bareChannel()))
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/live/publish", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(identity.WithRequester(req.Context(), u))
	reqCtx := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: u,
	}
	resp := h.g.HandleHTTPPublish(reqCtx)
	require.Equal(t, http.StatusOK, resp.Status())
}

func (h *liveHarness) resetRecorders() {
	h.prom.reset()
	h.testdata.reset()
}

func (h *liveHarness) waitForRecordedRun(t *testing.T, handler *recordingStream) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, call := range handler.callsCopy() {
			if call.op == "run" {
				return true
			}
		}
		return false
	}, time.Second, 10*time.Millisecond)
}

func requireCall(t *testing.T, h *liveHarness, handler *recordingStream, op string, orgID int64, dsType, dsName, secure string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, call := range handler.callsCopy() {
			if call.op == op {
				return true
			}
		}
		return false
	}, time.Second, 10*time.Millisecond, "plugin %s did not receive %s\nprometheus calls: %#v\ntestdata calls: %#v", handler.pluginID, op, h.prom.callsCopy(), h.testdata.callsCopy())

	var matched []streamCall
	for _, call := range handler.callsCopy() {
		if call.op == op {
			matched = append(matched, call)
		}
	}
	require.NotEmpty(t, matched)
	for _, call := range matched {
		require.Equal(t, handler.pluginID, call.pluginID, "plugin client dispatched %s to a different plugin than PluginContext.PluginID", op)
		require.Equal(t, orgID, call.orgID)
		require.Equal(t, dsType, call.dsType)
		require.Equal(t, sharedDatasourceUID, call.dsUID)
		require.Equal(t, dsName, call.dsName)
		require.Equal(t, secure, call.secure[secureJSONField])
	}
}

func requireNoSecureValue(t *testing.T, handler *recordingStream, secret string) {
	t.Helper()
	for _, call := range handler.callsCopy() {
		require.NotEqual(t, secret, call.secure[secureJSONField],
			"plugin %s received decrypted secure JSON on %s for datasource %s", handler.pluginID, call.op, call.dsName)
	}
}

func modelLivePublish(channel string) map[string]any {
	return map[string]any{"channel": channel, "data": map[string]any{}}
}

func TestDatasourceChannelHandler_CrossOrgSubscribeUsesCallerPlugin(t *testing.T) {
	t.Run("later organization is not served by the plugin cached from the first", func(t *testing.T) {
		h := newLiveHarness(t)
		h.subscribe(t, h.orgBUser())
		h.waitForRecordedRun(t, h.testdata)
		h.resetRecorders()

		h.subscribe(t, h.orgAUser())

		requireCall(t, h, h.prom, "subscribe", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
		requireCall(t, h, h.prom, "run", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
		requireNoSecureValue(t, h.testdata, orgASecurePlaceholder)
	})

	t.Run("first organization keeps its own plugin when the other subscribes later", func(t *testing.T) {
		h := newLiveHarness(t)
		h.subscribe(t, h.orgAUser())
		h.waitForRecordedRun(t, h.prom)
		h.resetRecorders()

		h.subscribe(t, h.orgBUser())

		requireCall(t, h, h.testdata, "subscribe", 2, datasources.DS_TESTDATA, "org-b-testdata", orgBSecurePlaceholder)
		requireCall(t, h, h.testdata, "run", 2, datasources.DS_TESTDATA, "org-b-testdata", orgBSecurePlaceholder)
		requireNoSecureValue(t, h.prom, orgBSecurePlaceholder)
	})
}

func TestDatasourceChannelHandler_CrossOrgPublishUsesCallerPlugin(t *testing.T) {
	h := newLiveHarness(t)
	h.subscribe(t, h.orgBUser())
	h.waitForRecordedRun(t, h.testdata)
	h.resetRecorders()

	h.publish(t, h.orgAUser())

	requireCall(t, h, h.prom, "publish", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
	requireNoSecureValue(t, h.testdata, orgASecurePlaceholder)
}

func TestDatasourceChannelHandler_CrossOrgHTTPPublishUsesCallerPlugin(t *testing.T) {
	h := newLiveHarness(t)
	h.subscribe(t, h.orgBUser())
	h.waitForRecordedRun(t, h.testdata)
	h.resetRecorders()

	h.httpPublish(t, h.orgAUser())

	requireCall(t, h, h.prom, "publish", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
	requireNoSecureValue(t, h.testdata, orgASecurePlaceholder)
}

func TestDatasourceChannelHandler_PipelineSubscriberAndOutputUseCallerPlugin(t *testing.T) {
	t.Run("builtin subscriber", func(t *testing.T) {
		h := newLiveHarness(t)
		h.subscribe(t, h.orgBUser())
		h.waitForRecordedRun(t, h.testdata)
		h.resetRecorders()

		subscriber := pipeline.NewBuiltinSubscriber(h.g)
		ctx := identity.WithRequester(context.Background(), h.orgAUser())
		_, status, err := subscriber.Subscribe(ctx, pipeline.Vars{
			NS:      h.orgAUser().GetNamespace(),
			Channel: bareChannel(),
			Scope:   "ds",
			Stream:  sharedDatasourceUID,
			Path:    streamPath,
		}, nil)
		require.NoError(t, err)
		require.Equal(t, backend.SubscribeStreamStatusOK, status)
		requireCall(t, h, h.prom, "subscribe", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
		requireCall(t, h, h.prom, "run", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
		requireNoSecureValue(t, h.testdata, orgASecurePlaceholder)
	})

	t.Run("builtin data output", func(t *testing.T) {
		h := newLiveHarness(t)
		h.subscribe(t, h.orgBUser())
		h.waitForRecordedRun(t, h.testdata)
		h.resetRecorders()

		output := pipeline.NewBuiltinDataOutput(h.g)
		ctx := identity.WithRequester(context.Background(), h.orgAUser())
		_, err := output.OutputData(ctx, pipeline.Vars{
			NS:      h.orgAUser().GetNamespace(),
			Channel: bareChannel(),
			Scope:   "ds",
			Stream:  sharedDatasourceUID,
			Path:    streamPath,
		}, []byte(`{}`))
		require.NoError(t, err)
		requireCall(t, h, h.prom, "publish", 1, datasources.DS_PROMETHEUS, "org-a-prom", orgASecurePlaceholder)
		requireNoSecureValue(t, h.testdata, orgASecurePlaceholder)
	})
}

func TestDatasourceChannelHandler_DatasourceUpdateUsesCurrentType(t *testing.T) {
	h := newLiveHarness(t)
	h.subscribe(t, h.orgAUser())
	h.waitForRecordedRun(t, h.prom)
	h.resetRecorders()

	ds := h.cache.byOrgUID[1][sharedDatasourceUID]
	ds.Type = datasources.DS_TESTDATA
	h.g.HandleDatasourceUpdate(ds.OrgID, ds.UID)

	h.subscribe(t, h.orgAUser())

	requireCall(t, h, h.testdata, "subscribe", 1, datasources.DS_TESTDATA, "org-a-prom", orgASecurePlaceholder)
	requireCall(t, h, h.testdata, "run", 1, datasources.DS_TESTDATA, "org-a-prom", orgASecurePlaceholder)
	requireNoSecureValue(t, h.prom, orgASecurePlaceholder)
}

func TestDatasourceChannelHandler_DatasourceRecreateUsesCurrentType(t *testing.T) {
	h := newLiveHarness(t)
	h.subscribe(t, h.orgAUser())
	h.waitForRecordedRun(t, h.prom)
	h.resetRecorders()

	delete(h.cache.byOrgUID[1], sharedDatasourceUID)
	h.g.HandleDatasourceDelete(1, sharedDatasourceUID)
	h.cache.byOrgUID[1][sharedDatasourceUID] = &datasources.DataSource{
		ID:    3,
		OrgID: 1,
		UID:   sharedDatasourceUID,
		Name:  "org-a-prom",
		Type:  datasources.DS_TESTDATA,
	}

	h.subscribe(t, h.orgAUser())

	requireCall(t, h, h.testdata, "subscribe", 1, datasources.DS_TESTDATA, "org-a-prom", orgASecurePlaceholder)
	requireCall(t, h, h.testdata, "run", 1, datasources.DS_TESTDATA, "org-a-prom", orgASecurePlaceholder)
	requireNoSecureValue(t, h.prom, orgASecurePlaceholder)
}
