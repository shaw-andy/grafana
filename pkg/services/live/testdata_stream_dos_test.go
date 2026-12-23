package live

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/centrifugal/centrifuge"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/client"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/services/live/liveplugin"
	"github.com/grafana/grafana/pkg/services/live/runstream"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/coreplugin"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/setting"
)

// recordingPublisher counts live frames the stream manager fans out.
type recordingPublisher struct {
	mu     sync.Mutex
	frames map[string]int
}

func (p *recordingPublisher) PublishLocal(channel string, data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.frames == nil {
		p.frames = map[string]int{}
	}
	p.frames[channel]++
	return nil
}

func (p *recordingPublisher) snapshot() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int, len(p.frames))
	for channel, n := range p.frames {
		out[channel] = n
	}
	return out
}

// subscribersHeld reports every channel as still subscribed, which is what an
// open Live websocket does for each channel the caller subscribed to.
type subscribersHeld struct{}

func (subscribersHeld) GetNumLocalSubscribers(string) (int, error) { return 1, nil }

// aliasPluginStore resolves the built-in TestData plugin by its id or alias.
type aliasPluginStore struct {
	plugin pluginstore.Plugin
}

func (s aliasPluginStore) Plugin(_ context.Context, pluginID string) (pluginstore.Plugin, bool) {
	if pluginID == s.plugin.ID || slices.Contains(s.plugin.AliasIDs, pluginID) {
		return s.plugin, true
	}
	return pluginstore.Plugin{}, false
}

func (s aliasPluginStore) Plugins(context.Context, ...plugins.Type) []pluginstore.Plugin {
	return []pluginstore.Plugin{s.plugin}
}

// testDataLiveViewer wires the built-in TestData plugin and a real stream
// manager into Live, and returns a subscribe function that acts as a signed-in
// Viewer with no datasource permissions.
func testDataLiveViewer(t *testing.T) (*recordingPublisher, func(channel string) error) {
	t.Helper()
	cfg := setting.NewCfg()
	// Shipped default is 100 (conf/defaults.ini [live] max_connections). Live is
	// on, and that cap counts sockets, not channel suffixes on a socket.
	cfg.LiveMaxConnections = 100

	g, err := setupLiveService(cfg, t)
	require.NoError(t, err)

	plugin, err := coreplugin.NewPlugin(coreplugin.TestData, nil, nil)
	require.NoError(t, err)
	plugin.Type = plugins.TypeDataSource

	reg := registry.NewInMemory()
	require.NoError(t, reg.Add(context.Background(), plugin))

	store := aliasPluginStore{plugin: pluginstore.ToGrafanaDTO(plugin)}
	require.True(t, store.plugin.SupportsStreaming(), "built-in TestData must expose a stream handler")

	pctx := plugincontext.ProvideService(
		cfg,
		localcache.ProvideService(),
		store,
		nil,
		nil,
		&pluginsettings.FakePluginSettings{},
		pluginconfig.NewFakePluginRequestConfigProvider(),
	)
	getter := liveplugin.NewContextGetter(pctx, nil)

	publisher := &recordingPublisher{}
	manager := runstream.NewManager(publisher, subscribersHeld{}, getter, runstream.WithCheckConfig(time.Second, 3))
	runCtx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() { _ = manager.Run(runCtx) }()

	g.pluginStore = store
	g.pluginClient = client.ProvideService(reg)
	g.contextGetter = getter
	g.runStreamManager = manager

	// Org 1 is the default organization. The browser subscribes with the numeric
	// org id; Live normalizes that to the caller's namespace ("default").
	viewer := &identity.StaticRequester{
		UserID:    2,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
	}
	require.False(t, viewer.HasRole(identity.RoleAdmin))
	require.Empty(t, viewer.GetPermissions())

	clientConn, _, err := centrifuge.NewClient(context.Background(), g.node, newDummyTransport("viewer"))
	require.NoError(t, err)

	ctx := identity.WithRequester(context.Background(), viewer)
	return publisher, func(channel string) error {
		_, err := g.handleOnSubscribe(ctx, clientConn, centrifuge.SubscribeEvent{Channel: channel})
		return err
	}
}

// waitForPublishers returns how many channels containing marker have published
// at least two frames. One frame can be a startup blip; two frames means the
// ticker is still running.
func waitForPublishers(publisher *recordingPublisher, marker string, want int) (int, map[string]int) {
	deadline := time.Now().Add(2 * time.Second)
	frames := map[string]int{}
	publishing := 0
	for time.Now().Before(deadline) {
		frames = publisher.snapshot()
		publishing = 0
		for channel, count := range frames {
			if strings.Contains(channel, marker) && count >= 2 {
				publishing++
			}
		}
		if publishing >= want {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return publishing, frames
}

// TestViewerCannotKeepDistinctTestData20HzStreams is the security property for
// plugin-scoped TestData live channels. A signed-in Viewer, with no datasource
// query permission, must not be able to keep a distinct process-wide publisher
// running for every numeric suffix of random-20Hz-stream they subscribe to.
// The documented stream name is one channel; caller-chosen suffixes must not
// each become their own runner.
func TestViewerCannotKeepDistinctTestData20HzStreams(t *testing.T) {
	publisher, subscribe := testDataLiveViewer(t)

	const suffixes = 8
	var subscribeErrors []error
	for i := 1; i <= suffixes; i++ {
		channel := fmt.Sprintf("1/plugin/testdata/random-20Hz-stream-%d", i)
		if err := subscribe(channel); err != nil {
			subscribeErrors = append(subscribeErrors, fmt.Errorf("%s: %w", channel, err))
		}
	}

	publishing, frames := waitForPublishers(publisher, "random-20Hz-stream-", suffixes)
	require.Lessf(t, publishing, suffixes,
		"a Viewer kept %d distinct random-20Hz-stream publishers alive for %d suffixes (subscribe errors: %v, frames: %v)",
		publishing, suffixes, subscribeErrors, frames)
}

// TestViewerCannotKeepUnboundedTestDataSimulationStreams covers the other
// caller-named TestData stream: each sim UID is its own channel and ticker, so
// the number running at once must stay bounded.
func TestViewerCannotKeepUnboundedTestDataSimulationStreams(t *testing.T) {
	publisher, subscribe := testDataLiveViewer(t)

	// Matches the TestData simulation engine's process-wide stream cap.
	const maxSimStreams = 20
	const uids = maxSimStreams + 10
	for i := 1; i <= uids; i++ {
		_ = subscribe(fmt.Sprintf("1/plugin/testdata/sim/sine/50hz/u%d", i))
	}

	publishing, frames := waitForPublishers(publisher, "/sim/sine/50hz/", uids)
	require.LessOrEqualf(t, publishing, maxSimStreams,
		"a Viewer kept %d simulation publishers alive for %d UIDs (frames: %v)", publishing, uids, frames)
	require.Positive(t, publishing, "simulation streams below the cap must still run")
}
