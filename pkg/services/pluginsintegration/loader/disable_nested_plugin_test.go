package loader

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/backendplugin"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/log"
	pluginclient "github.com/grafana/grafana/pkg/plugins/manager/client"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/process"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/pluginassets"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	parentAppID        = "parent-app"
	nestedDatasourceID = "nested-datasource"
	nestedPanelID      = "nested-panel"
	midAppID           = "mid-app"
	leafDatasourceID   = "leaf-datasource"
	keptDatasourceID   = "kept-datasource"
)

// Nested plugin ids are removed from the top-level discovery list before
// disable_plugins is applied. A listed id must not be registered, started,
// or reachable by a query, including when the plugin sits inside another
// plugin directory.
func TestDisabledNestedPluginIsNotRegisteredOrStarted(t *testing.T) {
	root := writeNestedPluginTree(t)
	allow := []string{
		parentAppID, nestedDatasourceID, nestedPanelID, midAppID, leafDatasourceID, keptDatasourceID,
	}

	t.Run("unlisted nested backend datasource is registered, started, and queried", func(t *testing.T) {
		loaded, reg, backends := loadFromDisk(t, root, disableList(t, "unrelated-plugin"), allow)

		requirePluginPresent(t, loaded, reg, parentAppID)
		requirePluginPresent(t, loaded, reg, nestedPanelID)
		requirePluginPresent(t, loaded, reg, midAppID)
		requirePluginPresent(t, loaded, reg, keptDatasourceID)
		ds := requirePluginPresent(t, loaded, reg, nestedDatasourceID)
		leaf := requirePluginPresent(t, loaded, reg, leafDatasourceID)
		require.True(t, ds.Backend)
		require.True(t, leaf.Backend)

		requireBackendStarted(t, backends, nestedDatasourceID)
		requireBackendStarted(t, backends, leafDatasourceID)
		requireBackendStarted(t, backends, keptDatasourceID)

		require.NoError(t, queryPlugin(reg, nestedDatasourceID))
		require.Equal(t, int32(1), backendQueries(t, backends, nestedDatasourceID))
		// A nested panel has no backend client. Finding it yields unavailable,
		// which is distinct from the plugin not being registered.
		require.ErrorIs(t, queryPlugin(reg, nestedPanelID), plugins.ErrPluginUnavailable)
	})

	t.Run("disable list drops a nested backend datasource and leaves its parent", func(t *testing.T) {
		loaded, reg, backends := loadFromDisk(t, root, disableList(t, "unrelated-plugin, "+nestedDatasourceID), allow)

		parent := requirePluginPresent(t, loaded, reg, parentAppID)
		requirePluginPresent(t, loaded, reg, nestedPanelID)
		requirePluginPresent(t, loaded, reg, keptDatasourceID)
		requirePluginAbsent(t, loaded, reg, nestedDatasourceID)
		requireNotNested(t, parent, nestedDatasourceID)
		requireBackendNotStarted(t, backends, nestedDatasourceID)
		require.ErrorIs(t, queryPlugin(reg, nestedDatasourceID), plugins.ErrPluginNotRegistered)
		require.NoError(t, queryPlugin(reg, keptDatasourceID))
	})

	t.Run("disable list drops one nested plugin and keeps its sibling", func(t *testing.T) {
		loaded, reg, backends := loadFromDisk(t, root, disableList(t, nestedPanelID), allow)

		parent := requirePluginPresent(t, loaded, reg, parentAppID)
		requirePluginPresent(t, loaded, reg, nestedDatasourceID)
		requirePluginAbsent(t, loaded, reg, nestedPanelID)
		requireNotNested(t, parent, nestedPanelID)
		requireBackendStarted(t, backends, nestedDatasourceID)
		require.ErrorIs(t, queryPlugin(reg, nestedPanelID), plugins.ErrPluginNotRegistered)
		require.NoError(t, queryPlugin(reg, nestedDatasourceID))
	})

	t.Run("disable list drops a grandchild backend datasource", func(t *testing.T) {
		loaded, reg, backends := loadFromDisk(t, root, disableList(t, leafDatasourceID), allow)

		parent := requirePluginPresent(t, loaded, reg, parentAppID)
		requirePluginPresent(t, loaded, reg, midAppID)
		requirePluginPresent(t, loaded, reg, nestedDatasourceID)
		requirePluginAbsent(t, loaded, reg, leafDatasourceID)
		requireNotNested(t, parent, leafDatasourceID)
		requireBackendNotStarted(t, backends, leafDatasourceID)
		require.ErrorIs(t, queryPlugin(reg, leafDatasourceID), plugins.ErrPluginNotRegistered)
		require.NoError(t, queryPlugin(reg, nestedDatasourceID))
	})

	t.Run("disable list drops a parent bundle and the plugins nested in it", func(t *testing.T) {
		loaded, reg, backends := loadFromDisk(t, root, disableList(t, parentAppID), allow)

		requirePluginAbsent(t, loaded, reg, parentAppID)
		requirePluginAbsent(t, loaded, reg, nestedDatasourceID)
		requirePluginAbsent(t, loaded, reg, nestedPanelID)
		requirePluginAbsent(t, loaded, reg, midAppID)
		requirePluginAbsent(t, loaded, reg, leafDatasourceID)
		requirePluginPresent(t, loaded, reg, keptDatasourceID)
		requireBackendNotStarted(t, backends, nestedDatasourceID)
		requireBackendNotStarted(t, backends, leafDatasourceID)
		require.ErrorIs(t, queryPlugin(reg, nestedDatasourceID), plugins.ErrPluginNotRegistered)
		require.NoError(t, queryPlugin(reg, keptDatasourceID))
	})

	t.Run("disable list drops a top-level plugin id", func(t *testing.T) {
		loaded, reg, backends := loadFromDisk(t, root, disableList(t, keptDatasourceID), allow)

		requirePluginPresent(t, loaded, reg, parentAppID)
		requirePluginPresent(t, loaded, reg, nestedDatasourceID)
		requirePluginAbsent(t, loaded, reg, keptDatasourceID)
		requireBackendNotStarted(t, backends, keptDatasourceID)
		requireBackendStarted(t, backends, nestedDatasourceID)
		require.ErrorIs(t, queryPlugin(reg, keptDatasourceID), plugins.ErrPluginNotRegistered)
	})

	t.Run("signed nested panel fixture is omitted when its id is disabled", func(t *testing.T) {
		dir := filepath.Join(testDataDir(t), "nested-plugins")

		loaded, reg, backends := loadFromDisk(t, dir, disableList(t, "unrelated-plugin, test-panel"), nil)

		parent := requirePluginPresent(t, loaded, reg, "test-datasource")
		require.True(t, parent.Backend)
		requireBackendStarted(t, backends, "test-datasource")
		require.NoError(t, queryPlugin(reg, "test-datasource"))

		requirePluginAbsent(t, loaded, reg, "test-panel")
		requireNotNested(t, parent, "test-panel")
		requireBackendNotStarted(t, backends, "test-panel")
		require.ErrorIs(t, queryPlugin(reg, "test-panel"), plugins.ErrPluginNotRegistered)
	})
}

// disableList parses plugins.disable_plugins the way server startup does.
func disableList(t *testing.T, value string) []string {
	t.Helper()

	cfg, err := setting.NewCfgFromBytes([]byte("[plugins]\ndisable_plugins = " + value + "\n"))
	require.NoError(t, err)
	return append([]string(nil), cfg.DisablePlugins...)
}

func loadFromDisk(t *testing.T, root string, disabled, allowUnsigned []string) ([]*plugins.Plugin, registry.Service, *recordingFactory) {
	t.Helper()

	cfg := &config.PluginManagementCfg{
		DisablePlugins:       disabled,
		PluginsAllowUnsigned: allowUnsigned,
	}
	reg := registry.NewInMemory()
	backends := newRecordingFactory()
	proc := process.ProvideService()
	l := newLoader(t, cfg, reg, proc, backends, pluginfakes.NewFakeErrorTracker(), pluginassets.NewLocalProvider())
	t.Cleanup(backends.decommission)

	loaded, err := l.Load(context.Background(), sources.NewLocalSource(plugins.ClassExternal, []string{root}))
	require.NoError(t, err)
	return loaded, reg, backends
}

func writeNestedPluginTree(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	parent := filepath.Join(root, parentAppID)
	writePluginJSON(t, parent, parentAppID, string(plugins.TypeApp), false)
	writePluginJSON(t, filepath.Join(parent, nestedDatasourceID), nestedDatasourceID, string(plugins.TypeDataSource), true)
	writePluginJSON(t, filepath.Join(parent, nestedPanelID), nestedPanelID, string(plugins.TypePanel), false)
	mid := filepath.Join(parent, midAppID)
	writePluginJSON(t, mid, midAppID, string(plugins.TypeApp), false)
	writePluginJSON(t, filepath.Join(mid, leafDatasourceID), leafDatasourceID, string(plugins.TypeDataSource), true)
	writePluginJSON(t, filepath.Join(root, keptDatasourceID), keptDatasourceID, string(plugins.TypeDataSource), true)
	return root
}

func writePluginJSON(t *testing.T, dir, id, pluginType string, backend bool) {
	t.Helper()

	require.NoError(t, os.MkdirAll(dir, 0o750))
	body := map[string]any{
		"id":   id,
		"name": id,
		"type": pluginType,
		"info": map[string]any{"version": "1.0.0"},
	}
	if backend {
		body["backend"] = true
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plugin.json"), raw, 0o640))
}

func requirePluginPresent(t *testing.T, loaded []*plugins.Plugin, reg registry.Service, id string) *plugins.Plugin {
	t.Helper()

	require.Contains(t, pluginIDSet(loaded), id)
	p, ok := reg.Plugin(context.Background(), id, "")
	require.Truef(t, ok, "plugin %s was not registered", id)
	return p
}

func requirePluginAbsent(t *testing.T, loaded []*plugins.Plugin, reg registry.Service, id string) {
	t.Helper()

	require.NotContainsf(t, pluginIDSet(loaded), id, "disabled plugin %s was returned by the loader", id)
	_, ok := reg.Plugin(context.Background(), id, "")
	require.Falsef(t, ok, "disabled plugin %s was registered", id)
}

func requireNotNested(t *testing.T, parent *plugins.Plugin, childID string) {
	t.Helper()

	for _, child := range parent.Children {
		require.NotEqualf(t, childID, child.ID, "disabled plugin %s is still a child of %s", childID, parent.ID)
	}
}

func pluginIDSet(ps []*plugins.Plugin) map[string]struct{} {
	ids := make(map[string]struct{}, len(ps))
	for _, p := range ps {
		ids[p.ID] = struct{}{}
	}
	return ids
}

func queryPlugin(reg registry.Service, pluginID string) error {
	client := pluginclient.ProvideService(reg)
	_, err := client.QueryData(context.Background(), &backend.QueryDataRequest{
		PluginContext: backend.PluginContext{PluginID: pluginID},
	})
	return err
}

func requireBackendStarted(t *testing.T, backends *recordingFactory, id string) {
	t.Helper()

	client := backends.client(id)
	require.NotNilf(t, client, "backend client for %s was not created", id)
	require.EqualValuesf(t, 1, client.starts.Load(), "backend for %s was not started", id)
}

func requireBackendNotStarted(t *testing.T, backends *recordingFactory, id string) {
	t.Helper()

	client := backends.client(id)
	if client == nil {
		return
	}
	require.Zerof(t, client.starts.Load(), "disabled plugin %s backend was started", id)
}

func backendQueries(t *testing.T, backends *recordingFactory, id string) int32 {
	t.Helper()

	client := backends.client(id)
	require.NotNil(t, client)
	return client.queries.Load()
}

type recordingBackend struct {
	pluginfakes.FakePluginClient
	starts  atomic.Int32
	queries atomic.Int32
}

func (b *recordingBackend) Start(ctx context.Context) error {
	b.starts.Add(1)
	return b.FakePluginClient.Start(ctx)
}

type recordingFactory struct {
	mu      sync.Mutex
	clients map[string]*recordingBackend
}

func newRecordingFactory() *recordingFactory {
	return &recordingFactory{clients: map[string]*recordingBackend{}}
}

func (f *recordingFactory) BackendFactory(_ context.Context, _ *plugins.Plugin) backendplugin.PluginFactoryFunc {
	return func(pluginID string, _ log.Logger, _ trace.Tracer, _ func() []string) (backendplugin.Plugin, error) {
		client := &recordingBackend{}
		client.Managed = true
		client.ID = pluginID
		client.QueryDataHandlerFunc = func(_ context.Context, _ *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
			client.queries.Add(1)
			return &backend.QueryDataResponse{Responses: map[string]backend.DataResponse{}}, nil
		}

		f.mu.Lock()
		f.clients[pluginID] = client
		f.mu.Unlock()
		return client, nil
	}
}

func (f *recordingFactory) client(id string) *recordingBackend {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clients[id]
}

func (f *recordingFactory) decommission() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, client := range f.clients {
		_ = client.Decommission()
	}
}
