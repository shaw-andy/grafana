package updatemanager

import (
	"archive/zip"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	pluginlog "github.com/grafana/grafana/pkg/plugins/log"
	pluginmanager "github.com/grafana/grafana/pkg/plugins/manager"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/repo"
	pluginstorage "github.com/grafana/grafana/pkg/plugins/storage"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/managedplugins"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginchecker"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugininstaller"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/provisionedplugins"
	"github.com/grafana/grafana/pkg/setting"
)

const syncPinDefaultPlugins = "grafana-lokiexplore-app,grafana-pyroscope-app,grafana-exploretraces-app,grafana-metricsdrilldown-app,elasticsearch,prometheus,tempo,zipkin,opentsdb,stackdriver,mssql,jaeger,loki,mysql,influxdb,grafana-advisor-app,grafana-postgresql-datasource,grafana-pyroscope-datasource"

// TestSyncPreinstallPinAutoUpdate starts from a version recorded only on the
// synchronous preinstall list, lets startup install that build, then runs the
// plugin auto-update job. The pinned build must stay. A plugin that is not
// preinstalled must still be updated, which shows the job ran.
func TestSyncPreinstallPinAutoUpdate(t *testing.T) {
	const (
		pinnedID      = "sync-pinned-panel"
		pinnedVersion = "1.0.0"
		freeID        = "free-panel"
		freeVersion   = "1.0.0"
		freeUpdate    = "1.1.0"
		pinnedUpdate  = "2.0.0"
	)

	t.Setenv("GF_INSTALL_PLUGINS", "")
	t.Setenv("GF_INSTALL_PLUGINS_FORCE", "")
	cfg, err := setting.NewCfgFromBytes([]byte("[plugins]\nplugin_admin_enabled = true\ndisable_plugins = " + syncPinDefaultPlugins + "\npreinstall_sync = " + pinnedID + "@" + pinnedVersion + "\n"))
	require.NoError(t, err)
	preinstall := pluginchecker.ProvidePreinstall(cfg)
	require.False(t, preinstall.IsPinned(freeID))
	require.False(t, preinstall.IsPreinstalled(freeID))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	reg := registry.NewInMemory()
	catalog := newUpdatePinCatalog(t)
	loader := &updatePinLoader{reg: reg, cat: catalog}
	store := pluginstore.New(reg, loader, &pluginfakes.FakeSourceRegistry{})
	require.NoError(t, store.StartAsync(ctx))
	require.NoError(t, store.AwaitRunning(context.Background()))
	t.Cleanup(func() {
		store.StopAsync()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = store.AwaitTerminated(stopCtx)
	})

	installer := pluginmanager.New(
		&config.PluginManagementCfg{},
		reg,
		loader,
		catalog,
		catalog,
		pluginstorage.SimpleDirNameGeneratorFunc,
		&pluginfakes.FakeAuthService{},
		&pluginfakes.FakeRBACCleaner{},
	)
	checker := pluginchecker.ProvideService(managedplugins.NewNoop(), provisionedplugins.NewNoop(), preinstall)
	background, err := plugininstaller.ProvideService(cfg, store, installer, prometheus.NewRegistry(), catalog, checker)
	require.NoError(t, err)
	require.NoError(t, background.StartAsync(ctx))
	t.Cleanup(func() {
		background.StopAsync()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = background.AwaitTerminated(stopCtx)
	})
	require.NoError(t, background.AwaitRunning(context.Background()))
	require.Eventually(t, func() bool {
		p, ok := reg.Plugin(context.Background(), pinnedID, "")
		return ok && p.Info.Version == pinnedVersion
	}, 5*time.Second, 10*time.Millisecond)
	pinnedDir := catalog.pluginDir(pinnedID)
	require.Equal(t, pinnedVersion, updatePinVersionOnDisk(t, pinnedDir))

	require.NoError(t, installer.Add(context.Background(), freeID, freeVersion, plugins.NewAddOpts("11.0.0", "linux", "amd64", "")))
	freePlugin, ok := reg.Plugin(context.Background(), freeID, "")
	require.True(t, ok)
	require.Equal(t, freeVersion, freePlugin.Info.Version)

	setupOpenFeatureProvider(t, true)
	updateURL, err := url.Parse("https://grafana.com/api/plugins/versioncheck")
	require.NoError(t, err)
	svc := &PluginsService{
		availableUpdates: map[string]availableUpdate{},
		grafanaVersion:   "11.0.0",
		pluginStore:      store,
		httpClient: &fakeHTTPClient{fakeResp: fmt.Sprintf(
			`[{"slug":%q,"version":%q},{"slug":%q,"version":%q}]`,
			pinnedID, pinnedUpdate, freeID, freeUpdate,
		)},
		log:             log.NewNopLogger(),
		tracer:          tracing.InitializeTracerForTest(),
		updateCheckURL:  updateURL,
		pluginInstaller: installer,
		updateChecker:   checker,
		updateStrategy:  setting.PluginUpdateStrategyLatest,
		cfg:             cfg,
	}

	mark := catalog.mark()
	svc.checkAndUpdate(context.Background())

	for _, op := range catalog.since(mark) {
		require.NotContains(t, op, pinnedID)
	}
	require.Equal(t, pinnedVersion, updatePinVersionOnDisk(t, pinnedDir))
	stillPinned, ok := reg.Plugin(context.Background(), pinnedID, "")
	require.True(t, ok)
	require.Equal(t, pinnedVersion, stillPinned.Info.Version)

	updated, ok := reg.Plugin(context.Background(), freeID, "")
	require.True(t, ok)
	require.Equal(t, freeUpdate, updated.Info.Version)
}

type updatePinCatalog struct {
	mu      sync.Mutex
	root    string
	pending map[string]string
	dirs    map[string]string
	ops     []string
}

func newUpdatePinCatalog(t *testing.T) *updatePinCatalog {
	t.Helper()
	return &updatePinCatalog{
		root:    t.TempDir(),
		pending: map[string]string{},
		dirs:    map[string]string{},
	}
}

func (c *updatePinCatalog) record(op string) {
	c.mu.Lock()
	c.ops = append(c.ops, op)
	c.mu.Unlock()
}

func (c *updatePinCatalog) mark() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ops)
}

func (c *updatePinCatalog) since(n int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.ops[n:]...)
}

func (c *updatePinCatalog) pluginDir(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dirs[id]
}

func (c *updatePinCatalog) GetPluginArchive(_ context.Context, pluginID, version string, _ repo.CompatOpts) (*repo.PluginArchive, error) {
	c.record("archive " + pluginID + " " + version)
	c.mu.Lock()
	c.pending[pluginID] = version
	c.mu.Unlock()
	return &repo.PluginArchive{File: &zip.ReadCloser{}}, nil
}

func (c *updatePinCatalog) GetPluginArchiveByURL(_ context.Context, archiveURL string, _ repo.CompatOpts) (*repo.PluginArchive, error) {
	c.record("archive-url " + archiveURL)
	return &repo.PluginArchive{File: &zip.ReadCloser{}}, nil
}

func (c *updatePinCatalog) GetPluginArchiveInfo(_ context.Context, pluginID, version string, _ repo.CompatOpts) (*repo.PluginArchiveInfo, error) {
	c.record("info " + pluginID + " " + version)
	return &repo.PluginArchiveInfo{Version: version}, nil
}

func (c *updatePinCatalog) PluginVersion(_ context.Context, _, _ string, _ repo.CompatOpts) (repo.VersionData, error) {
	return repo.VersionData{}, nil
}

func (c *updatePinCatalog) GetPluginsInfo(_ context.Context, _ repo.GetPluginsInfoOptions, _ repo.CompatOpts) ([]repo.PluginInfo, error) {
	return nil, nil
}

func (c *updatePinCatalog) Extract(_ context.Context, pluginID string, _ pluginstorage.DirNameGeneratorFunc, _ *zip.ReadCloser) (*pluginstorage.ExtractedPluginArchive, error) {
	c.mu.Lock()
	version := c.pending[pluginID]
	c.mu.Unlock()
	c.record("extract " + pluginID + " " + version)
	dir, err := os.MkdirTemp(c.root, pluginID)
	if err != nil {
		return nil, err
	}
	payload := fmt.Sprintf("{\"id\":%q,\"type\":\"panel\",\"info\":{\"version\":%q}}\n", pluginID, version)
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(payload), 0o644); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.dirs[pluginID] = dir
	c.mu.Unlock()
	return &pluginstorage.ExtractedPluginArchive{ID: pluginID, Version: version, Path: dir}, nil
}

type updatePinLoader struct {
	reg registry.Service
	cat *updatePinCatalog
}

func (l *updatePinLoader) Load(ctx context.Context, src plugins.PluginSource) ([]*plugins.Plugin, error) {
	local, ok := src.(*sources.LocalSource)
	if !ok {
		return nil, fmt.Errorf("expected *sources.LocalSource, got %T", src)
	}
	paths := local.Paths()
	if len(paths) != 1 {
		return nil, fmt.Errorf("expected one extracted path, got %v", paths)
	}
	body, err := os.ReadFile(filepath.Join(paths[0], "plugin.json"))
	if err != nil {
		return nil, err
	}
	data, err := plugins.ReadPluginJSON(strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	l.cat.record("load " + data.ID + " " + data.Info.Version)
	filesystem, err := plugins.NewStaticFS(plugins.NewLocalFS(paths[0]))
	if err != nil {
		return nil, err
	}
	plugin := &plugins.Plugin{JSONData: data, Class: src.PluginClass(ctx), FS: filesystem}
	plugin.SetLogger(pluginlog.New("pin-test"))
	if err := l.reg.Add(ctx, plugin); err != nil {
		return nil, err
	}
	return []*plugins.Plugin{plugin}, nil
}

func (l *updatePinLoader) Unload(ctx context.Context, plugin *plugins.Plugin) (*plugins.Plugin, error) {
	l.cat.record("unload " + plugin.ID + " " + plugin.Info.Version)
	if err := l.reg.Remove(ctx, plugin.ID, plugin.Info.Version); err != nil {
		return nil, err
	}
	return plugin, nil
}

func updatePinVersionOnDisk(t *testing.T, dir string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "plugin.json"))
	require.NoError(t, err)
	parsed, err := plugins.ReadPluginJSON(strings.NewReader(string(body)))
	require.NoError(t, err)
	return parsed.Info.Version
}
