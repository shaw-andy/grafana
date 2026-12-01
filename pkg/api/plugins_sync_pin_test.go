package api

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	pluginlog "github.com/grafana/grafana/pkg/plugins/log"
	pluginmanager "github.com/grafana/grafana/pkg/plugins/manager"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/repo"
	pluginstorage "github.com/grafana/grafana/pkg/plugins/storage"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/managedplugins"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginchecker"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugininstaller"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/provisionedplugins"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// defaultPreinstallIDs are the plugins readPluginSettings adds to the async list
// before operator config is applied. Tests disable them so only the plugin under
// test is installed.
const defaultPreinstallIDs = "grafana-lokiexplore-app,grafana-pyroscope-app,grafana-exploretraces-app,grafana-metricsdrilldown-app,elasticsearch,prometheus,tempo,zipkin,opentsdb,stackdriver,mssql,jaeger,loki,mysql,influxdb,grafana-advisor-app,grafana-postgresql-datasource,grafana-pyroscope-datasource"

const catalogReplacementVersion = "2.0.0"

// TestSyncPreinstallPin covers plugins that configuration places on the
// synchronous preinstall list, including plugins moved there when async
// preinstall is turned off and plugins migrated from GF_INSTALL_PLUGINS.
// Startup installs that build. Every such plugin is preinstalled, and a
// non-empty version is pinned. The install and uninstall APIs must refuse
// before the installer deletes the build that startup wrote.
func TestSyncPreinstallPin(t *testing.T) {
	cases := []pinCase{
		{
			name:         "versioned preinstall_sync",
			ini:          "preinstall_sync = sync-pinned-panel@1.0.0\n",
			pluginID:     "sync-pinned-panel",
			version:      "1.0.0",
			inSync:       true,
			blockInstall: true,
		},
		{
			name:         "preinstall_async disabled copies the version onto the sync list",
			ini:          "preinstall = async-off-pinned-panel@1.0.0\npreinstall_async = false\n",
			pluginID:     "async-off-pinned-panel",
			version:      "1.0.0",
			inSync:       true,
			blockInstall: true,
		},
		{
			name:         "sync entry replaces the async entry",
			ini:          "preinstall = both-lists-panel@9.9.9\npreinstall_sync = both-lists-panel@1.0.0\n",
			pluginID:     "both-lists-panel",
			version:      "1.0.0",
			inSync:       true,
			blockInstall: true,
		},
		{
			name:         "GF_INSTALL_PLUGINS migrates onto the sync list",
			ini:          "",
			env:          "migrated-panel 1.2.3",
			pluginID:     "migrated-panel",
			version:      "1.2.3",
			inSync:       true,
			blockInstall: true,
		},
		{
			name:         "unversioned preinstall_sync is preinstalled and not pinned",
			ini:          "preinstall_sync = sync-unversioned-panel\n",
			pluginID:     "sync-unversioned-panel",
			version:      "",
			inSync:       true,
			blockInstall: false,
		},
		{
			name:         "versioned async preinstall stays pinned",
			ini:          "preinstall = async-pinned-panel@1.0.0\n",
			pluginID:     "async-pinned-panel",
			version:      "1.0.0",
			inSync:       false,
			blockInstall: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("registry", func(t *testing.T) {
				cfg := loadPluginCfg(t, tc.ini, tc.env)
				assertConfiguredPlugin(t, cfg, tc)
				preinstall := pluginchecker.ProvidePreinstall(cfg)
				require.True(t, preinstall.IsPreinstalled(tc.pluginID))
				require.Equal(t, tc.version != "", preinstall.IsPinned(tc.pluginID))
				require.False(t, preinstall.IsPreinstalled("not-preinstalled-panel"))
				require.False(t, preinstall.IsPinned("not-preinstalled-panel"))
			})

			t.Run("install", func(t *testing.T) {
				w := newPinWorld(t, tc)
				if tc.blockInstall {
					t.Run("without plugins:install", func(t *testing.T) {
						mark := w.catalog.mark()
						res := postInstall(t, w.server, tc.pluginID, catalogReplacementVersion, []ac.Permission{{Action: "plugins:cannotinstall"}})
						requireStatus(t, res, http.StatusForbidden)
						require.Empty(t, w.catalog.since(mark))
						requirePinnedBuild(t, w, tc)
					})
				}
				t.Run("with plugins:install", func(t *testing.T) {
					mark := w.catalog.mark()
					res := postInstall(t, w.server, tc.pluginID, catalogReplacementVersion, installPermission())
					if tc.blockInstall {
						requireStatus(t, res, http.StatusConflict)
						require.Empty(t, w.catalog.since(mark))
						requirePinnedBuild(t, w, tc)
						return
					}
					requireStatus(t, res, http.StatusOK)
					ops := w.catalog.since(mark)
					require.NotEmpty(t, ops)
					for _, op := range ops {
						require.Contains(t, op, tc.pluginID)
					}
					p, ok := w.reg.Plugin(context.Background(), tc.pluginID, "")
					require.True(t, ok)
					require.Equal(t, catalogReplacementVersion, p.Info.Version)
				})
			})

			t.Run("uninstall", func(t *testing.T) {
				w := newPinWorld(t, tc)
				mark := w.catalog.mark()
				res := postUninstall(t, w.server, tc.pluginID, installPermission())
				requireStatus(t, res, http.StatusConflict)
				require.Empty(t, w.catalog.since(mark))
				requirePinnedBuild(t, w, tc)
			})
		})
	}
}

func TestSyncPreinstallPinUnrelatedPlugin(t *testing.T) {
	tc := pinCase{
		ini:          "preinstall_sync = sync-pinned-panel@1.0.0\n",
		pluginID:     "sync-pinned-panel",
		version:      "1.0.0",
		inSync:       true,
		blockInstall: true,
	}
	w := newPinWorld(t, tc)
	mark := w.catalog.mark()
	res := postInstall(t, w.server, "not-preinstalled-panel", "9.9.9", installPermission())
	requireStatus(t, res, http.StatusOK)
	for _, op := range w.catalog.since(mark) {
		require.Contains(t, op, "not-preinstalled-panel")
		require.NotContains(t, op, tc.pluginID)
	}
	requirePinnedBuild(t, w, tc)
	installed, ok := w.reg.Plugin(context.Background(), "not-preinstalled-panel", "")
	require.True(t, ok)
	require.Equal(t, "9.9.9", installed.Info.Version)
}

type pinCase struct {
	name         string
	ini          string
	env          string
	pluginID     string
	version      string
	inSync       bool
	blockInstall bool
}

type pinWorld struct {
	catalog *pinCatalog
	reg     registry.Service
	server  *webtest.Server
	dir     string
}

func newPinWorld(t *testing.T, tc pinCase) *pinWorld {
	t.Helper()
	cfg := loadPluginCfg(t, tc.ini, tc.env)
	assertConfiguredPlugin(t, cfg, tc)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	reg := registry.NewInMemory()
	catalog := newPinCatalog(t)
	loader := &recordingLoader{reg: reg, cat: catalog}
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
	preinstall := pluginchecker.ProvidePreinstall(cfg)
	background, err := plugininstaller.ProvideService(
		cfg,
		store,
		installer,
		prometheus.NewRegistry(),
		catalog,
		pluginchecker.ProvideService(managedplugins.NewNoop(), provisionedplugins.NewNoop(), preinstall),
	)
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
		p, ok := reg.Plugin(context.Background(), tc.pluginID, "")
		return ok && p.Info.Version == tc.version
	}, 5*time.Second, 10*time.Millisecond)
	dir := catalog.pluginDir(tc.pluginID)
	require.NotEmpty(t, dir)
	require.Equal(t, tc.version, versionOnDisk(t, dir))

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.log = log.NewNopLogger()
		hs.orgService = &orgtest.FakeOrgService{ExpectedOrg: &org.Org{}}
		hs.accesscontrolService = &actest.FakeService{}
		hs.pluginInstaller = installer
		hs.pluginStore = store
		hs.pluginPreinstall = preinstall
		hs.authnService = &authntest.FakeService{
			ExpectedIdentity: &authn.Identity{OrgID: ac.GlobalOrgID},
		}
	})

	return &pinWorld{catalog: catalog, reg: reg, server: server, dir: dir}
}

func loadPluginCfg(t *testing.T, body, installPlugins string) *setting.Cfg {
	t.Helper()
	t.Setenv("GF_INSTALL_PLUGINS", installPlugins)
	t.Setenv("GF_INSTALL_PLUGINS_FORCE", "")
	iniText := "[public_dashboards]\nenabled = false\n[plugins]\nplugin_admin_enabled = true\ndisable_plugins = " + defaultPreinstallIDs + "\n" + body
	cfg, err := setting.NewCfgFromBytes([]byte(iniText))
	require.NoError(t, err)
	return cfg
}

func assertConfiguredPlugin(t *testing.T, cfg *setting.Cfg, tc pinCase) {
	t.Helper()
	if tc.inSync {
		plugin, ok := findConfiguredPlugin(cfg.PreinstallPluginsSync, tc.pluginID)
		require.True(t, ok, "plugin %s missing from sync list %#v", tc.pluginID, cfg.PreinstallPluginsSync)
		require.Equal(t, tc.version, plugin.Version)
		_, stillAsync := findConfiguredPlugin(cfg.PreinstallPluginsAsync, tc.pluginID)
		require.False(t, stillAsync)
		return
	}
	plugin, ok := findConfiguredPlugin(cfg.PreinstallPluginsAsync, tc.pluginID)
	require.True(t, ok, "plugin %s missing from async list %#v", tc.pluginID, cfg.PreinstallPluginsAsync)
	require.Equal(t, tc.version, plugin.Version)
	_, inSync := findConfiguredPlugin(cfg.PreinstallPluginsSync, tc.pluginID)
	require.False(t, inSync)
}

func findConfiguredPlugin(list []setting.InstallPlugin, id string) (setting.InstallPlugin, bool) {
	for _, plugin := range list {
		if plugin.ID == id {
			return plugin, true
		}
	}
	return setting.InstallPlugin{}, false
}

func installPermission() []ac.Permission {
	return []ac.Permission{{Action: pluginaccesscontrol.ActionInstall}}
}

func postInstall(t *testing.T, server *webtest.Server, pluginID, version string, perms []ac.Permission) *http.Response {
	t.Helper()
	body := strings.NewReader(fmt.Sprintf(`{"version":%q}`, version))
	endpoint := fmt.Sprintf("/api/plugins/%s/install", pluginID)
	req := webtest.RequestWithSignedInUser(server.NewPostRequest(endpoint, body), userWithPermissions(ac.GlobalOrgID, perms))
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	return res
}

func postUninstall(t *testing.T, server *webtest.Server, pluginID string, perms []ac.Permission) *http.Response {
	t.Helper()
	endpoint := fmt.Sprintf("/api/plugins/%s/uninstall", pluginID)
	req := webtest.RequestWithSignedInUser(server.NewPostRequest(endpoint, strings.NewReader("{ }")), userWithPermissions(ac.GlobalOrgID, perms))
	res, err := server.SendJSON(req)
	require.NoError(t, err)
	return res
}

func requireStatus(t *testing.T, res *http.Response, status int) {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equalf(t, status, res.StatusCode, "body: %s", body)
}

func requirePinnedBuild(t *testing.T, w *pinWorld, tc pinCase) {
	t.Helper()
	require.Equal(t, tc.version, versionOnDisk(t, w.dir))
	p, ok := w.reg.Plugin(context.Background(), tc.pluginID, "")
	require.True(t, ok)
	require.Equal(t, tc.version, p.Info.Version)
}

func versionOnDisk(t *testing.T, dir string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "plugin.json"))
	require.NoError(t, err)
	parsed, err := plugins.ReadPluginJSON(strings.NewReader(string(body)))
	require.NoError(t, err)
	return parsed.Info.Version
}

// pinCatalog is the catalog and the archive extractor the installer calls.
// The archive bytes stand in for the catalog download. Extraction writes the
// plugin.json the catalog version describes, and LocalFS.Remove is the real
// deletion the installer performs before that write when it replaces a plugin.
type pinCatalog struct {
	mu      sync.Mutex
	root    string
	pending map[string]string
	dirs    map[string]string
	ops     []string
}

func newPinCatalog(t *testing.T) *pinCatalog {
	t.Helper()
	return &pinCatalog{
		root:    t.TempDir(),
		pending: map[string]string{},
		dirs:    map[string]string{},
	}
}

func (c *pinCatalog) record(op string) {
	c.mu.Lock()
	c.ops = append(c.ops, op)
	c.mu.Unlock()
}

func (c *pinCatalog) mark() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ops)
}

func (c *pinCatalog) since(n int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.ops[n:]...)
}

func (c *pinCatalog) pluginDir(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dirs[id]
}

func (c *pinCatalog) GetPluginArchive(_ context.Context, pluginID, version string, _ repo.CompatOpts) (*repo.PluginArchive, error) {
	c.record("archive " + pluginID + " " + version)
	c.mu.Lock()
	c.pending[pluginID] = version
	c.mu.Unlock()
	return &repo.PluginArchive{File: &zip.ReadCloser{}}, nil
}

func (c *pinCatalog) GetPluginArchiveByURL(_ context.Context, archiveURL string, _ repo.CompatOpts) (*repo.PluginArchive, error) {
	c.record("archive-url " + archiveURL)
	return &repo.PluginArchive{File: &zip.ReadCloser{}}, nil
}

func (c *pinCatalog) GetPluginArchiveInfo(_ context.Context, pluginID, version string, _ repo.CompatOpts) (*repo.PluginArchiveInfo, error) {
	c.record("info " + pluginID + " " + version)
	return &repo.PluginArchiveInfo{Version: version}, nil
}

func (c *pinCatalog) PluginVersion(_ context.Context, _, _ string, _ repo.CompatOpts) (repo.VersionData, error) {
	return repo.VersionData{}, nil
}

func (c *pinCatalog) GetPluginsInfo(_ context.Context, _ repo.GetPluginsInfoOptions, _ repo.CompatOpts) ([]repo.PluginInfo, error) {
	return nil, nil
}

func (c *pinCatalog) Extract(_ context.Context, pluginID string, _ pluginstorage.DirNameGeneratorFunc, _ *zip.ReadCloser) (*pluginstorage.ExtractedPluginArchive, error) {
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

// recordingLoader registers the plugin described by the extracted plugin.json.
// Unload removes it from the registry before PluginInstaller deletes the
// directory through plugins.FSRemover.
type recordingLoader struct {
	reg registry.Service
	cat *pinCatalog
}

func (l *recordingLoader) Load(ctx context.Context, src plugins.PluginSource) ([]*plugins.Plugin, error) {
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
	plugin := &plugins.Plugin{
		JSONData: data,
		Class:    src.PluginClass(ctx),
		FS:       filesystem,
	}
	plugin.SetLogger(pluginlog.New("pin-test"))
	if err := l.reg.Add(ctx, plugin); err != nil {
		return nil, err
	}
	return []*plugins.Plugin{plugin}, nil
}

func (l *recordingLoader) Unload(ctx context.Context, plugin *plugins.Plugin) (*plugins.Plugin, error) {
	l.cat.record("unload " + plugin.ID + " " + plugin.Info.Version)
	if err := l.reg.Remove(ctx, plugin.ID, plugin.Info.Version); err != nil {
		return nil, err
	}
	return plugin, nil
}
