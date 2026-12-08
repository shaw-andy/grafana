package manager

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager/loader"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/bootstrap"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/discovery"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/initialization"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/termination"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/validation"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/pluginerrs"
	"github.com/grafana/grafana/pkg/plugins/repo"
	"github.com/grafana/grafana/pkg/plugins/storage"
)

// Production defaults: unsigned plugins are not loaded (conf/defaults.ini leaves
// allow_loading_unsigned_plugins empty and development mode off). Install must
// not keep the extracted tree after that refusal.
func TestPluginInstallerAddRemovesRejectedSignature(t *testing.T) {
	t.Run("unsigned plugin", func(t *testing.T) {
		assertRejectedInstallLeavesNothing(t, nil)
	})

	t.Run("invalid manifest", func(t *testing.T) {
		assertRejectedInstallLeavesNothing(t, map[string]string{
			"MANIFEST.txt": "this is not a plugin signature manifest and cannot be decoded",
		})
	})
}

func assertRejectedInstallLeavesNothing(t *testing.T, extra map[string]string) {
	t.Helper()

	const pluginID = "rejected-panel"
	pluginsDir := t.TempDir()
	cfg := &config.PluginManagementCfg{
		PluginsPaths: []string{pluginsDir},
	}

	zipPath := filepath.Join(t.TempDir(), pluginID+".zip")
	writeInstallZip(t, zipPath, pluginID, extra)

	pluginRepo := &pluginfakes.FakePluginRepo{
		GetPluginArchiveFunc: func(context.Context, string, string, repo.CompatOpts) (*repo.PluginArchive, error) {
			rc, err := zip.OpenReader(zipPath)
			require.NoError(t, err)
			return &repo.PluginArchive{File: rc}, nil
		},
	}

	inst := New(
		cfg,
		pluginfakes.NewFakePluginRegistry(),
		productionLoader(t, cfg),
		pluginRepo,
		storage.FileSystem(log.NewTestPrettyLogger(), pluginsDir),
		storage.SimpleDirNameGeneratorFunc,
		&pluginfakes.FakeAuthService{},
		&pluginfakes.FakeRBACCleaner{},
	)

	err := inst.Add(context.Background(), pluginID, "1.0.0", plugins.NewAddOpts("10.0.0", runtime.GOOS, runtime.GOARCH, ""))
	if err == nil {
		t.Error("install returned success after signature validation rejected the plugin")
	}

	installDir := filepath.Join(pluginsDir, pluginID)
	_, statErr := os.Lstat(installDir)
	if !os.IsNotExist(statErr) {
		t.Errorf("signature rejection left the extracted plugin at %s: %v", installDir, statErr)
	}
}

func productionLoader(t *testing.T, cfg *config.PluginManagementCfg) loader.Service {
	t.Helper()

	term, err := termination.New(cfg, termination.Opts{})
	require.NoError(t, err)

	return loader.New(
		cfg,
		discovery.New(cfg, discovery.Opts{}),
		bootstrap.New(cfg, bootstrap.Opts{}),
		validation.New(cfg, validation.Opts{}),
		initialization.New(cfg, initialization.Opts{}),
		term,
		pluginerrs.ProvideErrorTracker(),
	)
}

func writeInstallZip(t *testing.T, zipPath, pluginID string, extra map[string]string) {
	t.Helper()

	f, err := os.Create(zipPath) //nolint:gosec // test archive
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()

	zw := zip.NewWriter(f)
	body := fmt.Sprintf(`{"id":%q,"type":"panel","name":"Rejected","info":{"version":"1.0.0"}}`, pluginID)
	w, err := zw.Create(pluginID + "/plugin.json")
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	for name, contents := range extra {
		w, err = zw.Create(pluginID + "/" + name)
		require.NoError(t, err)
		_, err = w.Write([]byte(contents))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
}
