package manager_test

import (
	"archive/zip"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/backendplugin/provider"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/envvars"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager"
	"github.com/grafana/grafana/pkg/plugins/manager/loader"
	"github.com/grafana/grafana/pkg/plugins/manager/loader/angular/angularinspector"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/bootstrap"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/discovery"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/initialization"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/termination"
	"github.com/grafana/grafana/pkg/plugins/manager/pipeline/validation"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/process"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/plugins/manager/signature"
	"github.com/grafana/grafana/pkg/plugins/manager/signature/statickey"
	"github.com/grafana/grafana/pkg/plugins/pluginassets"
	"github.com/grafana/grafana/pkg/plugins/pluginerrs"
	"github.com/grafana/grafana/pkg/plugins/pluginscdn"
	"github.com/grafana/grafana/pkg/plugins/repo"
	"github.com/grafana/grafana/pkg/plugins/storage"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pipeline"
)

const (
	// Private-signed fixture shipped in this repo. Its MANIFEST is signed by the
	// key Grafana publishes for plugin verification. The manifest plugin id matches
	// plugin.json and is independent of the id the installer was asked to install.
	privateSignedPluginDir = "testdata/valid-v2-pvt-signature/plugin"
	privateSignedPluginID  = "test-datasource"
	privateSignedVersion   = "1.0.0"

	// Frontend panel signed by that same published key. It has no backend process,
	// so a successful load registers the module the page will run.
	signedFrontendDownload = "https://grafana.com/api/plugins/grafana-clock-panel/versions/3.2.5/download"
	signedFrontendPluginID = "grafana-clock-panel"
	signedFrontendVersion  = "3.2.5"
)

func TestInstallRejectsArchiveIdentityMismatch(t *testing.T) {
	ctx := context.Background()

	t.Run("grafana-signed frontend archive is not installed under its plugin.json id", func(t *testing.T) {
		pluginsDir := t.TempDir()
		archive := filepath.Join(t.TempDir(), "frontend.zip")
		downloadFile(t, signedFrontendDownload, archive)

		const requestedID = "catalog-slug"
		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(archive))

		err := inst.Add(ctx, requestedID, signedFrontendVersion, addOpts(""))

		if loaded, exists := reg.Plugin(ctx, signedFrontendPluginID, ""); exists {
			require.Failf(t, "archive identity was installed",
				"requested %s@%s but registered %s with signature %s (%s), class %s; install error=%v",
				requestedID, signedFrontendVersion, loaded.ID, loaded.Signature, loaded.SignatureType, loaded.Class, err)
		}
		require.Error(t, err)
		assertNotRegistered(t, reg, requestedID)
		assertDirAbsent(t, filepath.Join(pluginsDir, requestedID))
		assertDirAbsent(t, filepath.Join(pluginsDir, signedFrontendPluginID))
	})

	t.Run("grafana-signed frontend archive is not installed when only the version differs", func(t *testing.T) {
		pluginsDir := t.TempDir()
		archive := filepath.Join(t.TempDir(), "frontend.zip")
		downloadFile(t, signedFrontendDownload, archive)

		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(archive))
		err := inst.Add(ctx, signedFrontendPluginID, "9.9.9", addOpts(""))

		if loaded, exists := reg.Plugin(ctx, signedFrontendPluginID, ""); exists {
			require.Failf(t, "archive version was installed",
				"requested %s@9.9.9 but registered %s@%s with signature %s (%s); install error=%v",
				signedFrontendPluginID, loaded.ID, loaded.Info.Version, loaded.Signature, loaded.SignatureType, err)
		}
		require.Error(t, err)
		assertDirAbsent(t, filepath.Join(pluginsDir, signedFrontendPluginID))
	})

	t.Run("same frontend archive still installs when the requested id and version match", func(t *testing.T) {
		pluginsDir := t.TempDir()
		archive := filepath.Join(t.TempDir(), "frontend.zip")
		downloadFile(t, signedFrontendDownload, archive)

		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(archive))
		err := inst.Add(ctx, signedFrontendPluginID, signedFrontendVersion, addOpts(""))
		require.NoError(t, err)

		p, exists := reg.Plugin(ctx, signedFrontendPluginID, "")
		require.True(t, exists)
		require.Equal(t, plugins.SignatureStatusValid, p.Signature)
		require.Equal(t, plugins.SignatureTypeGrafana, p.SignatureType)
		require.Equal(t, plugins.ClassExternal, p.Class)
	})

	t.Run("privately signed archive is not installed under its plugin.json id", func(t *testing.T) {
		pluginsDir := t.TempDir()
		const requestedID = "catalog-slug"
		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(zipPluginDir(t, privateSignedPluginDir)))

		err := inst.Add(ctx, requestedID, privateSignedVersion, addOpts(""))

		require.Error(t, err)
		assertNotRegistered(t, reg, privateSignedPluginID)
		assertNotRegistered(t, reg, requestedID)
		assertDirAbsent(t, filepath.Join(pluginsDir, requestedID))
		assertDirAbsent(t, filepath.Join(pluginsDir, privateSignedPluginID))
	})

	t.Run("version mismatch is not installed", func(t *testing.T) {
		pluginsDir := t.TempDir()
		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(zipPluginDir(t, privateSignedPluginDir)))

		err := inst.Add(ctx, privateSignedPluginID, "9.9.9", addOpts(""))

		require.Error(t, err)
		assertNotRegistered(t, reg, privateSignedPluginID)
		assertDirAbsent(t, filepath.Join(pluginsDir, privateSignedPluginID))
	})

	t.Run("url install is not installed under a different plugin.json id", func(t *testing.T) {
		pluginsDir := t.TempDir()
		const requestedID = "catalog-slug"
		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(zipPluginDir(t, privateSignedPluginDir)))

		err := inst.Add(ctx, requestedID, privateSignedVersion, addOpts("https://example.invalid/plugin.zip"))

		require.Error(t, err)
		assertNotRegistered(t, reg, privateSignedPluginID)
		assertNotRegistered(t, reg, requestedID)
		assertDirAbsent(t, filepath.Join(pluginsDir, requestedID))
	})

	t.Run("update does not remove the installed plugin when the archive id differs", func(t *testing.T) {
		pluginsDir := t.TempDir()
		const installedID = "catalog-slug"
		unsigned := zipFiles(t, map[string]string{
			"plugin.json": `{
				"id": "catalog-slug",
				"name": "Catalog",
				"type": "panel",
				"info": {"version": "1.0.0"}
			}`,
			"module.js": "export const plugin = {};\n",
		})
		pluginRepo := repoServing(unsigned)
		inst, reg := newInstallHarness(t, pluginsDir, []string{installedID}, pluginRepo)

		err := inst.Add(ctx, installedID, "1.0.0", addOpts(""))
		require.NoError(t, err)
		installed, exists := reg.Plugin(ctx, installedID, "")
		require.True(t, exists, "unsigned plugin allow-listed by its own id should install")

		marker := filepath.Join(pluginsDir, installedID, "marker.txt")
		require.NoError(t, os.WriteFile(marker, []byte("original"), 0o644))

		signed := zipPluginDir(t, privateSignedPluginDir)
		pluginRepo.GetPluginArchiveInfoFunc = func(context.Context, string, string, repo.CompatOpts) (*repo.PluginArchiveInfo, error) {
			return &repo.PluginArchiveInfo{Version: "2.0.0"}, nil
		}
		pluginRepo.GetPluginArchiveFunc = func(context.Context, string, string, repo.CompatOpts) (*repo.PluginArchive, error) {
			return openZip(signed)
		}

		err = inst.Add(ctx, installedID, "2.0.0", addOpts(""))

		require.Error(t, err)
		still, stillExists := reg.Plugin(ctx, installedID, "")
		require.True(t, stillExists)
		require.Equal(t, installed, still)
		_, markerErr := os.Stat(marker)
		require.NoError(t, markerErr)
		assertNotRegistered(t, reg, privateSignedPluginID)
	})

	t.Run("archive whose plugin.json id is an already loaded core plugin is not extracted", func(t *testing.T) {
		pluginsDir := t.TempDir()
		inst, reg := newInstallHarness(t, pluginsDir, nil, repoServing(zipPluginDir(t, privateSignedPluginDir)))
		core := &plugins.Plugin{
			Class: plugins.ClassCore,
			JSONData: plugins.JSONData{
				ID:   privateSignedPluginID,
				Type: plugins.TypeDataSource,
				Info: plugins.Info{Version: "core"},
			},
		}
		require.NoError(t, reg.Add(ctx, core))

		err := inst.Add(ctx, "catalog-slug", privateSignedVersion, addOpts(""))

		require.Error(t, err)
		got, exists := reg.Plugin(ctx, privateSignedPluginID, "")
		require.True(t, exists)
		require.Equal(t, core, got)
		require.True(t, got.IsCorePlugin())
		assertDirAbsent(t, filepath.Join(pluginsDir, "catalog-slug"))
	})
}

func assertNotRegistered(t *testing.T, reg registry.Service, pluginID string) {
	t.Helper()
	_, exists := reg.Plugin(context.Background(), pluginID, "")
	require.False(t, exists, "plugin %s must not be registered", pluginID)
}

func assertDirAbsent(t *testing.T, path string) {
	t.Helper()
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "install must not leave %s on disk", path)
}

func addOpts(archiveURL string) plugins.AddOpts {
	return plugins.NewAddOpts("10.0.0", runtime.GOOS, runtime.GOARCH, archiveURL)
}

func newInstallHarness(t *testing.T, pluginsDir string, allowUnsigned []string, pluginRepo repo.Service) (*manager.PluginInstaller, registry.Service) {
	t.Helper()

	pCfg := &config.PluginManagementCfg{
		PluginsPaths:         []string{pluginsDir},
		PluginsAllowUnsigned: allowUnsigned,
		// The private fixture's manifest pins this root URL.
		GrafanaAppURL: "http://localhost:3000/",
	}
	reg := registry.NewInMemory()
	proc := process.ProvideService()
	sig := signature.ProvideService(pCfg, statickey.New())

	disc := discovery.New(pCfg, discovery.Opts{
		FilterFuncs: []discovery.FilterFunc{
			discovery.NewPermittedPluginTypesFilterStep([]plugins.Type{
				plugins.TypeDataSource, plugins.TypeApp, plugins.TypePanel,
			}),
			func(ctx context.Context, _ plugins.Class, bundles []*plugins.FoundBundle) ([]*plugins.FoundBundle, error) {
				return pipeline.NewDuplicatePluginIDFilterStep(reg).Filter(ctx, bundles)
			},
		},
	})
	boot := bootstrap.New(pCfg, bootstrap.Opts{
		ConstructFunc: bootstrap.DefaultConstructFunc(pCfg, sig, pluginassets.NewLocalProvider()),
		DecorateFuncs: bootstrap.DefaultDecorateFuncs(pCfg, pluginscdn.ProvideService(pCfg)),
	})
	valid := validation.New(pCfg, validation.Opts{
		ValidateFuncs: []validation.ValidateFunc{
			validation.SignatureValidationStep(signature.NewValidator(signature.NewUnsignedAuthorizer(pCfg))),
			validation.ModuleJSValidationStep(),
			validation.AngularDetectionStep(pCfg, angularinspector.NewStaticInspector()),
		},
	})
	init := initialization.New(pCfg, initialization.Opts{
		InitializeFuncs: []initialization.InitializeFunc{
			initialization.BackendClientInitStep(envvars.DefaultProvider(), provider.New(), pluginfakes.InitializeNoopTracerForTest()),
			initialization.BackendProcessStartStep(proc),
			initialization.PluginRegistrationStep(reg),
		},
	})
	term, err := termination.New(pCfg, termination.Opts{
		TerminateFuncs: []termination.TerminateFunc{
			termination.BackendProcessTerminatorStep(proc),
			termination.DeregisterStep(reg),
		},
	})
	require.NoError(t, err)

	l := loader.New(pCfg, disc, boot, valid, init, term, pluginerrs.ProvideErrorTracker())
	inst := manager.New(
		pCfg,
		reg,
		l,
		pluginRepo,
		storage.FileSystem(log.NewTestPrettyLogger(), pluginsDir),
		storage.SimpleDirNameGeneratorFunc,
		&pluginfakes.FakeAuthService{},
		&pluginfakes.FakeRBACCleaner{},
	)
	return inst, reg
}

func zipFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "plugin.zip")
	f, err := os.Create(dst)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	for name, contents := range files {
		w, err := zw.Create("build/" + name)
		require.NoError(t, err)
		_, err = io.WriteString(w, contents)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
	return dst
}

func zipPluginDir(t *testing.T, dir string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "plugin.zip")
	f, err := os.Create(dst)
	require.NoError(t, err)

	zw := zip.NewWriter(f)
	err = filepath.Walk(dir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		w, err := zw.Create("build/" + filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = w.Write(contents)
		return err
	})
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
	require.NoError(t, err)
	return dst
}

func openZip(path string) (*repo.PluginArchive, error) {
	rc, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	return &repo.PluginArchive{File: rc}, nil
}

func repoServing(archivePath string) *pluginfakes.FakePluginRepo {
	open := func() (*repo.PluginArchive, error) {
		return openZip(archivePath)
	}
	return &pluginfakes.FakePluginRepo{
		GetPluginArchiveFunc: func(context.Context, string, string, repo.CompatOpts) (*repo.PluginArchive, error) {
			return open()
		},
		GetPluginArchiveByURLFunc: func(context.Context, string, repo.CompatOpts) (*repo.PluginArchive, error) {
			return open()
		},
		GetPluginArchiveInfoFunc: func(context.Context, string, string, repo.CompatOpts) (*repo.PluginArchiveInfo, error) {
			return &repo.PluginArchiveInfo{Version: "9.9.9"}, nil
		},
	}
}

func downloadFile(t *testing.T, rawURL, dst string) {
	t.Helper()
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(rawURL)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	f, err := os.Create(dst)
	require.NoError(t, err)
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	require.NoError(t, err)
}
