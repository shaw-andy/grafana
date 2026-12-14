package manager

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	_ "github.com/grafana/grafana/pkg/api/response" // linkname target for web handler wrapping
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/repo"
	"github.com/grafana/grafana/pkg/plugins/storage"
	"github.com/grafana/grafana/pkg/web"
)

const (
	catalogPluginID = "grafana-clock-panel"
	leafPluginID    = "leaf-plugin"
	installVersion  = "1.0.0"
	sentinelName    = "sentinel.txt"
	sentinelBody    = "do-not-delete"
	payloadName     = "payload.txt"
)

// TestInstallRejectsPluginIDThatEscapesPluginsDirectory installs through the
// HTTP route, the catalog client, and the filesystem extractor. The plugin id
// is one percent-encoded path segment. After the router decodes it, parent
// directory references still name a real catalog plugin, and on disk they
// leave the plugins directory.
func TestInstallRejectsPluginIDThatEscapesPluginsDirectory(t *testing.T) {
	catalog := newCatalogServer(t, map[string][]byte{
		catalogPluginID: pluginArchive(t, catalogPluginID, nil),
	})

	// Matched to the /api/plugins catalog prefix. Extra parent segments collapse
	// at the root of that URL and still climb from the plugins directory.
	ids := []string{
		"../../api/plugins/" + catalogPluginID,
		"../../../../api/plugins/" + catalogPluginID,
	}
	for _, pluginID := range ids {
		t.Run(pluginID, func(t *testing.T) {
			root, pluginsDir, sentinel := outsidePluginsDir(t, pluginID)
			loaded, err := installThroughRouter(t, catalog.URL, pluginsDir, pluginID, installVersion)
			t.Logf("install error: %v", err)
			t.Logf("loaded paths: %v", loaded)
			assertInstallStayedInPluginsDir(t, root, pluginsDir, sentinel, loaded)
		})
	}
}

// TestInstallRejectsDependencyIDThatEscapesPluginsDirectory covers a dependency
// id read from the installed archive's plugin.json. The parent id is one path
// segment; the dependency id is not.
func TestInstallRejectsDependencyIDThatEscapesPluginsDirectory(t *testing.T) {
	depID := "../../api/plugins/" + leafPluginID
	catalog := newCatalogServer(t, map[string][]byte{
		"safe-panel": pluginArchive(t, "safe-panel", []string{depID}),
		leafPluginID: pluginArchive(t, leafPluginID, nil),
	})

	root, pluginsDir, sentinel := outsidePluginsDir(t, depID)
	inst, loaded := newInstaller(t, catalog.URL, pluginsDir)
	err := inst.Add(context.Background(), "safe-panel", installVersion, installOpts())
	t.Logf("install error: %v", err)
	t.Logf("loaded paths: %v", *loaded)
	assertInstallStayedInPluginsDir(t, root, pluginsDir, sentinel, *loaded)
}

func outsidePluginsDir(t *testing.T, pluginID string) (root, pluginsDir, sentinel string) {
	t.Helper()

	root = t.TempDir()
	pluginsDir = filepath.Join(root, "var", "lib", "grafana", "plugins")
	require.NoError(t, os.MkdirAll(pluginsDir, 0o750))

	outside := filepath.Clean(filepath.Join(pluginsDir, pluginID))
	require.Falsef(t, pathInside(pluginsDir, outside), "fixture id %q does not leave %s", pluginID, pluginsDir)
	require.Truef(t, pathInside(root, outside), "fixture escaped to %s, outside the temp root %s", outside, root)

	sentinel = filepath.Join(outside, sentinelName)
	require.NoError(t, os.MkdirAll(outside, 0o750))
	require.NoError(t, os.WriteFile(sentinel, []byte(sentinelBody), 0o600))
	return root, pluginsDir, sentinel
}

func assertInstallStayedInPluginsDir(t *testing.T, root, pluginsDir, sentinel string, loaded []string) {
	t.Helper()

	got, err := os.ReadFile(sentinel)
	require.NoErrorf(t, err, "install removed %s, which is outside the plugins directory", sentinel)
	require.Equalf(t, sentinelBody, string(got), "install replaced %s, which is outside the plugins directory", sentinel)

	require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || (d.Name() != payloadName && d.Name() != "plugin.json") {
			return nil
		}
		if !pathInside(pluginsDir, path) {
			t.Errorf("install wrote %s outside the plugins directory", path)
		}
		return nil
	}))

	for _, path := range loaded {
		if !pathInside(pluginsDir, path) {
			t.Errorf("install loaded a plugin from %s, which is outside the plugins directory", path)
		}
	}
}

func installThroughRouter(t *testing.T, catalogURL, pluginsDir, pluginID, version string) ([]string, error) {
	t.Helper()

	inst, loaded := newInstaller(t, catalogURL, pluginsDir)
	m := web.New()
	m.Post("/api/plugins/:pluginId/install", func(c *web.Context) {
		id := web.Params(c.Req)[":pluginId"]
		var body struct {
			Version string `json:"version"`
		}
		if err := json.NewDecoder(c.Req.Body).Decode(&body); err != nil && err != io.EOF {
			http.Error(c.Resp, err.Error(), http.StatusBadRequest)
			return
		}
		if err := inst.Add(c.Req.Context(), id, body.Version, installOpts()); err != nil {
			http.Error(c.Resp, err.Error(), http.StatusInternalServerError)
			return
		}
		c.Resp.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)

	// One path segment. The router decodes the encoded slashes into the plugin id.
	reqURL := srv.URL + "/api/plugins/" + strings.ReplaceAll(pluginID, "/", "%2F") + "/install"
	req, err := http.NewRequest(http.MethodPost, reqURL, strings.NewReader(fmt.Sprintf(`{"version":%q}`, version)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	if resp.StatusCode != http.StatusOK {
		return *loaded, fmt.Errorf("status %d: %s", resp.StatusCode, respBody)
	}
	return *loaded, nil
}

func newInstaller(t *testing.T, catalogURL, pluginsDir string) (*PluginInstaller, *[]string) {
	t.Helper()

	loaded := &[]string{}
	loader := &pluginfakes.FakeLoader{
		LoadFunc: func(_ context.Context, src plugins.PluginSource) ([]*plugins.Plugin, error) {
			if local, ok := src.(*sources.LocalSource); ok {
				*loaded = append(*loaded, local.Paths()...)
			}
			return nil, nil
		},
	}
	pluginRepo := repo.NewManager(repo.ManagerCfg{
		BaseURL: catalogURL + "/api/plugins",
		Logger:  log.NewTestPrettyLogger(),
	})
	fs := storage.FileSystem(log.NewTestPrettyLogger(), pluginsDir)
	inst := New(
		&config.PluginManagementCfg{},
		pluginfakes.NewFakePluginRegistry(),
		loader,
		pluginRepo,
		fs,
		storage.SimpleDirNameGeneratorFunc,
		&pluginfakes.FakeAuthService{},
		&pluginfakes.FakeRBACCleaner{},
	)
	return inst, loaded
}

func installOpts() plugins.AddOpts {
	return plugins.NewAddOpts("10.0.0", runtime.GOOS, runtime.GOARCH, "")
}

func pathInside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type catalogPlugin struct {
	sum string
	zip []byte
}

func newCatalogServer(t *testing.T, archives map[string][]byte) *httptest.Server {
	t.Helper()

	arch := strings.ToLower(runtime.GOOS) + "-" + runtime.GOARCH
	pluginsByID := make(map[string]catalogPlugin, len(archives))
	for id, archive := range archives {
		sum := sha256.Sum256(archive)
		pluginsByID[id] = catalogPlugin{
			zip: archive,
			sum: hex.EncodeToString(sum[:]),
		}
	}

	mux := http.NewServeMux()
	for id, plugin := range pluginsByID {
		versionBody := fmt.Sprintf(`{"version":%q,"status":"active","isCompatible":true,"packages":{%q:{"sha256":%q}}}`, installVersion, arch, plugin.sum)
		listBody := fmt.Sprintf(`{"items":[%s]}`, versionBody)
		pluginID := id
		zipBytes := plugin.zip

		mux.HandleFunc("/api/plugins/"+pluginID+"/versions/"+installVersion, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, versionBody)
		})
		mux.HandleFunc("/api/plugins/"+pluginID+"/versions", func(w http.ResponseWriter, r *http.Request) {
			// The version document is also registered at the longer path. Serve the
			// listing only for the collection itself; a trailing slash is the download's sibling.
			if strings.TrimRight(r.URL.Path, "/") != "/api/plugins/"+pluginID+"/versions" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, listBody)
		})
		mux.HandleFunc("/api/plugins/"+pluginID+"/versions/"+installVersion+"/download", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(zipBytes)
		})
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func pluginArchive(t *testing.T, id string, dependencyIDs []string) []byte {
	t.Helper()

	deps := make([]plugins.Dependency, 0, len(dependencyIDs))
	for _, depID := range dependencyIDs {
		deps = append(deps, plugins.Dependency{ID: depID, Type: "panel", Name: depID})
	}
	meta := plugins.JSONData{
		ID:   id,
		Type: plugins.TypePanel,
		Info: plugins.Info{Version: installVersion},
		Dependencies: plugins.Dependencies{
			Plugins: deps,
		},
	}
	raw, err := json.Marshal(meta)
	require.NoError(t, err)

	// Catalog archives nest files under one directory. Extraction rewrites that
	// directory to the requested plugin id, which is the path the install uses.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeZipFile(t, zw, id+"/plugin.json", raw)
	writeZipFile(t, zw, id+"/"+payloadName, []byte("payload"))
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func writeZipFile(t *testing.T, zw *zip.Writer, name string, body []byte) {
	t.Helper()
	w, err := zw.Create(name)
	require.NoError(t, err)
	_, err = w.Write(body)
	require.NoError(t, err)
}
