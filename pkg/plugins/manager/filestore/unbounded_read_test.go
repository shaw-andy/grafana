package filestore_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/filestore"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
)

// pluginAssetSize is large enough that keeping one private copy per request
// exhausts a Grafana process when several reads are in flight together.
const pluginAssetSize = 32 << 20

func TestFileDoesNotRetainEntirePluginAsset(t *testing.T) {
	dir := t.TempDir()
	assetName := backendExecutableName("gpx")
	createSparseFile(t, filepath.Join(dir, assetName), pluginAssetSize)

	fs, err := plugins.NewStaticFS(plugins.NewLocalFS(dir))
	require.NoError(t, err)

	plugin := &plugins.Plugin{
		JSONData: plugins.JSONData{
			ID:         "gpx",
			Type:       plugins.TypeDataSource,
			Executable: "gpx",
			Info:       plugins.Info{Version: "1.0.0"},
		},
		Class: plugins.ClassExternal,
		FS:    fs,
	}
	reg := registry.NewInMemory()
	require.NoError(t, reg.Add(context.Background(), plugin))

	got, err := filestore.ProvideService(reg).File(context.Background(), plugin.ID, plugin.Info.Version, assetName)
	if err != nil {
		return
	}
	if len(got.Content) > pluginAssetSize/2 {
		t.Fatalf("plugin file store retained %d bytes of a %d byte plugin file", len(got.Content), pluginAssetSize)
	}
}

func backendExecutableName(base string) string {
	ext := ""
	if strings.ToLower(runtime.GOOS) == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("%s_%s_%s%s", base, strings.ToLower(runtime.GOOS), strings.ToLower(runtime.GOARCH), ext)
}

func createSparseFile(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(size))
	require.NoError(t, f.Close())
}
