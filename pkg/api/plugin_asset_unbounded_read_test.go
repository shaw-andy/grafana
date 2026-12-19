package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/manager/filestore"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/pluginscdn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

func TestPublicPluginAssetSlowClientsDoNotRetainFullCopies(t *testing.T) {
	const assetSize = 32 << 20
	const inflight = 2

	dir := t.TempDir()
	assetName := backendExecutableName("gpx")
	createSparseFile(t, filepath.Join(dir, assetName), assetSize)

	fs, err := plugins.NewStaticFS(plugins.NewLocalFS(dir))
	require.NoError(t, err)
	plugin := createPlugin(plugins.JSONData{
		ID:         "gpx",
		Type:       plugins.TypeDataSource,
		Executable: "gpx",
		Info:       plugins.Info{Version: "1.0.0"},
	}, plugins.ClassExternal, fs)
	reg := &pluginfakes.FakePluginRegistry{Store: map[string]*plugins.Plugin{plugin.ID: plugin}}

	cfg := setting.NewCfg()
	store, err := pluginstore.NewPluginStoreForTest(reg, &pluginfakes.FakeLoader{}, &pluginfakes.FakeSourceRegistry{})
	require.NoError(t, err)

	hs := HTTPServer{
		Cfg:               cfg,
		pluginStore:       store,
		pluginFileStore:   filestore.ProvideService(reg),
		log:               log.NewNopLogger(),
		pluginsCDNService: pluginscdn.ProvideService(&config.PluginManagementCfg{}),
	}

	// Authentication fails closed as it does when anonymous access is disabled
	// and the caller presents no credentials. This route still has to serve assets.
	ctxHdlr := contexthandler.ProvideService(cfg, &authntest.FakeService{
		ExpectedErr: errors.New("no credentials"),
	}, featuremgmt.WithFeatures())
	mux := web.New()
	mux.Use(ctxHdlr.Middleware)
	mux.Get("/public/plugins/:pluginId/*", func(c *contextmodel.ReqContext) {
		hs.getPluginAssets(c)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DisableCompression: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					// A tiny receive buffer stalls the server once it has written
					// past the socket window, while the handler is still in the request.
					_ = tc.SetReadBuffer(2048)
				}
				return conn, nil
			},
		},
	}

	assetURL := srv.URL + "/public/plugins/gpx/" + assetName
	before := heapAllocated()
	responses := make([]*http.Response, 0, inflight)
	t.Cleanup(func() {
		for _, resp := range responses {
			_ = resp.Body.Close()
		}
	})

	for range inflight {
		req, err := http.NewRequest(http.MethodGet, assetURL, nil)
		require.NoError(t, err)
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := client.Do(req)
		require.NoError(t, err)
		responses = append(responses, resp)
		// Leave the body unread so the handler stays on the stack for a slow client.
		_, _ = resp.Body.Read([]byte{0})
	}

	growth := retainedHeap(before)
	t.Logf("retained %d bytes for %d-byte asset across %d in-flight responses", growth, assetSize, inflight)
	if growth > assetSize/2 {
		t.Fatalf("unauthenticated in-flight plugin asset responses retained %d bytes for a %d byte file across %d requests", growth, assetSize, inflight)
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

func heapAllocated() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.Alloc
}

func retainedHeap(before uint64) uint64 {
	after := heapAllocated()
	if after < before {
		return 0
	}
	return after - before
}
