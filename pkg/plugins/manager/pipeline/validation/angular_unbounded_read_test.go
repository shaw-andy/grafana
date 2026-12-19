package validation

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/manager/loader/angular/angularinspector"
)

// moduleJSBytes is large enough that one in-memory copy during plugin startup
// can exhaust the process. The file is a pipe so the read can be held open
// after these bytes have been consumed and before end of file.
const moduleJSBytes = 16 << 20

func TestExternalPluginAngularDetectionDoesNotBufferEntireModuleJS(t *testing.T) {
	dir := t.TempDir()
	modulePath := filepath.Join(dir, "module.js")
	require.NoError(t, unix.Mkfifo(modulePath, 0o600))

	fs, err := plugins.NewStaticFS(plugins.NewLocalFS(dir))
	require.NoError(t, err)
	plugin := &plugins.Plugin{
		JSONData: plugins.JSONData{ID: "ext-plugin", Info: plugins.Info{Version: "1.0.0"}},
		Class:    plugins.ClassExternal,
		FS:       fs,
	}

	release := make(chan struct{})
	wrote := make(chan struct{})
	writeErr := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(modulePath, os.O_WRONLY, 0)
		if err != nil {
			writeErr <- err
			return
		}
		defer f.Close()

		buf := make([]byte, 32<<10)
		remaining := moduleJSBytes
		for remaining > 0 {
			n := len(buf)
			if remaining < n {
				n = remaining
			}
			if _, err := f.Write(buf[:n]); err != nil {
				writeErr <- err
				return
			}
			remaining -= n
		}
		close(wrote)
		<-release
	}()

	before := heapAllocated()
	done := make(chan error, 1)
	go func() {
		// AngularDetectionStep is the startup check for external plugins. It calls
		// PatternsListInspector.Inspect, which reads module.js.
		validate := AngularDetectionStep(&config.PluginManagementCfg{}, angularinspector.NewStaticInspector())
		done <- validate(context.Background(), plugin)
	}()

	select {
	case err := <-writeErr:
		t.Fatalf("write module.js: %v", err)
	case err := <-done:
		if err != nil {
			t.Fatalf("angular detection failed before module.js could be read: %v", err)
		}
		// Returned without end-of-file. The scan stopped on its own.
		return
	case <-wrote:
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for module.js to be read")
	}

	// The detector is blocked in the read and still holds whatever it buffered.
	growth := retainedHeap(before)
	if growth > moduleJSBytes/2 {
		t.Fatalf("angular detection retained %d bytes while reading a %d byte module.js", growth, moduleJSBytes)
	}

	close(release)
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("angular detection did not finish after module.js was closed")
	}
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
