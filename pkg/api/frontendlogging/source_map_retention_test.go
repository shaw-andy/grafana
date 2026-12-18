package frontendlogging

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/webassets"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/setting"
)

// distinctMissFrames builds stack frames whose filenames do not name a source map.
func distinctMissFrames(count, width int) ([]Frame, int) {
	frames := make([]Frame, count)
	submitted := 0
	pad := strings.Repeat("a", width)
	for i := range frames {
		filename := "https://browser.example/stack/" + strconv.Itoa(i) + "/" + pad
		frames[i] = Frame{Filename: filename, Function: "fn", Lineno: 1, Colno: 1}
		submitted += len(filename)
	}
	return frames, submitted
}

func retainFilenameBytes(store *SourceMapStore) int {
	store.Lock()
	defer store.Unlock()
	total := 0
	for filename := range store.cache {
		total += len(filename)
	}
	return total
}

func resolveFrames(t *testing.T, store *SourceMapStore, frames []Frame) {
	t.Helper()
	got := TransformException(context.Background(), &Exception{
		Type:       "Error",
		Value:      "boom",
		Stacktrace: &Stacktrace{Frames: frames},
	}, store)
	require.NotNil(t, got)
	require.Len(t, got.Stacktrace.Frames, len(frames))
}

// TestSourceMapStoreDoesNotKeepEveryMissFilename records the security property
// that distinct stack-frame filenames which do not match a source map must not
// all remain in process memory. A fixed-size cache stays flat as the input
// grows; an unbounded map grows in step with it.
func TestSourceMapStoreDoesNotKeepEveryMissFilename(t *testing.T) {
	newStore := func() *SourceMapStore {
		return NewSourceMapStore(&setting.Cfg{StaticRootPath: t.TempDir()}, emptyRoutes{}, func(string, string) ([]byte, error) {
			return nil, os.ErrNotExist
		})
	}

	smallFrames, _ := distinctMissFrames(200, 128)
	largeFrames, largeSubmitted := distinctMissFrames(4000, 128)

	smallStore := newStore()
	resolveFrames(t, smallStore, smallFrames)
	smallRetained := retainFilenameBytes(smallStore)

	largeStore := newStore()
	resolveFrames(t, largeStore, largeFrames)
	largeRetained := retainFilenameBytes(largeStore)

	// Filenames under the build and plugin prefixes are looked up on disk and,
	// when the file is absent, still go through the same cache.
	root := t.TempDir()
	lookupStore := NewSourceMapStore(&setting.Cfg{StaticRootPath: root}, routes{{
		PluginID:  "demo",
		Directory: filepath.Join(root, "plugin"),
	}}, ReadSourceMapFromFS)
	resolveFrames(t, lookupStore, []Frame{
		{Filename: "http://localhost:3000/public/build/missing-chunk.js", Lineno: 1, Colno: 1},
		{Filename: "http://localhost:3000/public/plugins/demo/module.js", Lineno: 1, Colno: 1},
	})

	// Headroom covers a small fixed cache. Linear growth means every miss is kept.
	const headroom = 64 << 10
	if largeRetained > smallRetained*4+headroom {
		t.Fatalf("source map cache retained %d bytes after %d distinct misses and %d bytes after a much smaller batch (%d bytes submitted in the larger batch); misses are kept for the life of the process",
			largeRetained, len(largeFrames), smallRetained, largeSubmitted)
	}
}

type emptyRoutes struct{}

func (emptyRoutes) Routes(context.Context) []*plugins.StaticRoute { return nil }

type routes []*plugins.StaticRoute

func (r routes) Routes(context.Context) []*plugins.StaticRoute { return r }

// TestSourceMapReadDoesNotBlockOtherLookups checks that resolving one file
// cannot stall resolution of every other filename. The production reader is
// http.Dir, which opens the mapped path with a blocking os.Open. A FIFO never
// completes that open until a writer connects, so a process-wide lock held
// across the read stalls a second filename.
func TestSourceMapReadDoesNotBlockOtherLookups(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, webassets.BuildDir, "slow.js.map")
	require.NoError(t, os.MkdirAll(filepath.Dir(fifo), 0o755))
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))

	store := NewSourceMapStore(&setting.Cfg{StaticRootPath: root}, emptyRoutes{}, ReadSourceMapFromFS)

	go func() {
		_, _ = store.resolveSourceLocation(context.Background(), Frame{
			Filename: "http://localhost:3000/public/build/slow.js",
			Lineno:   1,
			Colno:    1,
		})
	}()

	t.Cleanup(func() {
		// Opening the write end unblocks the reader. Non-blocking so cleanup
		// cannot wait if the reader never arrived.
		w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = w.Close()
		}
	})

	waitUntilSourceMapReadBlocks(t)

	otherDone := make(chan struct{})
	go func() {
		defer close(otherDone)
		_, _ = store.resolveSourceLocation(context.Background(), Frame{
			Filename: "https://browser.example/other.js",
			Lineno:   1,
			Colno:    1,
		})
	}()

	select {
	case <-otherDone:
	case <-time.After(time.Second):
		t.Fatal("resolving one source map held the store lock while the file was still opening, so another filename could not be resolved")
	}
}

func waitUntilSourceMapReadBlocks(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 2<<20)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		stack := string(buf[:n])
		if strings.Contains(stack, "ReadSourceMapFromFS") ||
			(strings.Contains(stack, "getSourceMap") && strings.Contains(stack, ".Open")) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for a source map read to block inside the store")
}
