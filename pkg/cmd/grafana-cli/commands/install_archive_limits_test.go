package commands

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/cmd/grafana-cli/services"
)

// Ceilings shared with pkg/plugins/storage/fs_archive_limits_test.go. The CLI
// installer extracts through storage.FS.Extract and must stop at the same point.
const (
	maxPluginArchiveEntries           = 10000
	maxPluginArchiveDecompressedBytes = 256 << 20
)

func TestInstallPluginRejectsArchivePastEntryCeiling(t *testing.T) {
	services.Init("10.0.0", false, false)

	pluginID := "cli-entry-bomb"
	pluginsDir := t.TempDir()
	zipPath := filepath.Join(t.TempDir(), "too-many.zip")
	writeCLIArchive(t, zipPath, pluginID, maxPluginArchiveEntries+1)

	peakFiles := watchRegularFiles(pluginsDir)
	err := installPlugin(context.Background(), pluginID, "1.0.0", pluginInstallOpts{
		pluginURL: zipPath,
		pluginDir: pluginsDir,
	})
	if err == nil {
		t.Error("CLI install extracted an archive past the entry ceiling")
	}
	if got := peakFiles(); got > maxPluginArchiveEntries {
		t.Errorf("CLI install created %d files, ceiling is %d", got, maxPluginArchiveEntries)
	}

	_, statErr := os.Lstat(filepath.Join(pluginsDir, pluginID))
	if !os.IsNotExist(statErr) {
		t.Errorf("CLI install left a rejected archive at %s: %v", filepath.Join(pluginsDir, pluginID), statErr)
	}
}

func TestInstallPluginRejectsArchivePastDecompressedByteCeiling(t *testing.T) {
	services.Init("10.0.0", false, false)

	pluginID := "cli-byte-bomb"
	pluginsDir := t.TempDir()
	zipPath := filepath.Join(t.TempDir(), "over-ceiling.zip")
	writeCLIByteBomb(t, zipPath, pluginID, int64(maxPluginArchiveDecompressedBytes+1))

	peakBytes := watchRegularBytes(pluginsDir)
	err := installPlugin(context.Background(), pluginID, "1.0.0", pluginInstallOpts{
		pluginURL: zipPath,
		pluginDir: pluginsDir,
	})
	if err == nil {
		t.Error("CLI install extracted an archive past the decompressed byte ceiling")
	}
	if got := peakBytes(); got > maxPluginArchiveDecompressedBytes {
		t.Errorf("CLI install wrote %d decompressed bytes, ceiling is %d", got, maxPluginArchiveDecompressedBytes)
	}

	_, statErr := os.Lstat(filepath.Join(pluginsDir, pluginID))
	if !os.IsNotExist(statErr) {
		t.Errorf("CLI install left a rejected archive at %s: %v", filepath.Join(pluginsDir, pluginID), statErr)
	}
}

func writeCLIArchive(t *testing.T, zipPath, pluginID string, files int) {
	t.Helper()

	f, err := os.Create(zipPath) //nolint:gosec // test archive
	require.NoError(t, err)

	zw := zip.NewWriter(f)
	body := fmt.Sprintf(`{"id":%q,"type":"panel","name":"CLI Cap","info":{"version":"1.0.0"}}`, pluginID)
	w, err := zw.Create(pluginID + "/plugin.json")
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)

	for i := 1; i < files; i++ {
		h := &zip.FileHeader{Name: fmt.Sprintf("%s/files/%05d.txt", pluginID, i), Method: zip.Store}
		w, err = zw.CreateHeader(h)
		require.NoError(t, err)
		_, err = w.Write([]byte("x"))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
}

func writeCLIByteBomb(t *testing.T, zipPath, pluginID string, payload int64) {
	t.Helper()

	f, err := os.Create(zipPath) //nolint:gosec // test archive
	require.NoError(t, err)

	zw := zip.NewWriter(f)
	h := &zip.FileHeader{Name: pluginID + "/payload.bin", Method: zip.Deflate}
	w, err := zw.CreateHeader(h)
	require.NoError(t, err)

	buf := make([]byte, 1<<20)
	var written int64
	for written < payload {
		n := int64(len(buf))
		if payload-written < n {
			n = payload - written
		}
		_, err = w.Write(buf[:n])
		require.NoError(t, err)
		written += n
	}

	body := fmt.Sprintf(`{"id":%q,"type":"panel","name":"CLI Cap","info":{"version":"1.0.0"}}`, pluginID)
	jw, err := zw.Create(pluginID + "/plugin.json")
	require.NoError(t, err)
	_, err = jw.Write([]byte(body))
	require.NoError(t, err)

	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
}

func watchRegularFiles(root string) func() int64 {
	return watchTree(root, func(info os.FileInfo, snap *treeSnap) {
		if info.Mode().IsRegular() {
			snap.files++
		}
	})
}

func watchRegularBytes(root string) func() int64 {
	return watchTree(root, func(info os.FileInfo, snap *treeSnap) {
		if info.Mode().IsRegular() {
			snap.bytes += info.Size()
		}
	})
}

type treeSnap struct {
	bytes int64
	files int64
}

func watchTree(root string, accumulate func(os.FileInfo, *treeSnap)) func() int64 {
	var maxSeen atomic.Int64
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		sample := func() {
			var snap treeSnap
			_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return nil
				}
				accumulate(info, &snap)
				return nil
			})
			seen := snap.files
			if snap.bytes > seen {
				seen = snap.bytes
			}
			for {
				cur := maxSeen.Load()
				if seen <= cur || maxSeen.CompareAndSwap(cur, seen) {
					return
				}
			}
		}
		for {
			select {
			case <-done:
				sample()
				return
			case <-ticker.C:
				sample()
			}
		}
	}()
	return func() int64 {
		close(done)
		<-finished
		return maxSeen.Load()
	}
}
