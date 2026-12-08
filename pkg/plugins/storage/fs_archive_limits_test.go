package storage

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/plugins/log"
)

// Ceilings plugin archive extraction must enforce. An archive at either ceiling
// is installed. An archive past either ceiling is rejected before extraction
// writes the excess to disk, and a rejected install leaves no directory behind.
const (
	maxPluginArchiveEntries           = 10000
	maxPluginArchiveDecompressedBytes = 256 << 20
)

func TestExtractAllowsArchiveAtByteCeiling(t *testing.T) {
	pluginID := "byte-ceiling-panel"
	jsonBody := pluginJSON(pluginID)
	payload := int64(maxPluginArchiveDecompressedBytes - len(jsonBody))
	require.Positive(t, payload)

	pluginsDir := t.TempDir()
	archive := writeArchive(t, filepath.Join(t.TempDir(), "at-ceiling.zip"), []archiveMember{
		{name: pluginID + "/payload.bin", method: zip.Deflate, body: zeros(payload)},
		{name: pluginID + "/plugin.json", method: zip.Store, body: strings.NewReader(jsonBody)},
	})

	fs := FileSystem(log.NewTestPrettyLogger(), pluginsDir)
	extracted, err := fs.Extract(context.Background(), pluginID, SimpleDirNameGeneratorFunc, archive)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(pluginsDir, pluginID), extracted.Path)

	info, err := os.Stat(filepath.Join(extracted.Path, "payload.bin"))
	require.NoError(t, err)
	require.Equal(t, payload, info.Size())
}

func TestExtractRejectsArchivePastDecompressedByteCeiling(t *testing.T) {
	pluginID := "byte-bomb-panel"
	// One byte over the ceiling before plugin.json is counted, so every way of
	// summing decompressed bytes is past the ceiling.
	payload := int64(maxPluginArchiveDecompressedBytes + 1)

	pluginsDir := t.TempDir()
	archive := writeArchive(t, filepath.Join(t.TempDir(), "over-ceiling.zip"), []archiveMember{
		{name: pluginID + "/payload.bin", method: zip.Deflate, body: zeros(payload)},
		{name: pluginID + "/plugin.json", method: zip.Store, body: strings.NewReader(pluginJSON(pluginID))},
	})

	peakBytes, _, stop := watchTree(pluginsDir)
	fs := FileSystem(log.NewTestPrettyLogger(), pluginsDir)
	_, err := fs.Extract(context.Background(), pluginID, SimpleDirNameGeneratorFunc, archive)
	stop()

	if err == nil {
		t.Error("archive past the decompressed byte ceiling was extracted")
	}
	if got := peakBytes.Load(); got > maxPluginArchiveDecompressedBytes {
		t.Errorf("extraction wrote %d decompressed bytes, ceiling is %d", got, maxPluginArchiveDecompressedBytes)
	}
	_, statErr := os.Lstat(filepath.Join(pluginsDir, pluginID))
	if !os.IsNotExist(statErr) {
		t.Errorf("rejected archive left %s behind: %v", pluginID, statErr)
	}
}

func TestExtractAllowsArchiveAtEntryCeiling(t *testing.T) {
	pluginID := "entry-ceiling-panel"
	members := make([]archiveMember, 0, maxPluginArchiveEntries)
	members = append(members, archiveMember{
		name: pluginID + "/plugin.json", method: zip.Store, body: strings.NewReader(pluginJSON(pluginID)),
	})
	for i := 1; i < maxPluginArchiveEntries; i++ {
		members = append(members, archiveMember{
			name:   fmt.Sprintf("%s/files/%05d.txt", pluginID, i),
			method: zip.Store,
			body:   strings.NewReader("x"),
		})
	}
	require.Len(t, members, maxPluginArchiveEntries)

	pluginsDir := t.TempDir()
	archive := writeArchive(t, filepath.Join(t.TempDir(), "entries.zip"), members)
	fs := FileSystem(log.NewTestPrettyLogger(), pluginsDir)
	extracted, err := fs.Extract(context.Background(), pluginID, SimpleDirNameGeneratorFunc, archive)
	require.NoError(t, err)

	got, usageErr := treeUsage(extracted.Path)
	require.NoError(t, usageErr)
	require.Equal(t, int64(maxPluginArchiveEntries), got.files)
}

func TestExtractRejectsArchivePastEntryCeiling(t *testing.T) {
	pluginID := "entry-bomb-panel"
	members := make([]archiveMember, 0, maxPluginArchiveEntries+1)
	members = append(members, archiveMember{
		name: pluginID + "/plugin.json", method: zip.Store, body: strings.NewReader(pluginJSON(pluginID)),
	})
	for i := 1; i < maxPluginArchiveEntries+1; i++ {
		members = append(members, archiveMember{
			name:   fmt.Sprintf("%s/files/%05d.txt", pluginID, i),
			method: zip.Store,
			body:   strings.NewReader("x"),
		})
	}
	require.Len(t, members, maxPluginArchiveEntries+1)

	pluginsDir := t.TempDir()
	archive := writeArchive(t, filepath.Join(t.TempDir(), "too-many.zip"), members)

	_, peakFiles, stop := watchTree(pluginsDir)
	fs := FileSystem(log.NewTestPrettyLogger(), pluginsDir)
	_, err := fs.Extract(context.Background(), pluginID, SimpleDirNameGeneratorFunc, archive)
	stop()

	if err == nil {
		t.Error("archive past the entry ceiling was extracted")
	}
	if got := peakFiles.Load(); got > maxPluginArchiveEntries {
		t.Errorf("extraction created %d files, ceiling is %d", got, maxPluginArchiveEntries)
	}
	_, statErr := os.Lstat(filepath.Join(pluginsDir, pluginID))
	if !os.IsNotExist(statErr) {
		t.Errorf("rejected archive left %s behind: %v", pluginID, statErr)
	}
}

func TestExtractRemovesInstallWhenPluginJSONMissing(t *testing.T) {
	pluginID := "missing-json-panel"
	pluginsDir := t.TempDir()
	archive := writeArchive(t, filepath.Join(t.TempDir(), "no-json.zip"), []archiveMember{
		{name: pluginID + "/readme.txt", method: zip.Store, body: strings.NewReader("not a plugin")},
	})

	fs := FileSystem(log.NewTestPrettyLogger(), pluginsDir)
	_, err := fs.Extract(context.Background(), pluginID, SimpleDirNameGeneratorFunc, archive)
	require.Error(t, err)

	_, statErr := os.Lstat(filepath.Join(pluginsDir, pluginID))
	require.True(t, os.IsNotExist(statErr), "archive rejected after extraction left its files behind")
}

type archiveMember struct {
	name   string
	method uint16
	body   io.Reader
}

func writeArchive(t *testing.T, zipPath string, members []archiveMember) *zip.ReadCloser {
	t.Helper()

	f, err := os.Create(zipPath) //nolint:gosec // test archive
	require.NoError(t, err)

	zw := zip.NewWriter(f)
	for _, member := range members {
		h := &zip.FileHeader{Name: member.name, Method: member.method}
		w, createErr := zw.CreateHeader(h)
		require.NoError(t, createErr)
		_, copyErr := io.Copy(w, member.body)
		require.NoError(t, copyErr)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())

	return zipFile(t, zipPath)
}

func pluginJSON(id string) string {
	return fmt.Sprintf(`{"id":%q,"type":"panel","name":"Cap Test","info":{"version":"1.0.0"}}`, id)
}

type zeroReader struct {
	left int64
}

func zeros(n int64) io.Reader {
	return &zeroReader{left: n}
}

func (r *zeroReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.left {
		p = p[:r.left]
	}
	for i := range p {
		p[i] = 0
	}
	r.left -= int64(len(p))
	return len(p), nil
}

type treeSnapshot struct {
	bytes int64
	files int64
}

func treeUsage(root string) (treeSnapshot, error) {
	var snap treeSnapshot
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.Mode().IsRegular() {
			snap.bytes += info.Size()
			snap.files++
		}
		return nil
	})
	if os.IsNotExist(err) {
		return treeSnapshot{}, nil
	}
	return snap, err
}

func watchTree(root string) (bytes, files *atomic.Int64, stop func()) {
	var maxBytes atomic.Int64
	var maxFiles atomic.Int64
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		sample := func() {
			snap, err := treeUsage(root)
			if err != nil {
				return
			}
			storeMax(&maxBytes, snap.bytes)
			storeMax(&maxFiles, snap.files)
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
	return &maxBytes, &maxFiles, func() {
		close(done)
		<-finished
	}
}

func storeMax(dst *atomic.Int64, v int64) {
	for {
		cur := dst.Load()
		if v <= cur || dst.CompareAndSwap(cur, v) {
			return
		}
	}
}
