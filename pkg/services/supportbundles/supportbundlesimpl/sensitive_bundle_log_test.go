package supportbundlesimpl

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/supportbundles"
)

// Support bundles are stored as JSON in the SQL key-value store, including the
// archive bytes. These tests fail while debug logging prints that JSON.

func TestSupportBundleDebugLogsOmitArchive(t *testing.T) {
	t.Run("global debug level", func(t *testing.T) {
		assertBundleArchiveOmittedFromDebugLogs(t, "debug", "")
	})
	t.Run("kvstore debug filter at info", func(t *testing.T) {
		assertBundleArchiveOmittedFromDebugLogs(t, "info", "infra.kvstore.sql:debug")
	})
}

func assertBundleArchiveOmittedFromDebugLogs(t *testing.T, levelName, filters string) {
	t.Helper()

	logs := enableBundleDebugLogging(t, levelName, filters)
	sqlStore := db.NewTestStore(t)
	bundleStore := newStore(kvstore.ProvideService(sqlStore))
	ctx := context.Background()
	creator := "placeholder-bundle-creator"
	archiveMarker := "placeholder-bundle-archive"

	bundle, err := bundleStore.Create(ctx, &identity.StaticRequester{Login: creator})
	require.NoError(t, err)
	var archiveBuf bytes.Buffer
	require.NoError(t, compress(map[string][]byte{"basic.json": []byte(archiveMarker)}, &archiveBuf))
	archive := archiveBuf.Bytes()
	require.Contains(t, string(readGzipTar(t, archive)), archiveMarker)
	require.NoError(t, bundleStore.Update(ctx, bundle.UID, supportbundles.StateComplete, archive))
	loaded, err := bundleStore.Get(ctx, bundle.UID)
	require.NoError(t, err)
	require.Equal(t, archive, loaded.TarBytes)
	require.Equal(t, creator, loaded.Creator)

	stored := storedBundleValue(t, sqlStore, bundle.UID)
	var persisted supportbundles.Bundle
	require.NoError(t, json.Unmarshal([]byte(stored), &persisted))
	require.Equal(t, archive, persisted.TarBytes)
	require.Contains(t, stored, creator)
	encodedArchive := base64.StdEncoding.EncodeToString(archive)
	require.Contains(t, stored, encodedArchive)

	fileLog, consoleLog := logs.collect(t)
	for _, sink := range []struct {
		name string
		text string
	}{
		{name: "file", text: fileLog},
		{name: "console", text: consoleLog},
	} {
		lines := bundleKVLines(sink.text)
		joined := strings.Join(lines, "\n")
		require.NotEmpty(t, lines, "%s log has no infra.kvstore.sql lines", sink.name)
		// Logfmt quotes the JSON and escapes quotation marks, so the raw stored
		// document is not a substring. The archive encoding and the creator are.
		require.NotContains(t, joined, encodedArchive, "%s debug log contains the support bundle archive", sink.name)
		require.NotContains(t, joined, creator, "%s debug log contains the support bundle creator", sink.name)
		require.Contains(t, joined, "namespace=supportbundle")
		require.Contains(t, joined, "key="+bundle.UID)
		require.Contains(t, joined, "orgId=0")
		require.Contains(t, joined, "kvstore value inserted")
		require.Contains(t, joined, "got kvstore value")
		require.Contains(t, joined, "kvstore value updated")
	}
}

func readGzipTar(t *testing.T, archive []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	require.NoError(t, err)
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(zr)
	_, err = tr.Next()
	require.NoError(t, err)
	body, err := io.ReadAll(tr)
	require.NoError(t, err)
	return body
}

func storedBundleValue(t *testing.T, store db.DB, uid string) string {
	t.Helper()
	var value string
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		query := "SELECT value FROM kv_store WHERE org_id=? AND namespace=? AND " + store.GetDialect().Quote("key") + "=?"
		_, err := sess.SQL(query, int64(0), "supportbundle", uid).Get(&value)
		return err
	})
	require.NoError(t, err)
	require.NotEmpty(t, value)
	return value
}

type bundleDebugLogs struct {
	file       string
	oldStdout  *os.File
	writePipe  *os.File
	console    bytes.Buffer
	readerDone chan struct{}
	collected  bool
}

func enableBundleDebugLogging(t *testing.T, levelName, filters string) *bundleDebugLogs {
	t.Helper()
	dir := t.TempDir()
	logFile := filepath.Join(dir, "grafana.log")
	cfg := ini.Empty()
	logSec, err := cfg.NewSection("log")
	require.NoError(t, err)
	_, err = logSec.NewKey("mode", "console file")
	require.NoError(t, err)
	_, err = logSec.NewKey("level", levelName)
	require.NoError(t, err)
	_, err = logSec.NewKey("filters", filters)
	require.NoError(t, err)
	consoleSec, err := cfg.NewSection("log.console")
	require.NoError(t, err)
	_, err = consoleSec.NewKey("format", "console")
	require.NoError(t, err)
	fileSec, err := cfg.NewSection("log.file")
	require.NoError(t, err)
	_, err = fileSec.NewKey("format", "text")
	require.NoError(t, err)
	_, err = fileSec.NewKey("file_name", logFile)
	require.NoError(t, err)
	_, err = fileSec.NewKey("log_rotate", "false")
	require.NoError(t, err)

	readPipe, writePipe, err := os.Pipe()
	require.NoError(t, err)
	capture := &bundleDebugLogs{
		file:       logFile,
		oldStdout:  os.Stdout,
		writePipe:  writePipe,
		readerDone: make(chan struct{}),
	}
	os.Stdout = writePipe
	go func() {
		_, _ = io.Copy(&capture.console, readPipe)
		close(capture.readerDone)
	}()
	require.NoError(t, log.ReadLoggingConfig([]string{"console", "file"}, dir, cfg))
	t.Cleanup(func() {
		capture.finish()
		_ = log.Close()
		_ = log.SetupConsoleLogger("info")
	})
	return capture
}

func (c *bundleDebugLogs) collect(t *testing.T) (string, string) {
	t.Helper()
	c.finish()
	fileBytes, err := os.ReadFile(c.file)
	require.NoError(t, err)
	return string(fileBytes), c.console.String()
}

func (c *bundleDebugLogs) finish() {
	if c.collected {
		return
	}
	c.collected = true
	os.Stdout = c.oldStdout
	_ = c.writePipe.Close()
	<-c.readerDone
}

func bundleKVLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "logger=infra.kvstore.sql") {
			lines = append(lines, line)
		}
	}
	return lines
}
