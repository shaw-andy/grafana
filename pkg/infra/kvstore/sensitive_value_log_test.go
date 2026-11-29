package kvstore

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
)

// These tests are the spec for debug logging in the SQL key-value store.
// They fail while Get and Set write the stored value into debug logs, and
// they pass once those logs contain only the organization, namespace, and key.
//
// Del, Keys, and GetAll do not log stored values. Get's database-error and
// not-found branches do not either. Those paths are not covered here.

const sensitiveValueNamespace = "sensitive-namespace"

func TestDebugLogsOmitKVStoreValues(t *testing.T) {
	t.Run("global debug level", func(t *testing.T) {
		assertKVValuesStayOutOfDebugLogs(t, "debug", "")
	})
	t.Run("kvstore debug filter at info", func(t *testing.T) {
		// defaults.ini documents filters as "<logger>:<level>".
		assertKVValuesStayOutOfDebugLogs(t, "info", "infra.kvstore.sql:debug")
	})
}

func assertKVValuesStayOutOfDebugLogs(t *testing.T, levelName, filters string) {
	t.Helper()

	logs := enableKVStoreDebugLogging(t, levelName, filters)
	sqlStore := db.NewTestStore(t)
	kv := &kvStoreSQL{
		sqlStore: sqlStore,
		log:      log.New("infra.kvstore.sql"),
	}
	ctx := context.Background()
	const orgID int64 = 7

	inserted := "placeholder-kv-inserted"
	updated := "placeholder-kv-updated"
	unchanged := "placeholder-kv-unchanged"
	updateErr := "placeholder-kv-update-error"
	insertErr := "placeholder-kv-insert-error"
	checkErr := "placeholder-kv-check-error"

	require.NoError(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "insert-key", inserted))
	got, ok, err := kv.Get(ctx, orgID, sensitiveValueNamespace, "insert-key")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, inserted, got)

	require.NoError(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "unchanged-key", unchanged))
	require.NoError(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "unchanged-key", unchanged))

	require.NoError(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "update-key", inserted))
	require.NoError(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "update-key", updated))
	got, ok, err = kv.Get(ctx, orgID, sensitiveValueNamespace, "update-key")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, updated, got)

	execKVSQL(t, sqlStore, `
CREATE TRIGGER kv_store_block_update
BEFORE UPDATE ON kv_store
BEGIN
SELECT RAISE(ABORT, 'blocked update');
END`)
	require.Error(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "update-key", updateErr))
	execKVSQL(t, sqlStore, `DROP TRIGGER kv_store_block_update`)

	execKVSQL(t, sqlStore, `
CREATE TRIGGER kv_store_block_insert
BEFORE INSERT ON kv_store
BEGIN
SELECT RAISE(ABORT, 'blocked insert');
END`)
	require.Error(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "insert-error-key", insertErr))
	execKVSQL(t, sqlStore, `DROP TRIGGER kv_store_block_insert`)

	execKVSQL(t, sqlStore, `DROP TABLE kv_store`)
	require.Error(t, kv.Set(ctx, orgID, sensitiveValueNamespace, "check-error-key", checkErr))

	fileLog, consoleLog := logs.collect(t)
	for _, sink := range []struct {
		name string
		text string
	}{
		{name: "file", text: fileLog},
		{name: "console", text: consoleLog},
	} {
		lines := kvStoreLogLines(sink.text)
		require.NotEmpty(t, lines, "%s log has no infra.kvstore.sql lines", sink.name)
		joined := strings.Join(lines, "\n")
		for _, value := range []string{inserted, updated, unchanged, updateErr, insertErr, checkErr} {
			require.NotContains(t, joined, value, "%s debug log contains a stored key-value record", sink.name)
		}
		for _, key := range []string{"insert-key", "unchanged-key", "update-key", "insert-error-key", "check-error-key"} {
			require.Contains(t, joined, "key="+key, "%s debug log should still include the key", sink.name)
		}
		require.Contains(t, joined, "namespace="+sensitiveValueNamespace)
		require.Contains(t, joined, "orgId=7")
		for _, msg := range []string{
			"kvstore value inserted",
			"got kvstore value",
			"kvstore value not changed",
			"kvstore value updated",
			"error updating kvstore value",
			"error inserting kvstore value",
			"error checking kvstore value",
		} {
			require.Contains(t, joined, msg, "%s log is missing the %q path", sink.name, msg)
		}
	}
}

func execKVSQL(t *testing.T, store db.DB, query string) {
	t.Helper()
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.Exec(query)
		return err
	})
	require.NoError(t, err)
}

type capturedDebugLogs struct {
	t          *testing.T
	file       string
	oldStdout  *os.File
	writePipe  *os.File
	console    bytes.Buffer
	readerDone chan struct{}
	collected  bool
}

func enableKVStoreDebugLogging(t *testing.T, levelName, filters string) *capturedDebugLogs {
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
	capture := &capturedDebugLogs{
		t:          t,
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

func (c *capturedDebugLogs) collect(t *testing.T) (string, string) {
	t.Helper()
	c.finish()
	fileBytes, err := os.ReadFile(c.file)
	require.NoError(t, err)
	return string(fileBytes), c.console.String()
}

func (c *capturedDebugLogs) finish() {
	if c.collected {
		return
	}
	c.collected = true
	os.Stdout = c.oldStdout
	_ = c.writePipe.Close()
	<-c.readerDone
}

func kvStoreLogLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "logger=infra.kvstore.sql") {
			lines = append(lines, line)
		}
	}
	return lines
}
