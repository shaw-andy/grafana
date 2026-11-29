package notifier

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/alertmanager/flushlog"
	"github.com/prometheus/alertmanager/nflog"
	"github.com/prometheus/alertmanager/nflog/nflogpb"
	"github.com/prometheus/alertmanager/silence"
	"github.com/prometheus/alertmanager/silence/silencepb"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
)

// Alertmanager maintenance persists silences, the notification log, and the
// flush log through FileStore into the SQL key-value store. These tests fail
// while that store's debug logs contain the stored bytes.

func TestAlertmanagerStateDebugLogsOmitStoredValues(t *testing.T) {
	t.Run("global debug level", func(t *testing.T) {
		assertAlertStateOmittedFromDebugLogs(t, "debug", "")
	})
	t.Run("kvstore debug filter at info", func(t *testing.T) {
		assertAlertStateOmittedFromDebugLogs(t, "info", "infra.kvstore.sql:debug")
	})
}

func assertAlertStateOmittedFromDebugLogs(t *testing.T, levelName, filters string) {
	t.Helper()

	logs := enableAlertStateDebugLogging(t, levelName, filters)
	sqlStore := db.NewTestStore(t)
	store := kvstore.ProvideService(sqlStore)
	const orgID int64 = 4
	ctx := context.Background()
	fs := NewFileStore(orgID, store)

	silenceLabel := "placeholder-silence-label"
	sils, err := silence.New(silence.Options{Retention: time.Hour})
	require.NoError(t, err)
	require.NoError(t, sils.Set(&silencepb.Silence{
		Matchers: []*silencepb.Matcher{{
			Type:    silencepb.Matcher_EQUAL,
			Name:    "placeholder_label",
			Pattern: silenceLabel,
		}},
		StartsAt:  time.Now(),
		EndsAt:    time.Now().Add(time.Hour),
		CreatedBy: "placeholder-silence-user",
		Comment:   "placeholder-silence-comment",
	}))
	_, err = fs.SaveSilences(ctx, sils)
	require.NoError(t, err)
	silenceBytes := storedKVValue(t, sqlStore, orgID, KVNamespace, SilencesFilename)
	decodedSilence, err := base64.StdEncoding.DecodeString(silenceBytes)
	require.NoError(t, err)
	require.Contains(t, string(decodedSilence), silenceLabel)
	loaded, err := fs.GetSilences(ctx)
	require.NoError(t, err)
	require.Contains(t, loaded, silenceLabel)
	_, err = fs.SaveSilences(ctx, sils)
	require.NoError(t, err)

	groupKey := "{placeholder_label=" + silenceLabel + "}"
	nlog, err := nflog.New(nflog.Options{Retention: time.Hour})
	require.NoError(t, err)
	require.NoError(t, nlog.Log(&nflogpb.Receiver{GroupName: "placeholder-receiver", Integration: "webhook", Idx: 0}, groupKey, []uint64{1}, nil, 0))
	_, err = fs.SaveNotificationLog(ctx, nlog)
	require.NoError(t, err)
	notificationBytes := storedKVValue(t, sqlStore, orgID, KVNamespace, NotificationLogFilename)
	decodedNotification, err := base64.StdEncoding.DecodeString(notificationBytes)
	require.NoError(t, err)
	require.Contains(t, string(decodedNotification), silenceLabel)
	loadedLog, err := fs.GetNotificationLog(ctx)
	require.NoError(t, err)
	require.Contains(t, loadedLog, silenceLabel)

	flog, err := flushlog.New(flushlog.Options{Retention: time.Hour})
	require.NoError(t, err)
	require.NoError(t, flog.Log(42, time.Now(), time.Now().Add(time.Minute), time.Hour))
	_, err = fs.SaveFlushLog(ctx, flog)
	require.NoError(t, err)
	flushBytes := storedKVValue(t, sqlStore, orgID, KVNamespace, FlushLogFilename)
	require.NotEmpty(t, flushBytes)
	_, err = fs.GetFlushLog(ctx)
	require.NoError(t, err)

	fileLog, consoleLog := logs.collect(t)
	for _, sink := range []struct {
		name string
		text string
	}{
		{name: "file", text: fileLog},
		{name: "console", text: consoleLog},
	} {
		lines := alertStateKVLines(sink.text)
		joined := strings.Join(lines, "\n")
		require.NotEmpty(t, lines, "%s log has no infra.kvstore.sql lines", sink.name)
		require.NotContains(t, joined, silenceBytes, "%s debug log contains stored silence bytes", sink.name)
		require.NotContains(t, joined, notificationBytes, "%s debug log contains stored notification log bytes", sink.name)
		require.NotContains(t, joined, flushBytes, "%s debug log contains stored flush log bytes", sink.name)
		require.Contains(t, joined, "namespace="+KVNamespace)
		require.Contains(t, joined, "orgId=4")
		require.Contains(t, joined, "key="+SilencesFilename)
		require.Contains(t, joined, "key="+NotificationLogFilename)
		require.Contains(t, joined, "key="+FlushLogFilename)
		require.Contains(t, joined, "kvstore value inserted")
		require.Contains(t, joined, "got kvstore value")
		require.Contains(t, joined, "kvstore value not changed")
	}
}

func storedKVValue(t *testing.T, store db.DB, orgID int64, namespace, key string) string {
	t.Helper()
	var value string
	err := store.WithDbSession(context.Background(), func(sess *db.Session) error {
		query := "SELECT value FROM kv_store WHERE org_id=? AND namespace=? AND " + store.GetDialect().Quote("key") + "=?"
		_, err := sess.SQL(query, orgID, namespace, key).Get(&value)
		return err
	})
	require.NoError(t, err)
	require.NotEmpty(t, value)
	return value
}

type alertStateLogs struct {
	file       string
	oldStdout  *os.File
	writePipe  *os.File
	console    bytes.Buffer
	readerDone chan struct{}
	collected  bool
}

func enableAlertStateDebugLogging(t *testing.T, levelName, filters string) *alertStateLogs {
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
	capture := &alertStateLogs{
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

func (c *alertStateLogs) collect(t *testing.T) (string, string) {
	t.Helper()
	c.finish()
	fileBytes, err := os.ReadFile(c.file)
	require.NoError(t, err)
	return string(fileBytes), c.console.String()
}

func (c *alertStateLogs) finish() {
	if c.collected {
		return
	}
	c.collected = true
	os.Stdout = c.oldStdout
	_ = c.writePipe.Close()
	<-c.readerDone
}

func alertStateKVLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "logger=infra.kvstore.sql") {
			lines = append(lines, line)
		}
	}
	return lines
}
