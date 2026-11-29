package log

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	gokitlog "github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
)

func TestFileLogIsOwnerReadableOnly(t *testing.T) {
	oldUmask := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	dir := t.TempDir()
	writer := NewFileWriter()
	writer.Filename = filepath.Join(dir, "grafana.log")
	writer.Daily = false
	writer.Rotate = false
	require.NoError(t, writer.Init())
	t.Cleanup(func() { _ = writer.Close() })

	info, err := os.Stat(writer.Filename)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0o077, "log file mode %o grants group or other read", info.Mode().Perm())
}

func TestPackagedLogDirectoryDoesNotExposeFileLogToOtherAccounts(t *testing.T) {
	oldUmask := syscall.Umask(0o022)
	t.Cleanup(func() {
		syscall.Umask(oldUmask)
		restoreDiscardLogger()
	})

	logDir, err := os.MkdirTemp("/tmp", "grafana-file-log-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(logDir) })
	require.NoError(t, os.Chmod(logDir, 0o755))

	iniFile := ini.Empty()
	logSec, err := iniFile.NewSection("log")
	require.NoError(t, err)
	_, err = logSec.NewKey("level", "info")
	require.NoError(t, err)
	_, err = logSec.NewKey("mode", "file")
	require.NoError(t, err)
	fileSec, err := iniFile.NewSection("log.file")
	require.NoError(t, err)
	_, err = fileSec.NewKey("format", "text")
	require.NoError(t, err)
	_, err = fileSec.NewKey("log_rotate", "false")
	require.NoError(t, err)

	require.NoError(t, ReadLoggingConfig([]string{"file"}, logDir, iniFile))
	syscall.Umask(oldUmask)

	New("cloudmigration.service").Info("Uploading snapshot in local directory", "uploadURL", "http://upload.example/object?placeholder-field=placeholder-upload-field")

	logPath := filepath.Join(logDir, "grafana.log")
	body, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Contains(t, string(body), "placeholder-upload-field")

	info, err := os.Stat(logPath)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0o007, "log file mode %o is readable by other accounts", info.Mode().Perm())

	if _, err := exec.LookPath("sudo"); err != nil {
		t.Fatalf("sudo is required to read the log as another account: %v", err)
	}
	cmd := exec.Command("sudo", "-n", "-u", "nobody", "cat", logPath)
	out, err := cmd.CombinedOutput()
	require.Error(t, err, "another local account read the log file: %s", out)
	require.Contains(t, string(out), "Permission denied")
}

func restoreDiscardLogger() {
	_ = Close()
	format := func(w io.Writer) gokitlog.Logger {
		return gokitlog.NewLogfmtLogger(gokitlog.NewSyncWriter(io.Discard))
	}
	root.initialize([]logWithFilters{{
		val:      format(io.Discard),
		maxLevel: level.AllowInfo(),
	}}, "info")
}
