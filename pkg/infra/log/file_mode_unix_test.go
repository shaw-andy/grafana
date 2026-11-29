//go:build unix

package log

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// The file logger asks the kernel for mode 0644. With a umask that leaves the
// other-read bit set, the log is world-readable. The spec is mode 0640 on
// create, including the file created again when the log rotates.
func TestFileLogWriterCreatesLogUnreadableByOtherUsers(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })

	dir := t.TempDir()
	writer := NewFileWriter()
	writer.Filename = filepath.Join(dir, "grafana.log")
	writer.Rotate = true
	writer.Daily = false
	writer.Maxlines = 1
	writer.Maxsize = 0

	require.NoError(t, writer.Init())
	t.Cleanup(func() {
		_ = writer.Close()
	})

	_, err := writer.Write([]byte("first\n"))
	require.NoError(t, err)
	_, err = writer.Write([]byte("second\n"))
	require.NoError(t, err)

	rotated, err := filepath.Glob(writer.Filename + ".*")
	require.NoError(t, err)
	require.NotEmpty(t, rotated, "rotation should leave the previous log file in place")

	var wrong []string
	for _, name := range append([]string{writer.Filename}, rotated...) {
		info, err := os.Stat(name)
		require.NoError(t, err)
		if info.Mode().Perm() != 0o640 {
			wrong = append(wrong, fmt.Sprintf("%s is %o", filepath.Base(name), info.Mode().Perm()))
		}
	}
	require.Empty(t, wrong, "log files must be created with mode 0640, got %s", strings.Join(wrong, ", "))
}
