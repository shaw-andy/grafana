//go:build linux

package local

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
)

// Same bound the classic dashboard reader tests require, matching the default
// [provisioning] max_file_size.
const maxReadBytes = 5 * 1024 * 1024

const outsideMarker = "OUTSIDE-FILE-MARKER"

func TestLocalRepositoryReadDoesNotFollowSymlinkOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.json")
	body := []byte(`{"title":"Other","uid":"other","tags":["` + outsideMarker + `"]}`)
	require.NoError(t, os.WriteFile(secret, body, 0o640))
	require.NoError(t, os.Symlink(secret, filepath.Join(root, "stolen.json")))

	repo := newLocalRepo(t, root)
	repo.WithMaxFileSize(maxReadBytes)
	info, err := repo.Read(context.Background(), "stolen.json", "")
	if err != nil {
		require.Error(t, err)
		return
	}
	require.NotContains(t, string(info.Data), outsideMarker)
}

func TestLocalRepositoryReadTreeDoesNotReadSymlinkOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.json")
	body := []byte(`{"title":"Other","uid":"tree","tags":["` + outsideMarker + `"]}`)
	require.NoError(t, os.WriteFile(secret, body, 0o640))
	require.NoError(t, os.Symlink(secret, filepath.Join(root, "stolen.json")))
	sum := sha1.Sum(body)
	secretHash := hex.EncodeToString(sum[:])

	repo := newLocalRepo(t, root)
	entries, err := repo.ReadTree(context.Background(), "")
	if err != nil {
		return
	}
	for _, entry := range entries {
		require.NotEqual(t, secretHash, entry.Hash, "ReadTree hashed the symlink target %s", entry.Path)
	}
}

func TestLocalRepositoryReadDoesNotBlockOnNonRegularSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	fifo := filepath.Join(outside, "pipe")
	require.NoError(t, unix.Mkfifo(fifo, 0o640))
	require.NoError(t, os.Symlink(fifo, filepath.Join(root, "stolen.json")))

	repo := newLocalRepo(t, root)
	repo.WithMaxFileSize(maxReadBytes)
	done := make(chan error, 1)
	go func() {
		_, err := repo.Read(context.Background(), "stolen.json", "")
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Read of a symlink to a fifo did not finish")
	}
}

func TestLocalRepositoryReadTreeCapsSymlinkRead(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	payload := bytesRepeatJSON(maxReadBytes + (1 << 20))
	secret := filepath.Join(outside, "big.json")
	require.NoError(t, os.WriteFile(secret, payload, 0o640))
	require.NoError(t, os.Symlink(secret, filepath.Join(root, "stolen.json")))

	repo := newLocalRepo(t, root)
	before := readRChar(t)
	_, _ = repo.ReadTree(context.Background(), "")
	delta := readRChar(t) - before
	require.LessOrEqualf(t, delta, uint64(maxReadBytes)+(256<<10), "ReadTree read %d bytes of a symlink target; cap is %d", delta, maxReadBytes)
}

func newLocalRepo(t *testing.T, root string) *localRepository {
	t.Helper()
	resolver := &LocalFolderResolver{PermittedPrefixes: []string{root}, HomePath: root}
	repo := NewRepository(&provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Local: &provisioning.LocalRepositoryConfig{Path: root},
		},
	}, resolver, nil)
	require.NotEmpty(t, repo.path)
	return repo
}

func bytesRepeatJSON(size int) []byte {
	prefix := []byte(`{"title":"Big","uid":"big","tags":["oversized"],"pad":"`)
	suffix := []byte(`"}`)
	pad := size - len(prefix) - len(suffix)
	if pad < 1 {
		pad = 1
	}
	buf := make([]byte, 0, len(prefix)+pad+len(suffix))
	buf = append(buf, prefix...)
	for i := 0; i < pad; i++ {
		buf = append(buf, 'a')
	}
	buf = append(buf, suffix...)
	return buf
}

func readRChar(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/io")
	require.NoError(t, err)
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "rchar:") {
			continue
		}
		fields := strings.Fields(line)
		require.Len(t, fields, 2)
		n, err := strconv.ParseUint(fields[1], 10, 64)
		require.NoError(t, err)
		return n
	}
	t.Fatal("rchar missing from /proc/self/io")
	return 0
}
