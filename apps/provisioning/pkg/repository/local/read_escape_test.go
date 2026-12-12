package local

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

const (
	// escapeSentinel is file content that must never come back from a read
	// whose path escapes the repository root.
	escapeSentinel = "local-read-escape-sentinel"
	// escapeFileSize is larger than the cap installed on the repository so a
	// stat of an escaped path can be recognized in an error string.
	escapeFileSize = 4113
	escapeMaxBytes = 1024
)

// newEscapingRepo creates a local repository rooted at repoDir. Paths are
// resolved the same way a configured repository is, including the trailing
// slash the constructor appends for directories.
func newEscapingRepo(t *testing.T, repoDir string) *localRepository {
	t.Helper()
	parent := filepath.Dir(repoDir)
	repo := NewRepository(&provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.LocalRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Local:     &provisioning.LocalRepositoryConfig{Path: repoDir},
		},
	}, &LocalFolderResolver{
		PermittedPrefixes: []string{parent},
		HomePath:          parent,
	}, nil)
	require.NotEmpty(t, repo.path)
	repo.WithMaxFileSize(escapeMaxBytes)
	return repo
}

// escapeRel is a repository-relative path that lands on target after a join
// with the repository root. It always contains a ".." segment so a check that
// only rejects a leading ".." still has to be correct for embedded traversal.
func escapeRel(t *testing.T, repoDir, target string) string {
	t.Helper()
	rel, err := filepath.Rel(repoDir, target)
	require.NoError(t, err)
	require.Contains(t, filepath.ToSlash(rel), "..")
	return filepath.ToSlash("nested/" + "../" + rel)
}

func TestLocalReadRejectsPathEscapeBeforeOpen(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(repoDir, 0o750))
	require.NoError(t, os.MkdirAll(outsideDir, 0o750))

	smallPath := filepath.Join(outsideDir, "small.txt")
	require.NoError(t, os.WriteFile(smallPath, []byte(escapeSentinel), 0o600))
	largePath := filepath.Join(outsideDir, "large.bin")
	require.NoError(t, os.WriteFile(largePath, []byte(strings.Repeat("Z", escapeFileSize)), 0o600))

	repo := newEscapingRepo(t, repoDir)
	ctx := context.Background()

	t.Run("file under the cap", func(t *testing.T) {
		info, err := repo.Read(ctx, escapeRel(t, repoDir, smallPath), "")
		require.Nil(t, info)
		require.Error(t, err)
		require.Truef(t, apierrors.IsBadRequest(err), "escaped read returned %v", err)
		require.NotContains(t, err.Error(), escapeSentinel)
		if info != nil {
			require.NotContains(t, string(info.Data), escapeSentinel)
		}
	})

	t.Run("file over the cap does not report size", func(t *testing.T) {
		info, err := repo.Read(ctx, escapeRel(t, repoDir, largePath), "")
		require.Nil(t, info)
		require.Error(t, err)
		require.Truef(t, apierrors.IsBadRequest(err), "escaped read returned %v", err)
		require.NotContains(t, err.Error(), strconv.FormatInt(escapeFileSize, 10))
		st, statErr := os.Stat(largePath)
		require.NoError(t, statErr)
		require.Equal(t, int64(escapeFileSize), st.Size())
	})

	t.Run("parent directory", func(t *testing.T) {
		info, err := repo.Read(ctx, "..", "")
		require.Nil(t, info)
		require.Error(t, err)
		require.Truef(t, apierrors.IsBadRequest(err), "escaped read returned %v", err)
	})
}

func TestLocalReadZeroSizeEscapeDoesNotBlock(t *testing.T) {
	// /dev/zero stats as size 0, so the file-size cap does not apply, and a
	// read never reaches EOF. A FIFO has the same size and blocks in Read
	// instead of allocating without bound, which is what the product read
	// does for any size-zero path it is willing to open.
	zero, err := os.Stat("/dev/zero")
	require.NoError(t, err)
	require.Zero(t, zero.Size())
	probe, err := os.Open("/dev/zero")
	require.NoError(t, err)
	one := make([]byte, 1)
	n, err := probe.Read(one)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.NoError(t, probe.Close())

	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(repoDir, 0o750))
	require.NoError(t, os.MkdirAll(outsideDir, 0o750))
	fifoPath := filepath.Join(outsideDir, "block.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))
	fifo, err := os.Stat(fifoPath)
	require.NoError(t, err)
	require.Equal(t, zero.Size(), fifo.Size())

	repo := newEscapingRepo(t, repoDir)
	info, err := mustReturnRead(t, time.Second, func() (*repository.FileInfo, error) {
		return repo.Read(context.Background(), escapeRel(t, repoDir, fifoPath), "")
	})
	require.Nil(t, info)
	require.Error(t, err)
	require.Truef(t, apierrors.IsBadRequest(err), "escaped read returned %v", err)
}

func TestLocalReadSymlinkIsNotReopenedOutsideRoot(t *testing.T) {
	// The path is lexically inside the root. Its target is not. A containment
	// check that only joins the caller path, then opens that path again, follows
	// the link and blocks on the FIFO.
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(repoDir, 0o750))
	require.NoError(t, os.MkdirAll(outsideDir, 0o750))
	fifoPath := filepath.Join(outsideDir, "block.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))
	rel, err := filepath.Rel(repoDir, fifoPath)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(rel, filepath.Join(repoDir, "link.json")))

	repo := newEscapingRepo(t, repoDir)
	info, err := mustReturnRead(t, time.Second, func() (*repository.FileInfo, error) {
		return repo.Read(context.Background(), "link.json", "")
	})
	require.Nil(t, info)
	require.Error(t, err)
	if info != nil {
		require.NotContains(t, string(info.Data), escapeSentinel)
	}
}

func TestLocalReadSymlinkToRegularFileIsNotReturned(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(repoDir, 0o750))
	require.NoError(t, os.MkdirAll(outsideDir, 0o750))
	secretPath := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(secretPath, []byte(escapeSentinel), 0o600))
	rel, err := filepath.Rel(repoDir, secretPath)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(rel, filepath.Join(repoDir, "link.json")))

	repo := newEscapingRepo(t, repoDir)
	info, err := repo.Read(context.Background(), "link.json", "")
	require.Nil(t, info)
	require.Error(t, err)
	require.NotContains(t, err.Error(), escapeSentinel)
}

func TestLocalReadHonorsCanceledContext(t *testing.T) {
	repoDir := t.TempDir()
	fifoPath := filepath.Join(repoDir, "inside.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))
	repo := newEscapingRepo(t, repoDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, readErr := repo.Read(ctx, "inside.fifo", "")
		done <- readErr
	}()

	select {
	case err := <-done:
		t.Fatalf("read returned before the context was canceled: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	cancel()

	select {
	case err := <-done:
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("read kept running after its context was canceled")
	}
}

// mustReturnRead fails the test when fn is still running after d. A read that
// opens a FIFO and ignores cancellation never returns.
func mustReturnRead(t *testing.T, d time.Duration, fn func() (*repository.FileInfo, error)) (*repository.FileInfo, error) {
	t.Helper()
	type result struct {
		info *repository.FileInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		info, err := fn()
		done <- result{info, err}
	}()
	select {
	case res := <-done:
		return res.info, res.err
	case <-time.After(d):
		t.Fatal("read did not return")
		return nil, errors.New("read did not return")
	}
}
