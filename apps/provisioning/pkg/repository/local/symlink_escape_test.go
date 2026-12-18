//go:build linux

package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/safepath"
)

// outsideMarker is the payload of a file that lives outside the repository root.
// It is a fixed test string, not a credential.
const outsideMarker = "outside-repo-bytes"

// TestLocalRepository_SymlinkStaysInsideRoot is the security property for a local
// Git Sync repository: a name that stays inside the root must not read, create, or
// replace a file outside that root when the name is a symlink or traverses one.
// The assertion is on the outside file and on the bytes returned to the caller.
func TestLocalRepository_SymlinkStaysInsideRoot(t *testing.T) {
	ctx := context.Background()

	t.Run("read absolute file symlink", func(t *testing.T) {
		repo, root, outside := newSymlinkFixture(t)
		link := filepath.Join(root, "notes.md")
		require.NoError(t, os.Symlink(outside, link))
		assertPathStringStaysInside(t, root, "notes.md")

		watch := newOutsideWatch(t, filepath.Dir(outside))
		info, err := repo.Read(ctx, "notes.md", "")
		watch.assertUntouched(t)
		assertNoOutsideBytes(t, info, err)
		require.Equal(t, outsideMarker, readFile(t, outside))
	})

	t.Run("read relative file symlink", func(t *testing.T) {
		repo, root, outside := newSymlinkFixture(t)
		rel, err := filepath.Rel(root, outside)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(rel, filepath.Join(root, "dashboard.json")))

		watch := newOutsideWatch(t, filepath.Dir(outside))
		info, err := repo.Read(ctx, "dashboard.json", "")
		watch.assertUntouched(t)
		assertNoOutsideBytes(t, info, err)
	})

	t.Run("read through directory symlink", func(t *testing.T) {
		repo, root, outsideDir := newDirSymlinkFixture(t)
		require.NoError(t, os.Symlink(outsideDir, filepath.Join(root, "linked")))

		watch := newOutsideWatch(t, outsideDir)
		info, err := repo.Read(ctx, "linked/notes.md", "")
		watch.assertUntouched(t)
		assertNoOutsideBytes(t, info, err)
		require.Equal(t, outsideMarker, readFile(t, filepath.Join(outsideDir, "notes.md")))
	})

	t.Run("tree listing does not open outside files", func(t *testing.T) {
		repo, root, outside := newSymlinkFixture(t)
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "notes.md")))
		outsideDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "notes.md"), []byte(outsideMarker), 0o600))
		require.NoError(t, os.Symlink(outsideDir, filepath.Join(root, "linked")))

		watch := newOutsideWatch(t, filepath.Dir(outside))
		dirWatch := newOutsideWatch(t, outsideDir)
		_, err := repo.ReadTree(ctx, "")
		watch.assertUntouched(t)
		dirWatch.assertUntouched(t)
		if err != nil {
			require.NotContains(t, err.Error(), outsideMarker)
		}
	})

	t.Run("update does not replace symlink target", func(t *testing.T) {
		repo, root, outside := newSymlinkFixture(t)
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "notes.md")))
		require.NoError(t, repository.IsWriteAllowed(repo.Config(), ""))

		before := readFile(t, outside)
		watch := newOutsideWatch(t, filepath.Dir(outside))
		err := repo.Update(ctx, "notes.md", "", []byte("replaced-from-repo"), "update")
		watch.assertUntouched(t)
		require.Equal(t, before, readFile(t, outside))
		if err != nil {
			require.NotContains(t, err.Error(), outsideMarker)
		}
	})

	t.Run("write does not replace symlink target", func(t *testing.T) {
		repo, root, outside := newSymlinkFixture(t)
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "dashboard.json")))
		require.NoError(t, repository.IsWriteAllowed(repo.Config(), ""))

		before := readFile(t, outside)
		watch := newOutsideWatch(t, filepath.Dir(outside))
		err := repo.Write(ctx, "dashboard.json", "", []byte("replaced-from-repo"), "write")
		watch.assertUntouched(t)
		require.Equal(t, before, readFile(t, outside))
		if err != nil {
			require.NotContains(t, err.Error(), outsideMarker)
		}
	})

	t.Run("write through directory symlink does not replace target", func(t *testing.T) {
		repo, root, outsideDir := newDirSymlinkFixture(t)
		require.NoError(t, os.Symlink(outsideDir, filepath.Join(root, "linked")))
		target := filepath.Join(outsideDir, "notes.md")

		before := readFile(t, target)
		watch := newOutsideWatch(t, outsideDir)
		err := repo.Write(ctx, "linked/notes.md", "", []byte("replaced-from-repo"), "write")
		watch.assertUntouched(t)
		require.Equal(t, before, readFile(t, target))
		if err != nil {
			require.NotContains(t, err.Error(), outsideMarker)
		}
	})

	t.Run("create does not materialise a dangling symlink target", func(t *testing.T) {
		repo, root, outside := newSymlinkFixture(t)
		// Point the link at a path that does not exist yet, beside the repository.
		danglingDir := filepath.Join(filepath.Dir(root), "dangling-target")
		target := filepath.Join(danglingDir, "secret.md")
		require.NoError(t, os.MkdirAll(danglingDir, 0o700))
		require.NoError(t, os.Remove(outside))
		require.NoError(t, os.Symlink(target, filepath.Join(root, "notes.md")))

		watch := newOutsideWatch(t, danglingDir)
		err := repo.Create(ctx, "notes.md", "", []byte("created-outside"), "create")
		watch.assertUntouched(t)
		_, statErr := os.Lstat(target)
		require.ErrorIs(t, statErr, os.ErrNotExist)
		if err != nil {
			require.NotContains(t, err.Error(), "created-outside")
		}
	})

	t.Run("create through directory symlink does not write outside", func(t *testing.T) {
		repo, root, outsideDir := newDirSymlinkFixture(t)
		require.NoError(t, os.Symlink(outsideDir, filepath.Join(root, "linked")))
		created := filepath.Join(outsideDir, "new.json")

		watch := newOutsideWatch(t, outsideDir)
		err := repo.Create(ctx, "linked/new.json", "", []byte("created-outside"), "create")
		watch.assertUntouched(t)
		_, statErr := os.Lstat(created)
		require.ErrorIs(t, statErr, os.ErrNotExist)
		if err != nil {
			require.NotContains(t, err.Error(), "created-outside")
		}
	})
}

// TestLocalRepository_SymlinkSwapBetweenCheckAndUse fails when a path is accepted
// and then looked up again, so a symlink can be swapped in after the check and
// before the open. The child process keeps the file-descriptor leak of a tight
// loop away from the rest of the suite.
func TestLocalRepository_SymlinkSwapBetweenCheckAndUse(t *testing.T) {
	if os.Getenv("GRAFANA_SYMLINK_RACE_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLocalRepository_SymlinkSwapBetweenCheckAndUse$", "-test.count=1")
		cmd.Env = append(os.Environ(), "GRAFANA_SYMLINK_RACE_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("symlink was followed across a check-then-open:\n%s", out)
		}
		return
	}

	t.Run("final component", func(t *testing.T) {
		raceSymlinkSwap(t, false)
	})
	t.Run("intermediate directory", func(t *testing.T) {
		raceSymlinkSwap(t, true)
	})
}

func raceSymlinkSwap(t *testing.T, directory bool) {
	t.Helper()
	var rlim unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &rlim))
	rlim.Cur = rlim.Max
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &rlim))

	repo, root, outside := newSymlinkFixture(t)
	target := outside
	var rel, linkTarget string
	if directory {
		outsideDir := filepath.Dir(outside)
		target = filepath.Join(outsideDir, "notes.md")
		require.NoError(t, os.WriteFile(target, []byte(outsideMarker), 0o600))
		rel = "sub/notes.md"
		require.NoError(t, os.Mkdir(filepath.Join(root, "sub"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, rel), []byte("inside-repo-bytes"), 0o600))
		linkTarget = outsideDir
	} else {
		rel = "notes.md"
		require.NoError(t, os.WriteFile(filepath.Join(root, rel), []byte("inside-repo-bytes"), 0o600))
		linkTarget = outside
	}

	parent := filepath.Dir(root)
	victim := filepath.Join(root, filepath.Dir(rel))
	if !directory {
		victim = filepath.Join(root, rel)
	}
	hold := filepath.Join(parent, "hold-entry")
	link := filepath.Join(parent, "swap-link")
	require.NoError(t, os.Symlink(linkTarget, link))

	watch := newOutsideWatch(t, filepath.Dir(outside))
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		swapEntry(ctx, victim, hold, link)
	}()

	var leaked string
	var mu sync.Mutex
	record := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if leaked == "" {
			leaked = fmt.Sprintf(format, args...)
			cancel()
		}
	}

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				info, err := repo.Read(context.Background(), rel, "")
				if info != nil && bytes.Contains(info.Data, []byte(outsideMarker)) {
					record("read returned bytes from outside the repository")
					return
				}
				if err != nil && bytes.Contains([]byte(err.Error()), []byte(outsideMarker)) {
					record("read error included bytes from outside the repository")
					return
				}
				err = repo.Write(context.Background(), rel, "", []byte("rewritten-inside"), "write")
				if err != nil && bytes.Contains([]byte(err.Error()), []byte(outsideMarker)) {
					record("write error included bytes from outside the repository")
					return
				}
			}
		}()
	}
	wg.Wait()

	events := watch.drain()
	after := readFile(t, target)
	if leaked != "" {
		t.Fatal(leaked)
	}
	if len(events) > 0 {
		t.Fatalf("symlink swap was followed outside the repository: %v", events)
	}
	require.Equal(t, outsideMarker, after, "write followed a swapped symlink and replaced the outside file")
}

func swapEntry(ctx context.Context, victim, hold, link string) {
	for ctx.Err() == nil {
		if err := os.Rename(victim, hold); err != nil {
			continue
		}
		if err := os.Rename(link, victim); err != nil {
			_ = os.Rename(hold, victim)
			continue
		}
		if err := os.Rename(victim, link); err != nil {
			_ = os.Rename(victim, link)
			_ = os.Rename(hold, victim)
			continue
		}
		_ = os.Rename(hold, victim)
	}
	// Leave a real directory entry at victim so TempDir cleanup can remove the tree.
	if _, err := os.Lstat(victim); err != nil {
		_ = os.Rename(hold, victim)
		if _, err := os.Lstat(victim); err != nil {
			_ = os.Rename(link, victim)
		}
	}
}

func newSymlinkFixture(t *testing.T) (*localRepository, string, string) {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outsideDir := filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.Mkdir(outsideDir, 0o700))
	outside := filepath.Join(outsideDir, "secret.md")
	require.NoError(t, os.WriteFile(outside, []byte(outsideMarker), 0o600))
	return newWritableLocalRepo(t, root), root, outside
}

func newDirSymlinkFixture(t *testing.T) (*localRepository, string, string) {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outsideDir := filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.Mkdir(outsideDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "notes.md"), []byte(outsideMarker), 0o600))
	return newWritableLocalRepo(t, root), root, outsideDir
}

func newWritableLocalRepo(t *testing.T, root string) *localRepository {
	t.Helper()
	repo := NewRepository(&provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "local-sync"},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.LocalRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Local:     &provisioning.LocalRepositoryConfig{Path: root},
		},
	}, &LocalFolderResolver{PermittedPrefixes: []string{root}, HomePath: root}, nil)
	require.NotEmpty(t, repo.path)
	return repo
}

func assertPathStringStaysInside(t *testing.T, root, rel string) {
	t.Helper()
	full := safepath.Join(safepath.EnsureTrailingSlash(root), rel)
	require.True(t, safepath.InDir(full, safepath.EnsureTrailingSlash(root)), "fixture path %q is not inside %q", full, root)
}

func assertNoOutsideBytes(t *testing.T, info *repository.FileInfo, err error) {
	t.Helper()
	if info != nil && bytes.Contains(info.Data, []byte(outsideMarker)) {
		t.Fatal("read returned bytes from outside the repository root")
	}
	if err != nil && bytes.Contains([]byte(err.Error()), []byte(outsideMarker)) {
		t.Fatal("read error included bytes from outside the repository root")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

type outsideWatch struct {
	fd int
}

func newOutsideWatch(t *testing.T, dir string) *outsideWatch {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	_, err = unix.InotifyAddWatch(fd, dir, unix.IN_OPEN|unix.IN_CREATE|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO)
	require.NoError(t, err)
	w := &outsideWatch{fd: fd}
	// Drop anything already queued before the operation under test.
	_ = w.drain()
	return w
}

func (w *outsideWatch) assertUntouched(t *testing.T) {
	t.Helper()
	if events := w.drain(); len(events) > 0 {
		t.Fatalf("operation touched a file outside the repository root: %v", events)
	}
}

func (w *outsideWatch) drain() []string {
	var events []string
	buf := make([]byte, 16*1024)
	for {
		n, err := unix.Read(w.fd, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return events
		}
		if err != nil || n < unix.SizeofInotifyEvent {
			if err != nil {
				events = append(events, err.Error())
			}
			return events
		}
		offset := 0
		for offset+unix.SizeofInotifyEvent <= n {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
			nameStart := offset + unix.SizeofInotifyEvent
			nameEnd := nameStart + int(event.Len)
			if nameEnd > n {
				break
			}
			name := string(bytes.TrimRight(buf[nameStart:nameEnd], "\x00"))
			events = append(events, fmt.Sprintf("%s mask=%#x", name, event.Mask))
			offset = nameEnd
		}
	}
}
