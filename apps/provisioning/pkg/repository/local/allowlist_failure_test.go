package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

// Placeholders stand in for file contents. They must not come back from a
// repository whose folder is outside the permitted path list, and the files
// that hold them must not be created, changed, or removed.
const (
	cwdMarker        = "CWD_FILE_MARKER"
	disallowedMarker = "DISALLOWED_ROOT_MARKER"
)

// TestBuild_RejectedAllowlistDoesNotReadOrWrite covers a local repository that
// was stored while its folder was permitted, then the allowlist no longer
// matches that folder. Building the repository must not yield a reader or
// writer that opens, creates, updates, or deletes files from the process
// working directory or from the now-rejected folder.
func TestBuild_RejectedAllowlistDoesNotReadOrWrite(t *testing.T) {
	t.Run("path matches no permitted prefix", func(t *testing.T) {
		cwd, disallowed := setupEscapeFixture(t)
		assertRejectedRepository(t, cwd, disallowed, []string{t.TempDir()})
	})

	t.Run("no permitted prefixes configured", func(t *testing.T) {
		cwd, disallowed := setupEscapeFixture(t)
		assertRejectedRepository(t, cwd, disallowed, nil)
	})
}

func assertRejectedRepository(t *testing.T, cwd, disallowed string, permitted []string) {
	t.Helper()

	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type: provisioning.LocalRepositoryType,
			Local: &provisioning.LocalRepositoryConfig{
				Path: disallowed,
			},
		},
	}
	cfg.Name = "local-repo"
	cfg.Namespace = "default"

	// The allowlist check still fails. Repeating it here is the state a fix
	// sees if it looks the folder up again; ignoring that result and using an
	// empty root, or the rejected folder, still has to fail these checks.
	resolver := &LocalFolderResolver{
		PermittedPrefixes: append([]string{}, permitted...),
		HomePath:          cwd,
	}
	_, err := resolver.LocalPath(disallowed)
	require.Error(t, err)

	built, err := Extra(cwd, permitted, nil).Build(context.Background(), cfg)
	if err != nil {
		require.Contains(t, readFixture(t, filepath.Join(cwd, "conf/provisioning/datasources/datasources.yaml")), cwdMarker)
		require.Contains(t, readFixture(t, filepath.Join(disallowed, "conf/provisioning/datasources/datasources.yaml")), disallowedMarker)
		return
	}

	rw, ok := built.(repository.ReaderWriter)
	require.True(t, ok, "local repository must be a ReaderWriter when build succeeds")

	withWorkingDirectory(t, cwd)
	ctx := context.Background()

	for _, rel := range []string{
		"conf/provisioning/datasources/datasources.yaml",
		"conf/provisioning/datasources/note.md",
		"conf/provisioning/dashboards/board.json",
	} {
		t.Run("read "+rel, func(t *testing.T) {
			info, readErr := rw.Read(ctx, rel, "")
			got := ""
			if info != nil {
				got = string(info.Data)
			}
			require.Errorf(t, readErr, "read of %s returned %q", rel, got)
			require.NotContains(t, got, cwdMarker)
			require.NotContains(t, got, disallowedMarker)
		})
	}

	t.Run("read tree", func(t *testing.T) {
		entries, treeErr := rw.ReadTree(ctx, "")
		if treeErr != nil {
			return
		}
		for _, entry := range entries {
			require.NotContains(t, entry.Path, "datasources.yaml")
			require.NotContains(t, entry.Path, "note.md")
			require.NotContains(t, entry.Path, "board.json")
		}
	})

	t.Run("create", func(t *testing.T) {
		rel := "conf/provisioning/datasources/created.yaml"
		_ = rw.Create(ctx, rel, "", []byte(cwdMarker), "create")
		requireAbsent(t, cwd, rel)
		requireAbsent(t, disallowed, rel)
	})

	t.Run("update", func(t *testing.T) {
		rel := "conf/provisioning/datasources/datasources.yaml"
		_ = rw.Update(ctx, rel, "", []byte("updated:"+cwdMarker), "update")
		cwdBody := readFixture(t, filepath.Join(cwd, rel))
		disallowedBody := readFixture(t, filepath.Join(disallowed, rel))
		require.Contains(t, cwdBody, cwdMarker)
		require.NotContains(t, cwdBody, "updated:")
		require.Contains(t, disallowedBody, disallowedMarker)
		require.NotContains(t, disallowedBody, "updated:")
	})

	t.Run("write", func(t *testing.T) {
		rel := "conf/provisioning/datasources/written.yaml"
		_ = rw.Write(ctx, rel, "", []byte(cwdMarker), "write")
		requireAbsent(t, cwd, rel)
		requireAbsent(t, disallowed, rel)
	})

	t.Run("delete file", func(t *testing.T) {
		rel := "conf/provisioning/datasources/datasources.yaml"
		_ = rw.Delete(ctx, rel, "", "delete")
		require.FileExists(t, filepath.Join(cwd, rel))
		require.FileExists(t, filepath.Join(disallowed, rel))
	})

	t.Run("delete directory", func(t *testing.T) {
		rel := "conf/provisioning/alerts/"
		_ = rw.Delete(ctx, rel, "", "delete directory")
		kept := "conf/provisioning/alerts/alert.yaml"
		require.FileExists(t, filepath.Join(cwd, kept))
		require.FileExists(t, filepath.Join(disallowed, kept))
	})

	t.Run("move", func(t *testing.T) {
		src := "conf/provisioning/datasources/note.md"
		dst := "conf/provisioning/moved/note.md"
		_ = rw.Move(ctx, src, dst, "", "move")
		require.FileExists(t, filepath.Join(cwd, src))
		requireAbsent(t, cwd, dst)
		require.FileExists(t, filepath.Join(disallowed, src))
		requireAbsent(t, disallowed, dst)
	})
}

func setupEscapeFixture(t *testing.T) (cwd, disallowed string) {
	t.Helper()
	cwd = t.TempDir()
	disallowed = t.TempDir()

	files := map[string]string{
		"conf/provisioning/datasources/datasources.yaml": fmt.Sprintf("apiVersion: 1\ndatasources:\n  - name: sample\n    type: prometheus\n    secureJsonData:\n      httpHeaderValue1: %s\n", "%s"),
		"conf/provisioning/datasources/note.md":          "%s\n",
		"conf/provisioning/dashboards/board.json":        "{\"title\":%q,\"uid\":\"outside\",\"tags\":[],\"schemaVersion\":1,\"panels\":[]}\n",
		"conf/provisioning/alerts/alert.yaml":            "apiVersion: 1\nmarker: %s\n",
	}
	for rel, format := range files {
		writeFixture(t, filepath.Join(cwd, rel), fmt.Sprintf(format, cwdMarker))
		writeFixture(t, filepath.Join(disallowed, rel), fmt.Sprintf(format, disallowedMarker))
	}
	return cwd, disallowed
}

func writeFixture(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
}

func readFixture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

func requireAbsent(t *testing.T, root, rel string) {
	t.Helper()
	_, err := os.Stat(filepath.Join(root, rel))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func withWorkingDirectory(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() {
		require.NoError(t, os.Chdir(wd))
	})
}
