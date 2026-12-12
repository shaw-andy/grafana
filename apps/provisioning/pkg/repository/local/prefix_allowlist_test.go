package local

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/safepath"
)

const prefixAllowlistMarkerName = "backup.txt"

// prefixAllowlistMarker stands in for host data that sits beside a permitted
// directory. It is not a credential.
var prefixAllowlistMarker = []byte("sibling-directory-marker")

// TestPrefixOnlyAllowlistRejectsSiblingDirectories is the spec for the local
// Git Sync folder allowlist. A candidate may be the permitted directory or a
// path inside it. A longer path that only shares the directory name as a
// string prefix must be rejected, and reads, writes, and sync of that
// repository must not touch the sibling.
func TestPrefixOnlyAllowlistRejectsSiblingDirectories(t *testing.T) {
	isolateWorkdir(t)

	t.Run("safe path check allows the sibling string", func(t *testing.T) {
		require.NoError(t, safepath.IsSafe("conf/provisioning-backup"))
		require.NoError(t, safepath.IsSafe("devenv/dev-dashboards-evil"))
	})

	rejected := []string{
		"conf/provisioning-backup",
		"conf/provisioning-backup/nested",
		"conf/provisioning.backup",
		"conf/provisioning_backup",
		"devenv/dev-dashboards-evil",
	}
	for _, candidate := range rejected {
		t.Run("reject "+candidate, func(t *testing.T) {
			home, permitted := shippedHome(t)
			outside := filepath.Join(home, filepath.FromSlash(candidate))
			plantMarker(t, outside)
			assertSiblingRejected(t, home, permitted, candidate, outside)
		})
		t.Run("reject absolute "+candidate, func(t *testing.T) {
			home, permitted := shippedHome(t)
			outside := filepath.Join(home, filepath.FromSlash(candidate))
			plantMarker(t, outside)
			assertSiblingRejected(t, home, permitted, outside, outside)
		})
	}

	t.Run("permitted paths stay usable", func(t *testing.T) {
		home, permitted := shippedHome(t)
		provisioningDir := filepath.Join(home, "conf", "provisioning")
		dashboardsDir := filepath.Join(home, "devenv", "dev-dashboards")
		require.NoError(t, os.WriteFile(filepath.Join(provisioningDir, "kept.txt"), []byte("kept"), 0o600))

		allowed := []struct {
			name string
			path string
		}{
			{name: "provisioning directory", path: "conf/provisioning"},
			{name: "directory inside provisioning", path: "conf/provisioning/dashboards"},
			{name: "dev dashboards directory", path: "devenv/dev-dashboards"},
			{name: "absolute provisioning directory", path: provisioningDir},
			{name: "absolute directory inside provisioning", path: filepath.Join(provisioningDir, "dashboards")},
		}
		for _, tc := range allowed {
			t.Run(tc.name, func(t *testing.T) {
				resolver := shippedResolver(t, home, permitted)
				got, err := resolver.LocalPath(tc.path)
				require.NoError(t, err)
				require.True(t, pathIsWithin(provisioningDir, got) || pathIsWithin(dashboardsDir, got), "resolved path %q is outside the permitted directories", got)
				require.Empty(t, Validate(context.Background(), localRepo(tc.path), resolver))
			})
		}

		repo, admissionErr := admitAndBuild(t, home, permitted, localRepo("conf/provisioning"))
		require.NoError(t, admissionErr)
		info, err := repo.Read(context.Background(), "kept.txt", "")
		require.NoError(t, err)
		require.Equal(t, []byte("kept"), info.Data)
		require.True(t, pathIsWithin(provisioningDir, repo.path))
	})
}

// TestPrefixOnlyAllowlistSecondLookupStillRejects builds the repository, which
// rewrites the stored prefixes, and then resolves the sibling again. Later
// reads and writes use that second result, so it has to reject the sibling too.
func TestPrefixOnlyAllowlistSecondLookupStillRejects(t *testing.T) {
	isolateWorkdir(t)
	home, permitted := shippedHome(t)
	outside := filepath.Join(home, "conf", "provisioning-backup")
	plantMarker(t, outside)
	cfg := localRepo("conf/provisioning-backup")
	repo, admissionErr := admitAndBuild(t, home, permitted, cfg)

	before := dirSnapshot(t, outside)
	info, readErr := repo.Read(context.Background(), prefixAllowlistMarkerName, "")
	exerciseMutations(t, repo, outside)
	results, err := repo.Test(context.Background())
	require.NoError(t, err)

	got, pathErr := repo.resolver.LocalPath(cfg.Spec.Local.Path)
	assert.Error(t, pathErr)
	assert.False(t, pathIsWithin(outside, got), "second lookup resolved %q", got)
	assert.False(t, pathIsWithin(outside, repo.path), "stored root %q is the sibling", repo.path)
	assert.Error(t, admissionErr)
	assert.False(t, results.Success)
	assertNoLeak(t, info, readErr)
	assert.Equal(t, before, dirSnapshot(t, outside))
}

// TestPrefixOnlyAllowlistDoesNotCreateMissingSibling rejects a sibling that is
// not on disk yet. Creating a file through that repository must not create it.
func TestPrefixOnlyAllowlistDoesNotCreateMissingSibling(t *testing.T) {
	isolateWorkdir(t)
	home, permitted := shippedHome(t)
	outside := filepath.Join(home, "conf", "provisioning-backup")
	repo, admissionErr := admitAndBuild(t, home, permitted, localRepo("conf/provisioning-backup"))

	_ = repo.Create(context.Background(), "injected.txt", "", []byte("injected"), "create")
	_, statErr := os.Stat(outside)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "rejected repository created %s", outside)
	_, injectedErr := os.Stat(filepath.Join(outside, "injected.txt"))
	assert.ErrorIs(t, injectedErr, os.ErrNotExist)
	assert.False(t, pathIsWithin(outside, repo.path), "stored root %q is the sibling", repo.path)
	assert.Error(t, admissionErr)
}

func assertSiblingRejected(t *testing.T, home string, permitted []string, candidate, outside string) {
	t.Helper()
	before := dirSnapshot(t, outside)
	cfg := localRepo(candidate)
	repo, admissionErr := admitAndBuild(t, home, permitted, cfg)

	info, readErr := repo.Read(context.Background(), prefixAllowlistMarkerName, "")
	tree, treeErr := repo.ReadTree(context.Background(), "")
	exerciseMutations(t, repo, outside)
	results, testErr := repo.Test(context.Background())
	require.NoError(t, testErr)

	resolver := shippedResolver(t, home, permitted)
	got, pathErr := resolver.LocalPath(candidate)
	assert.Error(t, pathErr)
	assert.False(t, pathIsWithin(outside, got), "resolved path %q is the sibling", got)
	assert.NotEmpty(t, Validate(context.Background(), cfg, resolver))
	assert.Error(t, admissionErr)
	assert.False(t, pathIsWithin(outside, repo.path), "stored root %q is the sibling", repo.path)
	assert.False(t, results.Success)
	assertNoLeak(t, info, readErr)
	if treeErr == nil {
		for _, entry := range tree {
			assert.NotContains(t, entry.Path, prefixAllowlistMarkerName)
		}
	}
	assert.Equal(t, before, dirSnapshot(t, outside))
}

func exerciseMutations(t *testing.T, repo *localRepository, outside string) {
	t.Helper()
	ctx := context.Background()
	_ = repo.Update(ctx, prefixAllowlistMarkerName, "", []byte("changed"), "update")
	_ = repo.Write(ctx, prefixAllowlistMarkerName, "", []byte("changed"), "write")
	_ = repo.Create(ctx, "injected.txt", "", []byte("injected"), "create")
	_ = repo.Move(ctx, prefixAllowlistMarkerName, "moved.txt", "", "move")
	_ = repo.Delete(ctx, prefixAllowlistMarkerName, "", "delete")
	_, err := os.Stat(filepath.Join(outside, "injected.txt"))
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Stat(filepath.Join(outside, "moved.txt"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func assertNoLeak(t *testing.T, info *repository.FileInfo, err error) {
	t.Helper()
	if err == nil && info != nil {
		assert.NotEqual(t, prefixAllowlistMarker, info.Data, "read %s from outside the permitted directory", info.Path)
	}
	assert.Error(t, err)
}

func shippedHome(t *testing.T) (string, []string) {
	t.Helper()
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "conf", "provisioning"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "devenv", "dev-dashboards"), 0o750))
	permitted := []string{
		filepath.Join(home, "devenv", "dev-dashboards"),
		filepath.Join(home, "conf", "provisioning"),
	}
	return home, permitted
}

func plantMarker(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, prefixAllowlistMarkerName), prefixAllowlistMarker, 0o600))
}

func shippedResolver(t *testing.T, home string, permitted []string) *LocalFolderResolver {
	t.Helper()
	copied := append([]string(nil), permitted...)
	extra := Extra(home, copied, nil).(*extra)
	return extra.resolver
}

func localRepo(path string) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "local-sync",
			Finalizers: []string{repository.CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Local sync",
			Type:  provisioning.LocalRepositoryType,
			Local: &provisioning.LocalRepositoryConfig{Path: path},
			Sync: provisioning.SyncOptions{
				Enabled: true,
				Target:  provisioning.SyncTargetTypeFolder,
			},
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
		},
	}
}

// admitAndBuild runs admission and then builds the repository from the same
// object. Building resolves the folder again and stores that path.
func admitAndBuild(t *testing.T, home string, permitted []string, cfg *provisioning.Repository) (*localRepository, error) {
	t.Helper()
	copied := append([]string(nil), permitted...)
	extra := Extra(home, copied, nil)
	factory, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{
			provisioning.LocalRepositoryType:  {},
			provisioning.GitRepositoryType:    {},
			provisioning.GitHubRepositoryType: {},
		},
		[]repository.Extra{extra},
		noop.NewTracerProvider().Tracer("prefix-allowlist-test"),
	)
	require.NoError(t, err)

	validator := repository.NewValidator(false, factory)
	admissionValidator := repository.NewAdmissionValidator(
		[]provisioning.SyncTargetType{
			provisioning.SyncTargetTypeFolder,
			provisioning.SyncTargetTypeFolderless,
		},
		validator,
	)
	attr := admission.NewAttributesRecord(
		cfg,
		nil,
		provisioning.RepositoryResourceInfo.GroupVersionKind(),
		"default",
		cfg.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		"",
		admission.Create,
		nil,
		false,
		&user.DefaultInfo{Name: "org-admin"},
	)
	admissionErr := admissionValidator.Validate(context.Background(), attr, nil)

	built, err := factory.Build(context.Background(), cfg)
	require.NoError(t, err)
	repo, ok := built.(*localRepository)
	require.True(t, ok)
	return repo, admissionErr
}

func isolateWorkdir(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(t.TempDir()))
	t.Cleanup(func() {
		require.NoError(t, os.Chdir(wd))
	})
}

func dirSnapshot(t *testing.T, root string) string {
	t.Helper()
	info, err := os.Stat(root)
	if os.IsNotExist(err) {
		return "<absent>"
	}
	require.NoError(t, err)
	require.True(t, info.IsDir())

	var b strings.Builder
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			fmt.Fprintf(&b, "d %s\n", rel)
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "f %s %s\n", rel, data)
		return nil
	})
	require.NoError(t, err)
	return b.String()
}

func pathIsWithin(dir, candidate string) bool {
	dir = strings.TrimSuffix(safepath.Clean(dir), "/")
	candidate = strings.TrimSuffix(safepath.Clean(candidate), "/")
	if dir == "" || candidate == "" {
		return false
	}
	return candidate == dir || strings.HasPrefix(candidate, dir+"/")
}
