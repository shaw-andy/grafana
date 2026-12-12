package migrate

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

// setSyncTargetAllowlist installs the server allowlist on the migration type
// that must enforce it. The field is the same list repository admission receives
// from [provisioning] allowed_targets. A nil list means the caller did not
// configure one (existing unit tests); a non-nil list is authoritative.
func setSyncTargetAllowlist(t *testing.T, target any, allowed []provisioning.SyncTargetType) {
	t.Helper()
	v := reflect.ValueOf(target)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		t.Fatal("allowlist holder must be a non-nil pointer")
	}
	field := v.Elem().FieldByName("allowedTargets")
	want := reflect.TypeOf(allowed)
	if !field.IsValid() || !field.CanSet() || field.Type() != want {
		t.Fatalf("migration must store the server allowlist on settable field allowedTargets %s and refuse a repository whose sync target is outside that list before it exports or deletes anything", want)
	}
	field.Set(reflect.ValueOf(append([]provisioning.SyncTargetType(nil), allowed...)))
}

func shippingSyncTargets() []provisioning.SyncTargetType {
	return []provisioning.SyncTargetType{
		provisioning.SyncTargetTypeFolder,
		provisioning.SyncTargetTypeFolderless,
	}
}

func repoWithTarget(target provisioning.SyncTargetType) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "test-repo", Namespace: "test-namespace"},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitRepositoryType,
			Git:  &provisioning.GitRepositoryConfig{Branch: "main"},
			Sync: provisioning.SyncOptions{Enabled: true, Target: target},
		},
	}
}

func TestMigrationWorker_DisallowedSyncTarget(t *testing.T) {
	job := provisioning.Job{
		Spec: provisioning.JobSpec{
			Action:  provisioning.JobActionMigrate,
			Migrate: &provisioning.MigrateJobOptions{},
		},
	}

	t.Run("instance target is refused before migrate", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		migrator := NewMockMigrator(t)
		worker := NewMigrationWorker(migrator)
		setSyncTargetAllowlist(t, worker, shippingSyncTargets())

		progress := jobs.NewMockJobProgressRecorder(t)
		progress.On("SetTotal", mock.Anything, mock.Anything).Maybe()
		repo := repository.NewMockRepository(t)
		repo.On("Config").Return(repoWithTarget(provisioning.SyncTargetTypeInstance))

		err := worker.Process(context.Background(), repo, job, progress)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
		migrator.AssertNotCalled(t, "Migrate", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unset target is refused because migration treats it as instance", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		migrator := NewMockMigrator(t)
		worker := NewMigrationWorker(migrator)
		setSyncTargetAllowlist(t, worker, shippingSyncTargets())

		progress := jobs.NewMockJobProgressRecorder(t)
		progress.On("SetTotal", mock.Anything, mock.Anything).Maybe()
		repo := repository.NewMockRepository(t)
		repo.On("Config").Return(repoWithTarget(""))

		err := worker.Process(context.Background(), repo, job, progress)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
		migrator.AssertNotCalled(t, "Migrate", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("folder target is migrated", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		migrator := NewMockMigrator(t)
		migrator.On("Migrate", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		worker := NewMigrationWorker(migrator)
		setSyncTargetAllowlist(t, worker, shippingSyncTargets())

		progress := jobs.NewMockJobProgressRecorder(t)
		progress.On("SetTotal", mock.Anything, 10).Return()
		repo := repository.NewMockRepository(t)
		repo.On("Config").Return(repoWithTarget(provisioning.SyncTargetTypeFolder))

		require.NoError(t, worker.Process(context.Background(), repo, job, progress))
	})

	t.Run("instance target is migrated when the allowlist includes it", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		migrator := NewMockMigrator(t)
		migrator.On("Migrate", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		worker := NewMigrationWorker(migrator)
		setSyncTargetAllowlist(t, worker, append(shippingSyncTargets(), provisioning.SyncTargetTypeInstance))

		progress := jobs.NewMockJobProgressRecorder(t)
		progress.On("SetTotal", mock.Anything, 10).Return()
		repo := repository.NewMockRepository(t)
		repo.On("Config").Return(repoWithTarget(provisioning.SyncTargetTypeInstance))

		require.NoError(t, worker.Process(context.Background(), repo, job, progress))
	})
}

func TestUnifiedStorageMigrator_DisallowedSyncTarget(t *testing.T) {
	job := provisioning.Job{Spec: provisioning.JobSpec{Migrate: &provisioning.MigrateJobOptions{}}}

	t.Run("instance target does not export or clean", func(t *testing.T) {
		migrator, exportWorker, _, cleaner, progress, repo := newAllowlistMigrator(t, repoWithTarget(provisioning.SyncTargetTypeInstance))
		setSyncTargetAllowlist(t, migrator, shippingSyncTargets())

		err := migrator.Migrate(context.Background(), repo, job, progress)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
		exportWorker.AssertNotCalled(t, "Process", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		cleaner.AssertNotCalled(t, "Clean", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unset target does not export or clean", func(t *testing.T) {
		migrator, exportWorker, _, cleaner, progress, repo := newAllowlistMigrator(t, repoWithTarget(""))
		setSyncTargetAllowlist(t, migrator, shippingSyncTargets())

		err := migrator.Migrate(context.Background(), repo, job, progress)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
		exportWorker.AssertNotCalled(t, "Process", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		cleaner.AssertNotCalled(t, "Clean", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("folder target still exports and pulls", func(t *testing.T) {
		cfg := repoWithTarget(provisioning.SyncTargetTypeFolder)
		migrator, exportWorker, syncWorker, _, progress, repo := newAllowlistMigrator(t, cfg)
		setSyncTargetAllowlist(t, migrator, shippingSyncTargets())
		expectFolderMigration(progress, exportWorker, syncWorker, repo)

		require.NoError(t, migrator.Migrate(context.Background(), repo, job, progress))
	})

	t.Run("instance target still migrates when the allowlist includes it", func(t *testing.T) {
		cfg := repoWithTarget(provisioning.SyncTargetTypeInstance)
		migrator, exportWorker, syncWorker, cleaner, progress, repo := newAllowlistMigrator(t, cfg)
		setSyncTargetAllowlist(t, migrator, append(shippingSyncTargets(), provisioning.SyncTargetTypeInstance))
		expectInstanceMigration(progress, exportWorker, syncWorker, cleaner, repo)

		require.NoError(t, migrator.Migrate(context.Background(), repo, job, progress))
	})
}

func newAllowlistMigrator(t *testing.T, cfg *provisioning.Repository) (*UnifiedStorageMigrator, *jobs.MockWorker, *jobs.MockWorker, *MockNamespaceCleaner, *jobs.MockJobProgressRecorder, *repository.MockRepository) {
	t.Helper()
	exportWorker := jobs.NewMockWorker(t)
	syncWorker := jobs.NewMockWorker(t)
	cleaner := NewMockNamespaceCleaner(t)
	progress := jobs.NewMockJobProgressRecorder(t)
	progress.On("SetMessage", mock.Anything, mock.Anything).Maybe()
	progress.On("StrictMaxErrors", mock.Anything).Maybe()
	progress.On("ResetResults", mock.Anything).Maybe()
	repo := repository.NewMockRepository(t)
	repo.On("Config").Return(cfg)
	return NewUnifiedStorageMigrator(cleaner, exportWorker, syncWorker), exportWorker, syncWorker, cleaner, progress, repo
}

func expectFolderMigration(progress *jobs.MockJobProgressRecorder, exportWorker, syncWorker *jobs.MockWorker, repo *repository.MockRepository) {
	exportWorker.On("Process", mock.Anything, repo, mock.MatchedBy(func(job provisioning.Job) bool {
		return job.Spec.Push != nil
	}), mock.Anything).Return(nil)
	syncWorker.On("Process", mock.Anything, repo, mock.MatchedBy(func(job provisioning.Job) bool {
		return job.Spec.Pull != nil && !job.Spec.Pull.Incremental
	}), progress).Return(nil)
}

func expectInstanceMigration(progress *jobs.MockJobProgressRecorder, exportWorker, syncWorker *jobs.MockWorker, cleaner *MockNamespaceCleaner, repo *repository.MockRepository) {
	expectFolderMigration(progress, exportWorker, syncWorker, repo)
	cleaner.On("Clean", mock.Anything, repo.Config().GetNamespace(), progress).Return(nil)
}
