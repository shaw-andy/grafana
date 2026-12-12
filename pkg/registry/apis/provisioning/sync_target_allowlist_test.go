package provisioning

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

// setJobSyncTargetAllowlist installs the server allowlist consulted before a
// migrate job is accepted. allowedTargets is the list from
// [provisioning] allowed_targets. The check has to use the repository passed
// into authorization, and it has to run before the job is queued.
func setJobSyncTargetAllowlist(t *testing.T, c *jobsConnector, allowed []provisioning.SyncTargetType) {
	t.Helper()
	field := reflect.ValueOf(c).Elem().FieldByName("allowedTargets")
	want := reflect.TypeOf(allowed)
	if !field.IsValid() || !field.CanSet() || field.Type() != want {
		t.Fatalf("jobsConnector must store the server allowlist on settable field allowedTargets %s and reject a migrate job whose repository sync target is outside that list", want)
	}
	field.Set(reflect.ValueOf(append([]provisioning.SyncTargetType(nil), allowed...)))
}

func TestAuthorizeMigrateJob_DisallowedSyncTarget(t *testing.T) {
	featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
	ctx := context.Background()
	shipping := []provisioning.SyncTargetType{
		provisioning.SyncTargetTypeFolder,
		provisioning.SyncTargetTypeFolderless,
	}

	newConnector := func(t *testing.T, allowed []provisioning.SyncTargetType) *jobsConnector {
		t.Helper()
		accessMock := auth.NewMockAccessChecker(t)
		accessMock.EXPECT().Check(mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		c := &jobsConnector{access: accessMock, clients: newJobAuthClients(t)}
		setJobSyncTargetAllowlist(t, c, allowed)
		return c
	}

	t.Run("instance target is rejected before the job is authorized to export", func(t *testing.T) {
		c := newConnector(t, shipping)
		spec := provisioning.JobSpec{Action: provisioning.JobActionMigrate, Migrate: &provisioning.MigrateJobOptions{}}
		cfg := &provisioning.Repository{Spec: provisioning.RepositorySpec{Sync: provisioning.SyncOptions{Target: provisioning.SyncTargetTypeInstance}}}

		err := c.authorizeJob(ctx, repository.NewMockReader(t), cfg, spec)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
	})

	t.Run("instance target is rejected even when deletion is skipped", func(t *testing.T) {
		c := newConnector(t, shipping)
		spec := provisioning.JobSpec{
			Action:  provisioning.JobActionMigrate,
			Migrate: &provisioning.MigrateJobOptions{SkipResourceDeletion: true},
		}
		cfg := &provisioning.Repository{Spec: provisioning.RepositorySpec{Sync: provisioning.SyncOptions{Target: provisioning.SyncTargetTypeInstance}}}

		err := c.authorizeMigrateJob(ctx, repository.NewMockReader(t), cfg, spec)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
	})

	t.Run("unset target is rejected because migration treats it as instance", func(t *testing.T) {
		c := newConnector(t, shipping)
		spec := provisioning.JobSpec{Action: provisioning.JobActionMigrate, Migrate: &provisioning.MigrateJobOptions{}}
		cfg := &provisioning.Repository{Spec: provisioning.RepositorySpec{Sync: provisioning.SyncOptions{}}}

		err := c.authorizeMigrateJob(ctx, repository.NewMockReader(t), cfg, spec)
		require.Error(t, err)
		require.ErrorContains(t, err, "sync target is not supported")
	})

	t.Run("folder target is still accepted", func(t *testing.T) {
		c := newConnector(t, shipping)
		spec := provisioning.JobSpec{Action: provisioning.JobActionMigrate, Migrate: &provisioning.MigrateJobOptions{SkipResourceDeletion: true}}
		cfg := &provisioning.Repository{Spec: provisioning.RepositorySpec{Sync: provisioning.SyncOptions{Target: provisioning.SyncTargetTypeFolder}}}

		require.NoError(t, c.authorizeMigrateJob(ctx, repository.NewMockReader(t), cfg, spec))
	})

	t.Run("instance target is accepted when the allowlist includes it", func(t *testing.T) {
		c := newConnector(t, append(shipping, provisioning.SyncTargetTypeInstance))
		spec := provisioning.JobSpec{Action: provisioning.JobActionMigrate, Migrate: &provisioning.MigrateJobOptions{SkipResourceDeletion: true}}
		cfg := &provisioning.Repository{Spec: provisioning.RepositorySpec{Sync: provisioning.SyncOptions{Target: provisioning.SyncTargetTypeInstance}}}

		require.NoError(t, c.authorizeMigrateJob(ctx, repository.NewMockReader(t), cfg, spec))
	})
}
