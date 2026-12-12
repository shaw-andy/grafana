package repository

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/admission"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
)

// shippingSyncTargets is the allowlist Grafana ships in conf/defaults.ini
// ([provisioning] allowed_targets). Instance sync is intentionally absent.
func shippingSyncTargets() []provisioning.SyncTargetType {
	return []provisioning.SyncTargetType{
		provisioning.SyncTargetTypeFolder,
		provisioning.SyncTargetTypeFolderless,
	}
}

func newSyncTargetAllowlistValidator(t *testing.T, allowed []provisioning.SyncTargetType) *AdmissionValidator {
	t.Helper()
	mockFactory := NewMockFactory(t)
	mockFactory.EXPECT().Validate(mock.Anything, mock.Anything).Return(field.ErrorList{}).Maybe()
	return NewAdmissionValidator(allowed, NewValidator(false, mockFactory))
}

func syncTargetRepo(target provisioning.SyncTargetType, enabled bool) *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "test",
			Finalizers: []string{CleanFinalizer},
		},
		Spec: provisioning.RepositorySpec{
			Title: "Test Repo",
			Type:  provisioning.GitHubRepositoryType,
			Sync: provisioning.SyncOptions{
				Enabled:         enabled,
				Target:          target,
				IntervalSeconds: 60,
			},
		},
	}
}

func requireSyncTargetRejected(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.ErrorContains(t, err, "sync target is not supported")
}

// TestAdmissionValidator_SyncTargetAllowlist is the spec for the server allowlist.
// The list must be applied to the object being admitted on every create and every
// update. A target that is not in the list is rejected even when sync is still
// disabled, so it cannot be stored and then enabled later. An empty target with
// sync disabled stays valid: the onboarding flow fills the target in before sync
// is turned on, and enabling sync with an empty target is already rejected.
func TestAdmissionValidator_SyncTargetAllowlist(t *testing.T) {
	allowed := shippingSyncTargets()

	t.Run("create with sync enabled rejects instance", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, nil, admission.Create), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("create with sync disabled still rejects instance", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, false)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, nil, admission.Create), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("create with sync disabled and no target is still allowed", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		repo := syncTargetRepo("", false)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, nil, admission.Create), nil)
		require.NoError(t, err)
	})

	t.Run("create allows folder and folderless", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		for _, target := range allowed {
			repo := syncTargetRepo(target, true)
			err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, nil, admission.Create), nil)
			require.NoError(t, err)
		}
	})

	t.Run("create allows instance when the server allowlist includes it", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, append(shippingSyncTargets(), provisioning.SyncTargetTypeInstance))
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, nil, admission.Create), nil)
		require.NoError(t, err)
	})

	t.Run("update that enables sync keeps a disallowed target and is rejected", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeInstance, false)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, old, admission.Update), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("update that switches the target to instance is rejected", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeFolder, true)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, old, admission.Update), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("update that leaves a disallowed target in place is rejected", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		repo.Spec.Title = "Renamed"
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, old, admission.Update), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("update that keeps sync disabled still rejects a disallowed target", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeFolder, false)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, false)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, old, admission.Update), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("update may replace a disallowed target with an allowed one", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeInstance, false)
		repo := syncTargetRepo(provisioning.SyncTargetTypeFolder, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, old, admission.Update), nil)
		require.NoError(t, err)
	})

	t.Run("update that enables sync on an allowed target is accepted", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeFolder, false)
		repo := syncTargetRepo(provisioning.SyncTargetTypeFolder, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(repo, old, admission.Update), nil)
		require.NoError(t, err)
	})

	t.Run("status subresource that changes the target to instance is rejected", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		old := syncTargetRepo(provisioning.SyncTargetTypeFolder, true)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributesWithSubresource(repo, old, admission.Update, "status"), nil)
		requireSyncTargetRejected(t, err)
	})

	t.Run("pure status patch of an already stored instance repository is not rechecked", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		repo := syncTargetRepo(provisioning.SyncTargetTypeInstance, true)
		old := repo.DeepCopy()
		repo.Status.Health.Healthy = true
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributesWithSubresource(repo, old, admission.Update, "status"), nil)
		require.NoError(t, err)
	})

	t.Run("the decision follows the object in this request", func(t *testing.T) {
		v := newSyncTargetAllowlistValidator(t, allowed)
		folder := syncTargetRepo(provisioning.SyncTargetTypeFolder, true)
		require.NoError(t, v.Validate(context.Background(), newAdmissionValidatorTestAttributes(folder, nil, admission.Create), nil))

		instance := syncTargetRepo(provisioning.SyncTargetTypeInstance, false)
		err := v.Validate(context.Background(), newAdmissionValidatorTestAttributes(instance, nil, admission.Create), nil)
		requireSyncTargetRejected(t, err)
	})
}
