package resource

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioningadmission "github.com/grafana/grafana/apps/provisioning/pkg/apis/admission"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	gitrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
)

// TestTenantWatcher_DoesNotRestorePendingDeleteLabel shows the precondition of
// the lock bypass: once labeling is marked complete, a later reconcile does
// not put the label back, including after it has been removed from storage.
func TestTenantWatcher_DoesNotRestorePendingDeleteLabel(t *testing.T) {
	ds := newDataStore(setupBadgerKV(t), nil)
	collector := &writeEventCollector{}
	tw := &TenantWatcher{
		log:                log.NewNopLogger(),
		pendingDeleteStore: newPendingDeleteStore(ds.kv),
		dataStore:          ds,
		writeEvent: func(ctx context.Context, event *WriteEvent) (int64, error) {
			if _, err := collector.append(ctx, event); err != nil {
				return 0, err
			}
			return persistWatchedWrite(t, ds, event)
		},
		stopCh: make(chan struct{}),
	}

	frozen := lockedGitRepository()
	saveRepository(t, ds, frozen, 1)

	tw.handleTenant(t.Context(), pendingDeleteTenant(frozen.Namespace, "2026-03-01T00:00:00Z"))
	record, err := tw.pendingDeleteStore.Get(t.Context(), frozen.Namespace)
	require.NoError(t, err)
	require.True(t, record.LabelingComplete)
	require.Len(t, collector.all(), 1)
	require.Equal(t, "true", collector.all()[0].Object.GetLabels()[labelPendingDelete])

	tw.handleTenant(t.Context(), pendingDeleteTenant(frozen.Namespace, "2026-03-01T00:00:00Z"))
	require.Len(t, collector.all(), 1, "a completed labeling pass must not write the label again")

	stripped := readRepository(t, ds, frozen.Namespace, frozen.Name)
	delete(stripped.Labels, labelPendingDelete)
	saveRepository(t, ds, stripped, 3)

	tw.handleTenant(t.Context(), pendingDeleteTenant(frozen.Namespace, "2026-03-01T00:00:00Z"))
	require.Len(t, collector.all(), 1, "the watcher must not put the label back after labeling is complete")
	left := readRepository(t, ds, frozen.Namespace, frozen.Name)
	_, stillLocked := left.Labels[labelPendingDelete]
	require.False(t, stillLocked)
}

// TestPendingDeleteLock_UserUpdateAfterLabeling uses the repository the tenant
// watcher just labeled. Dropping that label in the same request that points
// the repository at another remote must be rejected, and the stored document
// must stay locked. The watcher write above goes through WriteEvent, not
// admission, so the platform can still clear the label itself.
func TestPendingDeleteLock_UserUpdateAfterLabeling(t *testing.T) {
	ds := newDataStore(setupBadgerKV(t), nil)
	collector := &writeEventCollector{}
	tw := &TenantWatcher{
		log:                log.NewNopLogger(),
		pendingDeleteStore: newPendingDeleteStore(ds.kv),
		dataStore:          ds,
		writeEvent: func(ctx context.Context, event *WriteEvent) (int64, error) {
			if _, err := collector.append(ctx, event); err != nil {
				return 0, err
			}
			return persistWatchedWrite(t, ds, event)
		},
		stopCh: make(chan struct{}),
	}

	original := lockedGitRepository()
	saveRepository(t, ds, original, 1)
	tw.handleTenant(t.Context(), pendingDeleteTenant(original.Namespace, "2026-03-01T00:00:00Z"))
	require.Len(t, collector.all(), 1)

	frozen := readRepository(t, ds, original.Namespace, original.Name)
	require.Equal(t, "true", frozen.Labels[appcontroller.LabelPendingDelete])
	require.Equal(t, "https://example.com/org/original", frozen.URL())

	// The platform clears the label through this store, not through admission.
	// A user update is a different path and is checked below.
	tw.handleTenant(t.Context(), &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": original.Namespace}}})
	cleared := readRepository(t, ds, original.Namespace, original.Name)
	_, clearedLabel := cleared.Labels[labelPendingDelete]
	require.False(t, clearedLabel, "the tenant watcher clears the label through the resource store")

	// Re-lock, as a stack that is still pending deletion.
	saveRepository(t, ds, frozen, 5)
	require.NoError(t, tw.pendingDeleteStore.Upsert(t.Context(), original.Namespace, PendingDeleteRecord{
		DeleteAfter:      "2026-03-01T00:00:00Z",
		LabelingComplete: true,
	}))

	updated := frozen.DeepCopy()
	updated.Labels = nil
	updated.Spec.Git = &provisioning.GitRepositoryConfig{URL: "https://example.com/org/retargeted", Branch: "main"}
	updated.Secure.Token = common.InlineSecureValue{Name: "replacement-token-ref"}

	factory, err := repository.ProvideFactory(
		map[provisioning.RepositoryType]struct{}{provisioning.GitRepositoryType: {}},
		[]repository.Extra{gitrepo.Extra(nil, false, nil, nil)},
		tracing.InitializeTracerForTest(),
	)
	require.NoError(t, err)
	mutator := repository.NewAdmissionMutator(factory, 0)
	handler := provisioningadmission.NewHandler()
	handler.RegisterValidator(provisioning.RepositoryResourceInfo.GetName(), repository.NewAdmissionValidator(
		[]provisioning.SyncTargetType{provisioning.SyncTargetTypeFolder},
		repository.NewValidator(false, factory),
	))
	attrs := admission.NewAttributesRecord(
		updated, frozen,
		provisioning.RepositoryResourceInfo.GroupVersionKind(),
		frozen.Namespace, frozen.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		"", admission.Update, nil, false, &user.DefaultInfo{Name: "org-admin"},
	)
	require.NoError(t, mutator.Mutate(context.Background(), attrs, nil))
	grafanaregistry.NewStrategy(nil, provisioning.RepositoryResourceInfo.GroupVersion()).PrepareForUpdate(context.Background(), updated, frozen)
	admitErr := handler.Validate(context.Background(), attrs, nil)

	if admitErr == nil {
		saveRepository(t, ds, updated, 6)
	}

	stored := readRepository(t, ds, frozen.Namespace, frozen.Name)
	require.Equal(t, "https://example.com/org/original", stored.URL())
	require.Equal(t, "original-token-ref", stored.Secure.Token.Name)
	require.Equal(t, "true", stored.Labels[appcontroller.LabelPendingDelete])
	require.Error(t, admitErr)
	require.Truef(t, apierrors.IsForbidden(admitErr), "pending-delete lock must reject the update, got %v", admitErr)
	require.ErrorContains(t, admitErr, "namespace is pending deletion")
}

func lockedGitRepository() *provisioning.Repository {
	return &provisioning.Repository{
		TypeMeta: metav1.TypeMeta{APIVersion: provisioning.APIVERSION, Kind: "Repository"},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync",
			Namespace:  "default",
			Finalizers: []string{repository.CleanFinalizer},
			Generation: 2,
		},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Type:  provisioning.GitRepositoryType,
			Sync: provisioning.SyncOptions{
				Enabled:         true,
				Target:          provisioning.SyncTargetTypeFolder,
				IntervalSeconds: 60,
			},
			Git:       &provisioning.GitRepositoryConfig{URL: "https://example.com/org/original", Branch: "main"},
			Workflows: []provisioning.Workflow{},
		},
		Secure: provisioning.SecureValues{Token: common.InlineSecureValue{Name: "original-token-ref"}},
	}
}

func saveRepository(t *testing.T, ds *dataStore, repo *provisioning.Repository, rv int64) {
	t.Helper()
	data, err := json.Marshal(repo)
	require.NoError(t, err)
	require.NoError(t, ds.Save(t.Context(), DataKey{
		Namespace:       repo.Namespace,
		Group:           provisioning.GROUP,
		Resource:        provisioning.RepositoryResourceInfo.GetName(),
		Name:            repo.Name,
		ResourceVersion: rv,
		Action:          DataActionUpdated,
	}, bytes.NewReader(data)))
}

func readRepository(t *testing.T, ds *dataStore, namespace, name string) *provisioning.Repository {
	t.Helper()
	key, err := ds.GetLatestResourceKey(t.Context(), GetRequestKey{
		Group:     provisioning.GROUP,
		Resource:  provisioning.RepositoryResourceInfo.GetName(),
		Namespace: namespace,
		Name:      name,
	})
	require.NoError(t, err)
	reader, err := ds.Get(t.Context(), key)
	require.NoError(t, err)
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	repo := &provisioning.Repository{}
	require.NoError(t, json.Unmarshal(data, repo))
	return repo
}

func persistWatchedWrite(t *testing.T, ds *dataStore, event *WriteEvent) (int64, error) {
	t.Helper()
	rv := event.PreviousRV + 1
	err := ds.Save(t.Context(), DataKey{
		Namespace:       event.Key.Namespace,
		Group:           event.Key.Group,
		Resource:        event.Key.Resource,
		Name:            event.Key.Name,
		ResourceVersion: rv,
		Action:          DataActionUpdated,
	}, bytes.NewReader(event.Value))
	return rv, err
}
