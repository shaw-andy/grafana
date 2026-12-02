package jobs

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/user"

	provisioningadmission "github.com/grafana/grafana/apps/provisioning/pkg/apis/admission"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	appcontroller "github.com/grafana/grafana/apps/provisioning/pkg/controller"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	gitrepo "github.com/grafana/grafana/apps/provisioning/pkg/repository/git"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/infra/tracing"
)

func TestPendingDeleteLock_QueuedJobsStaySkipped(t *testing.T) {
	const (
		namespace           = "default"
		originalURL         = "https://example.com/org/original"
		retargetedURL       = "https://example.com/org/retargeted"
		originalTokenRef    = "original-token-ref"
		replacementTokenRef = "replacement-token-ref"
	)

	frozen := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "git-sync",
			Namespace:  namespace,
			Finalizers: []string{repository.CleanFinalizer},
			Labels:     map[string]string{appcontroller.LabelPendingDelete: "true"},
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
			Git:       &provisioning.GitRepositoryConfig{URL: originalURL, Branch: "main"},
			Workflows: []provisioning.Workflow{},
		},
		Secure: provisioning.SecureValues{Token: common.InlineSecureValue{Name: originalTokenRef}},
	}
	updated := frozen.DeepCopy()
	updated.Labels = nil
	updated.Spec.Git = &provisioning.GitRepositoryConfig{URL: retargetedURL, Branch: "main"}
	updated.Secure.Token = common.InlineSecureValue{Name: replacementTokenRef}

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
		namespace, frozen.Name,
		provisioning.RepositoryResourceInfo.GroupVersionResource(),
		"", admission.Update, nil, false, &user.DefaultInfo{Name: "org-admin"},
	)
	require.NoError(t, mutator.Mutate(context.Background(), attrs, nil))
	grafanaregistry.NewStrategy(nil, provisioning.RepositoryResourceInfo.GroupVersion()).PrepareForUpdate(context.Background(), updated, frozen)
	admitErr := handler.Validate(context.Background(), attrs, nil)

	committed := frozen.DeepCopy()
	if admitErr == nil {
		committed = updated.DeepCopy()
	}

	for _, action := range []provisioning.JobAction{
		provisioning.JobActionPull,
		provisioning.JobActionPush,
		provisioning.JobActionMigrate,
	} {
		t.Run(string(action), func(t *testing.T) {
			worker := &recordingWorker{}
			repoGetter := &MockRepoGetter{}
			recorder := &MockJobProgressRecorder{}
			mockRepo := &repository.MockRepository{}
			mockRepo.On("Config").Return(committed)

			repoGetter.EXPECT().GetRepository(mock.Anything, namespace, frozen.Name).Return(mockRepo, nil)
			recorder.EXPECT().Record(mock.Anything, mock.Anything).Return().Maybe()

			driver := &jobProcessor{
				workers:    []Worker{worker},
				repoGetter: repoGetter,
				currentJob: &provisioning.Job{
					ObjectMeta: metav1.ObjectMeta{Name: "queued-job", Namespace: namespace},
					Spec:       provisioning.JobSpec{Repository: frozen.Name, Action: action},
				},
			}

			require.NoError(t, driver.processJob(context.Background(), recorder))
			require.Falsef(t, worker.processed, "job %s ran after the pending-delete label was removed", action)
		})
	}

	require.Equal(t, originalURL, committed.URL())
	require.Equal(t, "true", committed.Labels[appcontroller.LabelPendingDelete])
	require.Error(t, admitErr)
	require.Truef(t, apierrors.IsForbidden(admitErr), "pending-delete lock must reject the update, got %v", admitErr)
	require.ErrorContains(t, admitErr, "namespace is pending deletion")
}

type recordingWorker struct {
	processed bool
}

func (w *recordingWorker) IsSupported(context.Context, provisioning.Job) bool { return true }

func (w *recordingWorker) Process(context.Context, repository.Repository, provisioning.Job, JobProgressRecorder) error {
	w.processed = true
	return nil
}
