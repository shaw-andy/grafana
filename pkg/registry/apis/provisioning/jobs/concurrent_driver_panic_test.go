package jobs

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
)

// TestConcurrentJobDriver_PanicKeepsWorkersAndCompletesJobAsError is the spec
// for a panic while a job worker applies a repository file.
//
// processJobWithLeaseCheck runs processJob on its own goroutine and waits for
// that goroutine to send a result. Nothing recovers a panic there, so the
// panic leaves the process. The fixed driver must catch it on that goroutine,
// finish the job in the error state exactly once, leave the worker pool up,
// and still run a later job. Rollback re-lists the job only when it was not
// completed, matching the store (a completed job is already gone).
func TestConcurrentJobDriver_PanicKeepsWorkersAndCompletesJobAsError(t *testing.T) {
	const workers = 3 // register.go and the operator both default to three drivers

	poison := &provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "test-ns", Name: "poison-job", ResourceVersion: "1"},
		Spec:       provisioning.JobSpec{Repository: "test-repo", Action: provisioning.JobActionPull},
	}
	healthy := &provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "test-ns", Name: "healthy-job", ResourceVersion: "1"},
		Spec:       provisioning.JobSpec{Repository: "test-repo", Action: provisioning.JobActionPull},
	}

	var claims atomic.Int32
	var poisonCompleted atomic.Bool
	poisonDone := make(chan provisioning.JobStatus, 1)
	healthyDone := make(chan struct{}, 1)

	var driver *ConcurrentJobDriver

	store := &MockStore{}
	store.EXPECT().Claim(mock.Anything, "test-ns", mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _, name, _ string) (*provisioning.Job, func(), error) {
			claims.Add(1)
			job := poison
			if name == healthy.Name {
				job = healthy
			}
			claimed := job.DeepCopy()
			if claimed.Labels == nil {
				claimed.Labels = map[string]string{}
			}
			claimed.Labels[LabelJobClaim] = "1000000000000"
			claimed.Labels[LabelJobClaimOwner] = "owner"
			return claimed, func() {
				// A completed job has been removed; the store's rollback sees
				// NotFound and does not put it back. A panic never completes
				// the job, so the claim is cleared and the re-list enqueues it.
				if name == poison.Name && poisonCompleted.Load() {
					return
				}
				if name == poison.Name {
					driver.EventHandler().AddFunc(poison.DeepCopy(), false)
				}
			}, nil
		})
	store.EXPECT().Update(mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, job *provisioning.Job) (*provisioning.Job, error) {
			return job.DeepCopy(), nil
		}).Maybe()
	store.EXPECT().Get(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _, name string) (*provisioning.Job, error) {
			if name == healthy.Name {
				return healthy.DeepCopy(), nil
			}
			return poison.DeepCopy(), nil
		}).Maybe()
	store.EXPECT().RenewLease(mock.Anything, mock.Anything).Return(nil).Maybe()
	store.EXPECT().Complete(mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, job *provisioning.Job) error {
			if job.Name == poison.Name {
				poisonCompleted.Store(true)
				poisonDone <- job.Status
				return nil
			}
			healthyDone <- struct{}{}
			return nil
		})

	history := &MockHistoryWriter{}
	history.EXPECT().WriteJob(mock.Anything, mock.Anything).Return(nil).Maybe()

	mockRepo := &repository.MockRepository{}
	mockRepo.On("Config").Return(makeRepoConfig("test-repo", nil, nil))
	repoGetter := &MockRepoGetter{}
	repoGetter.EXPECT().GetRepository(mock.Anything, "test-ns", "test-repo").Return(mockRepo, nil)

	worker := &MockWorker{}
	worker.EXPECT().IsSupported(mock.Anything, mock.Anything).Return(true)
	worker.EXPECT().Process(mock.Anything, mockRepo, mock.Anything, mock.Anything).
		Run(func(_ context.Context, _ repository.Repository, job provisioning.Job, _ JobProgressRecorder) {
			if job.Name == poison.Name {
				panic("empty repository file")
			}
		}).Return(nil)

	driver = newTestConcurrentDriver(t, workers, store, repoGetter, history, &JobMetrics{}, worker)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- driver.Run(ctx) }()

	driver.EventHandler().AddFunc(poison.DeepCopy(), false)

	select {
	case status := <-poisonDone:
		require.Equal(t, provisioning.JobStateError, status.State)
	case <-time.After(5 * time.Second):
		t.Fatalf("panicking job was not completed as an error (claims=%d); workers exited and the job was requeued", claims.Load())
	}

	driver.EventHandler().AddFunc(healthy.DeepCopy(), false)

	select {
	case <-healthyDone:
	case <-time.After(5 * time.Second):
		t.Fatal("a later job was not processed; the worker pool is no longer running")
	}

	require.Equal(t, int32(2), claims.Load(), "the panicking job must be claimed once, then the later job once")

	cancel()
	require.NoError(t, <-runDone)
}
