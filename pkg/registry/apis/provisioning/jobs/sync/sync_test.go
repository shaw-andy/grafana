package sync

import (
	"context"
	"fmt"
	"testing"
	"time"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/prometheus/client_golang/prometheus"
	mock "github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type mockReaderWriter struct {
	*repository.MockRepository
	*repository.MockVersioned
}

// FIXME: understand how the MockRepository was generated as it seems
// stale and it's causing collisions for the embedded
func (m *mockReaderWriter) History(ctx context.Context, path, ref string) ([]provisioning.HistoryItem, error) {
	return m.MockVersioned.History(ctx, path, ref)
}

func (m *mockReaderWriter) LatestRef(ctx context.Context) (string, error) {
	return m.MockVersioned.LatestRef(ctx)
}

func (m *mockReaderWriter) CompareFiles(ctx context.Context, base, ref string) ([]repository.VersionedFileChange, error) {
	return m.MockVersioned.CompareFiles(ctx, base, ref)
}

func (m *mockReaderWriter) Move(ctx context.Context, oldPath, newPath, ref, message string) error {
	args := m.MockRepository.Called(ctx, oldPath, newPath, ref, message)
	return args.Error(0)
}

func TestSyncer_Sync(t *testing.T) {
	tests := []struct {
		name             string
		options          provisioning.SyncJobOptions
		setupMocks       func(*mockReaderWriter, *resources.MockRepositoryResources, *resources.MockResourceClients, *jobs.MockJobProgressRecorder, *MockCompareFn, *MockFullSyncFn, *MockIncrementalSyncFn)
		expectedRef      string
		expectedError    string
		expectedMessages []string
		expectedFinalMsg string
		// expectedVariance is the variance the sync must tag on the recorder. Empty
		// means the path returns before choosing a sync and must not tag anything.
		expectedVariance string
	}{
		{
			name: "successful full sync",
			options: provisioning.SyncJobOptions{
				Incremental: false,
			},
			expectedVariance: "full",
			setupMocks: func(repo *mockReaderWriter, repoResources *resources.MockRepositoryResources, clients *resources.MockResourceClients, progress *jobs.MockJobProgressRecorder, compareFn *MockCompareFn, fullSyncFn *MockFullSyncFn, incrementalSyncFn *MockIncrementalSyncFn) {
				repo.MockRepository.On("Config").Return(&provisioning.Repository{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test-repo",
					},
					Spec: provisioning.RepositorySpec{
						Title: "Test Repo",
					},
				})
				repo.MockVersioned.On("LatestRef", mock.Anything).Return("new-ref", nil)

				progress.On("SetMessage", mock.Anything, "full sync").Return()
				fullSyncFn.EXPECT().Execute(mock.Anything, mock.Anything, mock.Anything, mock.Anything, "new-ref", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
			},
			expectedMessages: []string{"full sync"},
		},
		{
			name: "successful incremental sync",
			options: provisioning.SyncJobOptions{
				Incremental: true,
			},
			expectedVariance: "incremental",
			setupMocks: func(repo *mockReaderWriter, repoResources *resources.MockRepositoryResources, clients *resources.MockResourceClients, progress *jobs.MockJobProgressRecorder, compareFn *MockCompareFn, fullSyncFn *MockFullSyncFn, incrementalSyncFn *MockIncrementalSyncFn) {
				repo.MockRepository.On("Config").Return(&provisioning.Repository{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test-repo",
					},
					Status: provisioning.RepositoryStatus{
						Sync: provisioning.SyncStatus{
							LastRef: "old-ref",
						},
					},
				})
				repo.MockVersioned.On("LatestRef", mock.Anything).Return("new-ref", nil)
				progress.On("SetMessage", mock.Anything, "incremental sync").Return()
				incrementalSyncFn.EXPECT().Execute(mock.Anything, mock.Anything, "old-ref", "new-ref", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
			},
			expectedRef:      "new-ref",
			expectedMessages: []string{"incremental sync"},
		},
		{
			name: "quota exceeded defaults to full sync",
			options: provisioning.SyncJobOptions{
				Incremental: true,
			},
			expectedVariance: "full",
			setupMocks: func(repo *mockReaderWriter, repoResources *resources.MockRepositoryResources, clients *resources.MockResourceClients, progress *jobs.MockJobProgressRecorder, compareFn *MockCompareFn, fullSyncFn *MockFullSyncFn, incrementalSyncFn *MockIncrementalSyncFn) {
				repo.MockRepository.On("Config").Return(&provisioning.Repository{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test-repo",
					},
					Status: provisioning.RepositoryStatus{
						Sync: provisioning.SyncStatus{
							LastRef: "old-ref",
						},
						Quota: provisioning.QuotaStatus{
							MaxResourcesPerRepository: 100,
						},
						Conditions: []metav1.Condition{
							{
								Type:   provisioning.ConditionTypeResourceQuota,
								Status: metav1.ConditionFalse,
								Reason: provisioning.ReasonQuotaExceeded,
							},
						},
					},
				})
				repo.MockVersioned.On("LatestRef", mock.Anything).Return("new-ref", nil)
				progress.On("SetMessage", mock.Anything, "full sync").Return()
				fullSyncFn.EXPECT().Execute(mock.Anything, mock.Anything, mock.Anything, mock.Anything, "new-ref", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
			},
			expectedMessages: []string{"full sync"},
		},
		{
			name: "latest ref error",
			options: provisioning.SyncJobOptions{
				Incremental: true,
			},
			setupMocks: func(repo *mockReaderWriter, repoResources *resources.MockRepositoryResources, clients *resources.MockResourceClients, progress *jobs.MockJobProgressRecorder, compareFn *MockCompareFn, fullSyncFn *MockFullSyncFn, incrementalSyncFn *MockIncrementalSyncFn) {
				repo.MockRepository.On("Config").Return(&provisioning.Repository{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test-repo",
					},
					Status: provisioning.RepositoryStatus{
						Sync: provisioning.SyncStatus{
							LastRef: "old-ref",
						},
					},
				})
				repo.MockVersioned.On("LatestRef", mock.Anything).Return("", fmt.Errorf("failed to get latest ref"))
			},
			expectedError: "get latest ref: failed to get latest ref",
		},
		{
			name: "incremental sync error",
			options: provisioning.SyncJobOptions{
				Incremental: true,
			},
			expectedVariance: "incremental",
			setupMocks: func(repo *mockReaderWriter, repoResources *resources.MockRepositoryResources, clients *resources.MockResourceClients, progress *jobs.MockJobProgressRecorder, compareFn *MockCompareFn, fullSyncFn *MockFullSyncFn, incrementalSyncFn *MockIncrementalSyncFn) {
				repo.MockRepository.On("Config").Return(&provisioning.Repository{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test-repo",
					},
					Status: provisioning.RepositoryStatus{
						Sync: provisioning.SyncStatus{
							LastRef: "old-ref",
						},
					},
				})
				repo.MockVersioned.On("LatestRef", mock.Anything).Return("new-ref", nil)
				progress.On("SetMessage", mock.Anything, "incremental sync").Return()
				incrementalSyncFn.On("Execute", mock.Anything, mock.Anything, "old-ref", "new-ref", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(fmt.Errorf("incremental sync failed"))
			},
			expectedRef:      "new-ref",
			expectedMessages: []string{"incremental sync"},
			expectedError:    "incremental sync failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repoResources := resources.NewMockRepositoryResources(t)
			clients := resources.NewMockResourceClients(t)
			progress := jobs.NewMockJobProgressRecorder(t)
			compareFn := NewMockCompareFn(t)
			fullSyncFn := NewMockFullSyncFn(t)
			incrementalSyncFn := NewMockIncrementalSyncFn(t)

			repo := &mockReaderWriter{
				MockRepository: repository.NewMockRepository(t),
				MockVersioned:  repository.NewMockVersioned(t),
			}

			tt.setupMocks(repo, repoResources, clients, progress, compareFn, fullSyncFn, incrementalSyncFn)

			// Sync must tag the recorder with the exact variance it ran. Paths that
			// return before choosing a sync leave expectedVariance empty and set no
			// expectation, so the strict mock fails if SetVariance is called at all.
			if tt.expectedVariance != "" {
				progress.EXPECT().SetVariance(tt.expectedVariance).Once()
			}

			syncer := NewSyncer(
				compareFn.Execute,
				fullSyncFn.Execute,
				incrementalSyncFn.Execute,
				tracing.NewNoopTracerService(),
				10,
				jobs.RegisterJobMetrics(prometheus.NewPedanticRegistry()),
				false,
				0,
			)

			quotaTracker := quotas.NewMockQuotaTracker(t)
			ref, err := syncer.Sync(context.Background(), repo, tt.options, repoResources, clients, progress, quotaTracker)
			if tt.expectedError != "" {
				require.EqualError(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
				if tt.expectedRef != "" {
					require.Equal(t, tt.expectedRef, ref)
				}
			}

			// Verify expected messages were set
			if len(tt.expectedMessages) > 0 {
				for _, msg := range tt.expectedMessages {
					progress.AssertCalled(t, "SetMessage", mock.Anything, msg)
				}
			}

			if tt.expectedFinalMsg != "" {
				progress.AssertCalled(t, "SetFinalMessage", mock.Anything, tt.expectedFinalMsg)
			}
		})
	}
}

func TestSyncer_SyncWithPathScope(t *testing.T) {
	repo := &mockReaderWriter{
		MockRepository: repository.NewMockRepository(t),
		MockVersioned:  repository.NewMockVersioned(t),
	}
	repo.MockRepository.On("Config").Return(&provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "test-repo"},
		Status: provisioning.RepositoryStatus{
			Sync: provisioning.SyncStatus{LastRef: "old-ref"},
		},
	})
	repo.MockVersioned.On("LatestRef", mock.Anything).Return("new-ref", nil)

	progress := jobs.NewMockJobProgressRecorder(t)
	progress.On("SetMessage", mock.Anything, "sync changed paths").Return()
	progress.EXPECT().SetVariance("full").Once()

	existing := func(path string) *provisioning.ResourceListItem {
		return &provisioning.ResourceListItem{Path: path, Name: path}
	}
	compareFn := NewMockCompareFn(t)
	compareFn.EXPECT().Execute(mock.Anything, mock.Anything, mock.Anything, "new-ref", false).Return(
		[]ResourceFileChange{
			{Action: repository.FileActionDeleted, Path: "team-a/removed.json", Existing: existing("team-a/removed.json")},
			{Action: repository.FileActionCreated, Path: "team-a/nested/"},
			{Action: repository.FileActionCreated, Path: "team-a/nested/moved.json"},
			{Action: repository.FileActionCreated, Path: "team-c/sub/dashboard.json"},
			{Action: repository.FileActionDeleted, Path: "team-b/secret.json", Existing: existing("team-b/secret.json")},
			{Action: repository.FileActionCreated, Path: "team-b/pending.json"},
			{Action: repository.FileActionUpdated, Path: "team-b/kept.json", Existing: existing("team-b/kept.json")},
			{Action: repository.FileActionDeleted, Path: "team-b/", Existing: existing("team-b/")},
			{Action: repository.FileActionUpdated, Path: "team-c/from-b/", Existing: existing("team-b/from-b/")},
		},
		[]string{"team-b/", "team-a/nested/", "team-c/sub/"},
		[]*resources.InvalidFolderMetadata{{Path: "team-b/"}, {Path: "team-c/"}},
		nil,
	)

	fullSyncFn := NewMockFullSyncFn(t)
	fullSyncFn.EXPECT().Execute(mock.Anything, mock.Anything, mock.Anything, mock.Anything, "new-ref", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(ctx context.Context, r repository.Reader, compare CompareFn, _ resources.ResourceClients, ref string, rr resources.RepositoryResources, _ jobs.JobProgressRecorder, _ tracing.Tracer, _ int, _ jobs.JobMetrics, _ quotas.QuotaTracker, folderMetadataEnabled bool, _ time.Duration) error {
			changes, missing, invalid, err := compare(ctx, r, rr, ref, folderMetadataEnabled)
			require.NoError(t, err)

			paths := make([]string, 0, len(changes))
			for _, c := range changes {
				paths = append(paths, c.Path)
			}
			require.Equal(t, []string{"team-a/removed.json", "team-a/nested/", "team-a/nested/moved.json", "team-c/sub/dashboard.json"}, paths)
			require.Equal(t, []string{"team-a/nested/", "team-c/sub/"}, missing)
			require.Len(t, invalid, 1)
			require.Equal(t, "team-c/", invalid[0].Path)
			return nil
		})
	incrementalSyncFn := NewMockIncrementalSyncFn(t)

	syncer := NewSyncer(compareFn.Execute, fullSyncFn.Execute, incrementalSyncFn.Execute, tracing.NewNoopTracerService(), 10, jobs.RegisterJobMetrics(prometheus.NewPedanticRegistry()), false, 0)

	ctx := jobs.WithSyncPathScope(context.Background(), []string{"team-a/removed.json", "team-a/nested/moved.json", "team-c/"})
	ref, err := syncer.Sync(ctx, repo, provisioning.SyncJobOptions{Incremental: true}, resources.NewMockRepositoryResources(t), resources.NewMockResourceClients(t), progress, quotas.NewMockQuotaTracker(t))
	require.NoError(t, err)
	require.Equal(t, "old-ref", ref, "a scoped sync must not advance the last synced ref")
}
