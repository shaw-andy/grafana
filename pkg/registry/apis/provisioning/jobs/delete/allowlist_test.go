package delete

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
)

// TestWorker_RejectedAllowlistDoesNotDeleteWorkingDirectory runs the delete
// job worker against a local repository whose folder no longer matches the
// permitted path list. The queued paths must not be removed from the process
// working directory or from the rejected folder.
func TestWorker_RejectedAllowlistDoesNotDeleteWorkingDirectory(t *testing.T) {
	cwd := t.TempDir()
	disallowed := t.TempDir()
	for _, root := range []string{cwd, disallowed} {
		for _, rel := range []string{
			"conf/provisioning/datasources/datasources.yaml",
			"conf/provisioning/alerts/alert.yaml",
		} {
			path := filepath.Join(root, rel)
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
			require.NoError(t, os.WriteFile(path, []byte("apiVersion: 1\nmarker: keep\n"), 0o600))
		}
	}

	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type:  provisioning.LocalRepositoryType,
			Local: &provisioning.LocalRepositoryConfig{Path: disallowed},
		},
	}
	cfg.Name = "local-repo"
	cfg.Namespace = "default"
	cfg.Status.Health = provisioning.HealthStatus{
		Healthy: false,
		Checked: 1,
		Error:   provisioning.HealthFailureHealth,
		Message: []string{"the path matches no permitted prefix"},
	}
	cfg.Status.Conditions = []metav1.Condition{{
		Type:               provisioning.ConditionTypeReady,
		Status:             metav1.ConditionFalse,
		Reason:             provisioning.ReasonInvalidSpec,
		ObservedGeneration: cfg.Generation,
	}}

	built, err := local.Extra(cwd, []string{t.TempDir()}, nil).Build(context.Background(), cfg)
	if err != nil {
		return
	}

	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(cwd))
	t.Cleanup(func() {
		require.NoError(t, os.Chdir(wd))
	})

	worker := NewWorker(noopSyncWorker{}, repository.WrapWithStageAndPushIfPossible, nil, jobs.JobMetrics{})
	job := provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "delete-outside", Namespace: "default"},
		Spec: provisioning.JobSpec{
			Repository: cfg.Name,
			Action:     provisioning.JobActionDelete,
			Delete: &provisioning.DeleteJobOptions{
				Paths: []string{
					"conf/provisioning/datasources/datasources.yaml",
					"conf/provisioning/alerts/",
				},
			},
		},
	}
	progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionDelete)
	_ = worker.Process(context.Background(), built, job, progress)

	for _, root := range []string{cwd, disallowed} {
		require.FileExists(t, filepath.Join(root, "conf/provisioning/datasources/datasources.yaml"))
		require.FileExists(t, filepath.Join(root, "conf/provisioning/alerts/alert.yaml"))
	}
}

type noopSyncWorker struct{}

func (noopSyncWorker) IsSupported(context.Context, provisioning.Job) bool { return false }

func (noopSyncWorker) Process(context.Context, repository.Repository, provisioning.Job, jobs.JobProgressRecorder) error {
	return nil
}
