package jobs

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
)

// TestProcessJob_RejectedAllowlistDoesNotDelete runs a delete job through the
// job driver. A repository whose health check failed because its folder is no
// longer permitted is not an authentication failure, and the driver must not
// let that job delete files relative to the process working directory.
func TestProcessJob_RejectedAllowlistDoesNotDelete(t *testing.T) {
	cwd := t.TempDir()
	disallowed := t.TempDir()
	rel := "conf/provisioning/datasources/datasources.yaml"
	for _, root := range []string{cwd, disallowed} {
		path := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte("apiVersion: 1\nmarker: keep\n"), 0o600))
	}

	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type:  provisioning.LocalRepositoryType,
			Local: &provisioning.LocalRepositoryConfig{Path: disallowed},
		},
	}
	cfg.Name = "local-repo"
	cfg.Namespace = "default"
	cfg.Generation = 3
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

	driver := &jobProcessor{
		workers:    []Worker{deletingWorker{path: rel}},
		repoGetter: fixedRepoGetter{repo: built},
		currentJob: &provisioning.Job{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "delete-outside",
				Namespace:       "default",
				ResourceVersion: "1",
			},
			Spec: provisioning.JobSpec{
				Repository: cfg.Name,
				Action:     provisioning.JobActionDelete,
				Delete: &provisioning.DeleteJobOptions{
					Paths: []string{rel},
				},
			},
		},
	}
	progress := NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionDelete)
	_ = driver.processJob(context.Background(), progress)

	require.FileExists(t, filepath.Join(cwd, rel))
	require.FileExists(t, filepath.Join(disallowed, rel))
}

// deletingWorker is the driver's delete worker reduced to the repository call
// that worker makes. The full worker is covered in the delete package.
type deletingWorker struct {
	path string
}

func (deletingWorker) IsSupported(_ context.Context, job provisioning.Job) bool {
	return job.Spec.Action == provisioning.JobActionDelete
}

func (w deletingWorker) Process(ctx context.Context, repo repository.Repository, _ provisioning.Job, _ JobProgressRecorder) error {
	rw, ok := repo.(repository.ReaderWriter)
	if !ok {
		return nil
	}
	return rw.Delete(ctx, w.path, "", "delete")
}

type fixedRepoGetter struct {
	repo repository.Repository
}

func (g fixedRepoGetter) GetRepository(context.Context, string, string) (repository.Repository, error) {
	return g.repo, nil
}
