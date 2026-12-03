package move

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

// TestWorker_RejectedAllowlistDoesNotMoveWorkingDirectory runs the move job
// worker against a local repository whose folder no longer matches the
// permitted path list. The source file must stay where it is.
func TestWorker_RejectedAllowlistDoesNotMoveWorkingDirectory(t *testing.T) {
	cwd := t.TempDir()
	disallowed := t.TempDir()
	rel := "conf/provisioning/datasources/note.md"
	for _, root := range []string{cwd, disallowed} {
		path := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte("keep\n"), 0o600))
	}

	cfg := &provisioning.Repository{
		Spec: provisioning.RepositorySpec{
			Type:  provisioning.LocalRepositoryType,
			Local: &provisioning.LocalRepositoryConfig{Path: disallowed},
		},
	}
	cfg.Name = "local-repo"
	cfg.Namespace = "default"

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
		ObjectMeta: metav1.ObjectMeta{Name: "move-outside", Namespace: "default"},
		Spec: provisioning.JobSpec{
			Repository: cfg.Name,
			Action:     provisioning.JobActionMove,
			Move: &provisioning.MoveJobOptions{
				Paths:      []string{rel},
				TargetPath: "conf/provisioning/moved/",
			},
		},
	}
	progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionMove)
	_ = worker.Process(context.Background(), built, job, progress)

	dst := "conf/provisioning/moved/note.md"
	for _, root := range []string{cwd, disallowed} {
		require.FileExists(t, filepath.Join(root, rel))
		_, statErr := os.Stat(filepath.Join(root, dst))
		require.ErrorIs(t, statErr, os.ErrNotExist)
	}
}

type noopSyncWorker struct{}

func (noopSyncWorker) IsSupported(context.Context, provisioning.Job) bool { return false }

func (noopSyncWorker) Process(context.Context, repository.Repository, provisioning.Job, jobs.JobProgressRecorder) error {
	return nil
}
