package resources

import (
	"bytes"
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

// captureParser records the bytes a sync would parse. It stops before any
// Grafana write so the test observes only the repository read.
type captureParser struct {
	data []byte
}

func (p *captureParser) Parse(_ context.Context, info *repository.FileInfo) (*ParsedResource, error) {
	if info != nil {
		p.data = append([]byte(nil), info.Data...)
	}
	return nil, os.ErrInvalid
}

// TestWriteResourceFromFile_SymlinkStaysInsideRoot is the sync path that reads a
// repository file and parses it as a Grafana resource. A symlink whose name is a
// normal json path must not supply bytes from outside the repository root.
func TestWriteResourceFromFile_SymlinkStaysInsideRoot(t *testing.T) {
	const marker = "outside-repo-bytes"

	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outsideDir := filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.Mkdir(outsideDir, 0o700))
	outside := filepath.Join(outsideDir, "dashboard.json")
	require.NoError(t, os.WriteFile(outside, []byte(marker), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "dashboard.json")))

	repo := local.NewRepository(&provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "local-sync"},
		Spec: provisioning.RepositorySpec{
			Type:  provisioning.LocalRepositoryType,
			Local: &provisioning.LocalRepositoryConfig{Path: root},
		},
	}, &local.LocalFolderResolver{PermittedPrefixes: []string{root}, HomePath: root}, nil)

	parser := &captureParser{}
	mgr := NewResourcesManager(repo, nil, parser, nil)
	before, err := os.ReadFile(outside)
	require.NoError(t, err)

	_, _, _, err = mgr.WriteResourceFromFile(context.Background(), "dashboard.json", "")
	require.Error(t, err)
	if bytes.Contains(parser.data, []byte(marker)) {
		t.Fatal("sync read parsed bytes from outside the repository root")
	}
	require.NotContains(t, err.Error(), marker)

	after, err := os.ReadFile(outside)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
