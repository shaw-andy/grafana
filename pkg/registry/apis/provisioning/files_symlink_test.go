package provisioning

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioningapi "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// TestFilesConnector_RawReadDoesNotFollowSymlink checks the files API path that
// authorises a folder read and then returns raw markdown bytes. The authorised
// object is the repository folder; the bytes must not be a file outside it.
func TestFilesConnector_RawReadDoesNotFollowSymlink(t *testing.T) {
	ctx := context.Background()
	const marker = "outside-repo-bytes"

	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outsideDir := filepath.Join(parent, "outside")
	require.NoError(t, os.Mkdir(root, 0o700))
	require.NoError(t, os.Mkdir(outsideDir, 0o700))
	outside := filepath.Join(outsideDir, "secret.md")
	require.NoError(t, os.WriteFile(outside, []byte(marker), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "notes.md")))
	// A directory symlink is still a normal-looking relative name on the files API.
	require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "nested.md"), []byte(marker), 0o600))
	require.NoError(t, os.Symlink(outsideDir, filepath.Join(root, "linked")))

	cfg := &provisioningapi.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "local-sync"},
		Spec: provisioningapi.RepositorySpec{
			Type:      provisioningapi.LocalRepositoryType,
			Workflows: []provisioningapi.Workflow{provisioningapi.WriteWorkflow},
			Sync:      provisioningapi.SyncOptions{Target: provisioningapi.SyncTargetTypeFolder},
			Local:     &provisioningapi.LocalRepositoryConfig{Path: root},
		},
	}
	repo := local.NewRepository(cfg, &local.LocalFolderResolver{
		PermittedPrefixes: []string{root},
		HomePath:          root,
	}, nil)

	mockAccess := auth.NewMockAccessChecker(t)
	mockAccess.EXPECT().Check(mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	authorizer := resources.NewAuthorizer(cfg, repo, mockAccess, nil, false)
	connector := &filesConnector{access: mockAccess}

	for _, rel := range []string{"notes.md", "linked/nested.md"} {
		t.Run(rel, func(t *testing.T) {
			before, err := os.ReadFile(filepath.Join(outsideDir, filepath.Base(rel)))
			if rel == "notes.md" {
				before, err = os.ReadFile(outside)
			}
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/local-sync/files/"+rel, nil)
			opts, err := connector.parseRequestOptions(req, "local-sync", repo)
			require.NoError(t, err)
			require.Equal(t, rel, opts.Path)
			require.NoError(t, resources.IsReadablePath(opts.Path))

			wrapper, err := connector.handleMethodRequest(ctx, req, opts, false, nil, repo, authorizer)
			if wrapper != nil && wrapper.Resource.File.Object != nil {
				content, _ := wrapper.Resource.File.Object["content"].(string)
				if bytes.Contains([]byte(content), []byte(marker)) {
					t.Fatal("files API returned bytes from outside the repository root for an authorised folder read")
				}
			}
			if err != nil {
				require.NotContains(t, err.Error(), marker)
			}

			afterPath := outside
			if rel != "notes.md" {
				afterPath = filepath.Join(outsideDir, "nested.md")
			}
			after, readErr := os.ReadFile(afterPath)
			require.NoError(t, readErr)
			require.Equal(t, before, after)
		})
	}
}
