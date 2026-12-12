package provisioning

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

const moveEscapeSentinel = "files-move-escape-sentinel"

// moveWorkflowAuthorizer allows the repository write workflow and records any
// later per-resource decision. File authorization has to be about the same
// path that is read; a read of originalPath before this is called is the bug.
type moveWorkflowAuthorizer struct {
	repo             *provisioning.Repository
	resourceChecks   int
	lastResourceVerb string
	lastResourcePath string
}

func (a *moveWorkflowAuthorizer) AuthorizeWrite(_ context.Context, ref string) error {
	return repository.IsWriteAllowed(a.repo, ref)
}

func (a *moveWorkflowAuthorizer) AuthorizeResource(_ context.Context, parsed *resources.ParsedResource, verb string) error {
	a.resourceChecks++
	a.lastResourceVerb = verb
	if parsed != nil && parsed.Info != nil {
		a.lastResourcePath = parsed.Info.Path
	}
	return apierrors.NewForbidden(provisioning.RepositoryResourceInfo.GroupResource(), a.lastResourcePath, errors.New("resource denied"))
}

func (a *moveWorkflowAuthorizer) AuthorizeCreateFolder(context.Context, string) error {
	return errors.New("unexpected folder create")
}
func (a *moveWorkflowAuthorizer) AuthorizeDeleteByPath(context.Context, string) error {
	return errors.New("unexpected delete")
}
func (a *moveWorkflowAuthorizer) AuthorizeMoveByPath(context.Context, string, string) error {
	return errors.New("unexpected directory move")
}
func (a *moveWorkflowAuthorizer) AuthorizeReadAllSupported(context.Context) error {
	return errors.New("unexpected")
}
func (a *moveWorkflowAuthorizer) AuthorizeCreateAllSupported(context.Context) error {
	return errors.New("unexpected")
}
func (a *moveWorkflowAuthorizer) AuthorizeDeleteAllSupported(context.Context) error {
	return errors.New("unexpected")
}
func (a *moveWorkflowAuthorizer) AuthorizeUpdateFolder(context.Context, string) error {
	return errors.New("unexpected")
}
func (a *moveWorkflowAuthorizer) AuthorizeReadRawFile(context.Context, string) error {
	return errors.New("unexpected")
}

// moveEscapeParser fails when it is handed bytes from outside the repository.
// Move reads the source before it parses or authorizes that source.
type moveEscapeParser struct {
	t      *testing.T
	secret string
	calls  int
}

func (p *moveEscapeParser) Parse(_ context.Context, info *repository.FileInfo) (*resources.ParsedResource, error) {
	p.calls++
	if info != nil && strings.Contains(string(info.Data), p.secret) {
		p.t.Errorf("move parsed %d bytes from outside the repository", len(info.Data))
	}
	return nil, errors.New("parser must not see an escaped path")
}

func TestFilesMoveOriginalPathDoesNotEscapeLocalRepository(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(repoDir, 0o750))
	require.NoError(t, os.MkdirAll(outsideDir, 0o750))

	smallPath := filepath.Join(outsideDir, "small.txt")
	require.NoError(t, os.WriteFile(smallPath, []byte(moveEscapeSentinel), 0o600))
	largePath := filepath.Join(outsideDir, "large.bin")
	largeBody := []byte(strings.Repeat("Z", escapeMoveFileSize))
	require.NoError(t, os.WriteFile(largePath, largeBody, 0o600))

	fifoPath := filepath.Join(outsideDir, "block.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))
	linkRel, err := filepath.Rel(repoDir, fifoPath)
	require.NoError(t, err)
	require.NoError(t, os.Symlink(linkRel, filepath.Join(repoDir, "link.json")))

	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: "local", Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type:      provisioning.LocalRepositoryType,
			Workflows: []provisioning.Workflow{provisioning.WriteWorkflow},
			Local:     &provisioning.LocalRepositoryConfig{Path: repoDir},
		},
	}
	repo := local.NewRepository(cfg, &local.LocalFolderResolver{
		PermittedPrefixes: []string{root},
		HomePath:          root,
	}, nil)
	repo.WithMaxFileSize(escapeMoveMaxBytes)

	t.Run("traversal source under the cap", func(t *testing.T) {
		assertMoveRejected(t, repo, cfg, repoDir, smallPath, moveEscapeSentinel)
	})

	t.Run("traversal source over the cap", func(t *testing.T) {
		assertMoveRejected(t, repo, cfg, repoDir, largePath, strconv.Itoa(escapeMoveFileSize))
		left, statErr := os.ReadFile(largePath)
		require.NoError(t, statErr)
		require.Equal(t, largeBody, left)
	})

	t.Run("symlink source", func(t *testing.T) {
		// link.json passes the destination path rules. A containment check that
		// joins this path and then opens it again follows the link and blocks.
		prepared := prepareMove(t, repo, cfg, "link.json", moveEscapeSentinel)
		err := mustFinishMove(t, time.Second, prepared.run)
		require.Error(t, err)
		require.NotContains(t, err.Error(), moveEscapeSentinel)
		require.Zero(t, prepared.parser.calls, "source was opened and parsed before authorization")
		require.Zero(t, prepared.authz.resourceChecks, "per-resource authorization ran on a path that was already read")
		_, statErr := os.Stat(filepath.Join(repoDir, "moved.json"))
		require.True(t, os.IsNotExist(statErr))
	})
}

const (
	escapeMoveFileSize = 4113
	escapeMoveMaxBytes = 1024
)

type preparedMove struct {
	run    func() error
	parser *moveEscapeParser
	authz  *moveWorkflowAuthorizer
	secret string
	source string
}

func assertMoveRejected(t *testing.T, repo repository.ReaderWriter, cfg *provisioning.Repository, repoDir, target, absent string) {
	t.Helper()
	rel, err := filepath.Rel(repoDir, target)
	require.NoError(t, err)
	original := filepath.ToSlash("nested/" + "../" + rel)
	prepared := prepareMove(t, repo, cfg, original, absent)
	prepared.assertClosed(t, prepared.run())
	_, statErr := os.Stat(filepath.Join(repoDir, "moved.json"))
	require.True(t, os.IsNotExist(statErr))
}

func prepareMove(t *testing.T, repo repository.ReaderWriter, cfg *provisioning.Repository, originalPath, secret string) preparedMove {
	t.Helper()
	query := url.Values{}
	query.Set("originalPath", originalPath)
	req := httptest.NewRequest(http.MethodPost, "/local/files/moved.json?"+query.Encode(), nil)
	connector := &filesConnector{maxFileSize: escapeMoveMaxBytes}
	parser := &moveEscapeParser{t: t, secret: secret}
	authz := &moveWorkflowAuthorizer{repo: cfg}
	prepared := preparedMove{parser: parser, authz: authz, secret: secret, source: originalPath}

	opts, err := connector.parseRequestOptions(req, "local", repo)
	if err != nil {
		prepared.run = func() error { return err }
		return prepared
	}
	require.Equal(t, "moved.json", opts.Path)
	require.Equal(t, originalPath, opts.OriginalPath)

	dual := resources.NewDualReadWriter(repo, parser, nil, authz, false)
	prepared.run = func() error {
		_, moveErr := connector.handleMove(context.Background(), req, opts, false, dual)
		return moveErr
	}
	return prepared
}

func (p preparedMove) assertClosed(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Truef(t, apierrors.IsBadRequest(err), "move returned %v", err)
	require.NotContains(t, err.Error(), p.secret)
	require.Zero(t, p.parser.calls, "source was opened and parsed before authorization")
	require.Zero(t, p.authz.resourceChecks, "per-resource authorization ran on a path that was already read")
	if p.authz.resourceChecks > 0 && p.authz.lastResourcePath != "" && p.authz.lastResourcePath != p.source {
		t.Errorf("authorized %q %s but the move source is %q", p.authz.lastResourcePath, p.authz.lastResourceVerb, p.source)
	}
}

func mustFinishMove(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- fn()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatal("move did not return")
		return errors.New("move did not return")
	}
}
