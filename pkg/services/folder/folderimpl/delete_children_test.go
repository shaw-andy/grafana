package folderimpl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
)

type recordingCleanup struct {
	kind    string
	calls   int
	user    identity.Requester
	folders []string
	err     error
}

func (r *recordingCleanup) DeleteInFolders(_ context.Context, _ int64, folderUIDs []string, user identity.Requester) error {
	r.calls++
	r.user = user
	r.folders = append([]string{}, folderUIDs...)
	return r.err
}

func (r *recordingCleanup) CountInFolders(context.Context, int64, []string, identity.Requester) (int64, error) {
	return 0, nil
}

func (r *recordingCleanup) Kind() string { return r.kind }

func TestDeleteChildrenInFolderReturnsCleanupError(t *testing.T) {
	caller := &user.SignedInUser{UserID: 7, OrgID: orgID}
	cleanup := &recordingCleanup{kind: "dashboard", err: folder.ErrAccessDenied}
	svc := &Service{
		registry: map[string]folder.RegistryService{},
		tracer:   noop.NewTracerProvider().Tracer("test"),
	}
	require.NoError(t, svc.RegisterService(cleanup))

	err := svc.deleteChildrenInFolder(context.Background(), orgID, []string{"fldforce1"}, caller)
	require.ErrorIs(t, err, folder.ErrAccessDenied)
	require.Equal(t, 1, cleanup.calls)
	require.Equal(t, caller, cleanup.user)
	require.Equal(t, []string{"fldforce1"}, cleanup.folders)
}
