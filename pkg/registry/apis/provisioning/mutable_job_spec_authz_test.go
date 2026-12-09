package provisioning

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
)

// denyAccessChecker reports every permission check as denied. Role fallback on
// the session checker is then the only way a request is allowed.
type denyAccessChecker struct{}

func (denyAccessChecker) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: false}, nil
}

func (denyAccessChecker) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(string, string) bool { return false }, nil, nil
}

func TestEditorJobUpdateIsNotLimitedToTheAuthorizedAction(t *testing.T) {
	const namespace = "stacks-123"
	editor := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		Name:      "Editor User",
		Email:     "editor@example.com",
		UserUID:   "editor-uid",
		OrgRole:   identity.RoleEditor,
		Namespace: namespace,
	}
	viewer := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		Name:      "Viewer User",
		UserUID:   "viewer-uid",
		OrgRole:   identity.RoleViewer,
		Namespace: namespace,
	}
	editorCtx := identity.WithRequester(context.Background(), editor)
	viewerCtx := identity.WithRequester(context.Background(), viewer)

	session := auth.NewSessionAccessChecker(denyAccessChecker{})
	editorAccess := session.WithFallbackRole(identity.RoleEditor)
	adminAccess := session.WithFallbackRole(identity.RoleAdmin)

	jobAttrs := func(verb string) authorizer.AttributesRecord {
		return authorizer.AttributesRecord{
			Verb:            verb,
			APIGroup:        provisioning.GROUP,
			Resource:        provisioning.JobResourceInfo.GetName(),
			Name:            "team-repo-delete",
			Namespace:       namespace,
			ResourceRequest: true,
		}
	}

	t.Run("editor is allowed to update a stored job", func(t *testing.T) {
		decision, _, err := (&APIBuilder{accessWithEditor: editorAccess}).authorizeResource(editorCtx, jobAttrs("update"))
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision)
	})

	t.Run("viewer is not allowed to update a stored job", func(t *testing.T) {
		decision, _, err := (&APIBuilder{accessWithEditor: editorAccess}).authorizeResource(viewerCtx, jobAttrs("update"))
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionDeny, decision)
	})

	cfg := &provisioning.Repository{ObjectMeta: metav1.ObjectMeta{Name: "team-repo", Namespace: namespace}}
	connector := &jobsConnector{access: adminAccess}

	t.Run("editor cannot create a pull job", func(t *testing.T) {
		err := connector.authorizeAdminJob(editorCtx, cfg)
		require.Error(t, err)
		require.True(t, apierrors.IsForbidden(err), err)
	})

	t.Run("editor can delete one allowed file and not a restricted file", func(t *testing.T) {
		dashGVR := resources.DashboardResource
		access := auth.NewMockAccessChecker(t)
		access.EXPECT().Check(mock.Anything, mock.MatchedBy(func(req authlib.CheckRequest) bool {
			return req.Group == dashGVR.Group && req.Resource == dashGVR.Resource && req.Verb == utils.VerbDelete
		}), mock.AnythingOfType("string")).Return(nil)
		reader := repository.NewMockReader(t)
		reader.On("Config").Return(cfg).Maybe()
		reader.On("Read", mock.Anything, "team-a/dashboard.json", "").Return(testDashboardFileInfo(), nil)
		reader.On("Read", mock.Anything, mock.Anything, mock.Anything).Return(nil, repository.ErrFileNotFound).Maybe()
		allowed := &jobsConnector{access: access, clients: newJobAuthClients(t)}
		err := allowed.authorizeDeleteJob(editorCtx, reader, cfg, []string{"team-a/dashboard.json"}, nil)
		require.NoError(t, err)

		deniedAccess := auth.NewMockAccessChecker(t)
		deniedAccess.EXPECT().Check(mock.Anything, mock.Anything, mock.Anything).Return(apierrors.NewForbidden(schema.GroupResource{}, "", fmt.Errorf("forbidden")))
		deniedReader := repository.NewMockReader(t)
		deniedReader.On("Config").Return(cfg).Maybe()
		deniedReader.On("Read", mock.Anything, "restricted/secret.json", "").Return(testDashboardFileInfo(), nil)
		deniedReader.On("Read", mock.Anything, mock.Anything, mock.Anything).Return(nil, repository.ErrFileNotFound).Maybe()
		denied := &jobsConnector{access: deniedAccess, clients: newJobAuthClients(t)}
		err = denied.authorizeDeleteJob(editorCtx, deniedReader, cfg, []string{"restricted/secret.json"}, nil)
		require.Error(t, err)
		require.ErrorContains(t, err, "authorize delete")
	})

	t.Run("editor cannot create an instance migration that deletes resources", func(t *testing.T) {
		featuremgmt.WithEnabledFlags(t, featuremgmt.FlagProvisioningExport)
		forbidden := apierrors.NewForbidden(schema.GroupResource{}, "", fmt.Errorf("forbidden"))
		access := auth.NewMockAccessChecker(t)
		access.EXPECT().Check(mock.Anything, mock.MatchedBy(func(req authlib.CheckRequest) bool {
			return req.Verb == utils.VerbGet || req.Verb == utils.VerbCreate
		}), mock.Anything).Return(nil)
		access.EXPECT().Check(mock.Anything, mock.MatchedBy(func(req authlib.CheckRequest) bool {
			return req.Verb == utils.VerbDelete
		}), mock.Anything).Return(forbidden)
		reader := repository.NewMockReader(t)
		instance := &provisioning.Repository{
			ObjectMeta: metav1.ObjectMeta{Name: "team-repo", Namespace: namespace},
			Spec:       provisioning.RepositorySpec{Sync: provisioning.SyncOptions{Target: provisioning.SyncTargetTypeInstance}},
		}
		c := &jobsConnector{access: access, clients: newJobAuthClients(t)}
		err := c.authorizeMigrateJob(editorCtx, reader, instance, provisioning.JobSpec{
			Action:  provisioning.JobActionMigrate,
			Migrate: &provisioning.MigrateJobOptions{},
		})
		require.Error(t, err)
		require.True(t, apierrors.IsForbidden(err), err)
	})
}
