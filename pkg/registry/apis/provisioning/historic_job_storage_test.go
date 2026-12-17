package provisioning

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

func orgAdminContext() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserUID:   "admin-uid",
		OrgID:     1,
		OrgRole:   identity.RoleAdmin,
		Namespace: "default",
	})
}

func historicJobAttrs(verb string) authorizer.Attributes {
	return authorizer.AttributesRecord{
		Verb:            verb,
		Namespace:       "default",
		APIGroup:        provisioning.GROUP,
		Resource:        provisioning.HistoricJobResourceInfo.GetName(),
		Name:            "finished-sync",
		ResourceRequest: true,
	}
}

func TestAuthorizeHistoricJobs(t *testing.T) {
	writeVerbs := []string{utils.VerbCreate, utils.VerbUpdate, utils.VerbPatch, utils.VerbDelete, utils.VerbDeleteCollection}

	t.Run("reads go through the admin checker", func(t *testing.T) {
		for _, verb := range []string{utils.VerbGet, utils.VerbList, utils.VerbWatch} {
			checker := auth.NewMockAccessChecker(t)
			checker.EXPECT().Check(mock.Anything, mock.MatchedBy(func(req authlib.CheckRequest) bool {
				return req.Verb == verb && req.Resource == provisioning.HistoricJobResourceInfo.GetName()
			}), "").Return(nil)

			b := &APIBuilder{accessWithAdmin: checker}
			decision, _, err := b.authorizeResource(orgAdminContext(), historicJobAttrs(verb))
			require.NoError(t, err)
			assert.Equal(t, authorizer.DecisionAllow, decision, verb)
		}
	})

	t.Run("writes are denied for an org admin even when the admin checker would allow", func(t *testing.T) {
		for _, verb := range writeVerbs {
			b := &APIBuilder{accessWithAdmin: auth.NewMockAccessChecker(t)}
			decision, _, err := b.authorizeResource(orgAdminContext(), historicJobAttrs(verb))
			require.NoError(t, err)
			assert.Equal(t, authorizer.DecisionDeny, decision, verb)
		}
	})

	t.Run("writes are allowed for the provisioning service", func(t *testing.T) {
		ctx, _, err := identity.WithProvisioningIdentity(context.Background(), "default")
		require.NoError(t, err)
		for _, verb := range writeVerbs {
			b := &APIBuilder{accessWithAdmin: auth.NewMockAccessChecker(t)}
			decision, _, err := b.authorizeResource(ctx, historicJobAttrs(verb))
			require.NoError(t, err)
			assert.Equal(t, authorizer.DecisionAllow, decision, verb)
		}
	})
}

func TestHistoricJobStorageRefusesUserWrites(t *testing.T) {
	// The embedded registry store is nil: any call that reaches it panics, so these
	// assertions prove the refusal happens before storage is touched.
	s := &historicJobStorage{}
	ctx := orgAdminContext()
	job := &provisioning.HistoricJob{ObjectMeta: metav1.ObjectMeta{Name: "forged-sync", Namespace: "default"}}

	_, err := s.Create(ctx, job, rest.ValidateAllObjectFunc, &metav1.CreateOptions{})
	require.True(t, apierrors.IsForbidden(err), "create: %v", err)

	_, _, err = s.Update(ctx, "finished-sync", rest.DefaultUpdatedObjectInfo(job), rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	require.True(t, apierrors.IsForbidden(err), "update: %v", err)

	_, _, err = s.Delete(ctx, "finished-sync", rest.ValidateAllObjectFunc, &metav1.DeleteOptions{})
	require.True(t, apierrors.IsForbidden(err), "delete: %v", err)

	_, err = s.DeleteCollection(ctx, rest.ValidateAllObjectFunc, &metav1.DeleteOptions{}, nil)
	require.True(t, apierrors.IsForbidden(err), "deletecollection: %v", err)
}

func TestHistoricJobStorageRefusesUpdateFromProvisioningService(t *testing.T) {
	ctx, _, err := identity.WithProvisioningIdentity(context.Background(), "default")
	require.NoError(t, err)
	s := &historicJobStorage{}
	job := &provisioning.HistoricJob{ObjectMeta: metav1.ObjectMeta{Name: "finished-sync", Namespace: "default"}}

	_, _, err = s.Update(ctx, "finished-sync", rest.DefaultUpdatedObjectInfo(job), rest.ValidateAllObjectFunc, rest.ValidateAllObjectUpdateFunc, false, &metav1.UpdateOptions{})
	require.True(t, apierrors.IsForbidden(err), "update: %v", err)
}
