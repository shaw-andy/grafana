package iam

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	claims "github.com/grafana/authlib/types"

	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
)

func TestSearchTeamsAllowsSignedInUserWithoutTeamPermission(t *testing.T) {
	// A normal session has no access token. The post-auth hook fills delegated
	// service permissions, and SignedInUser is what the apiserver authorizer sees.
	id := &authn.Identity{ID: "7", Type: claims.TypeUser, OrgID: 1}
	require.NoError(t, sync.AccessClaimsHook(context.Background(), id, nil))
	signedIn := id.SignedInUser()
	require.Empty(t, signedIn.GetPermissions()["teams:read"])

	authz := newIAMAuthorizer(
		&fakeAccessClient{},
		&fakeAccessClient{},
		&NoopApiInstaller[*iamv0.Role]{},
		&NoopApiInstaller[*iamv0.GlobalRole]{},
		&NoopApiInstaller[*iamv0.TeamLBACRule]{},
		&NoopApiInstaller[*iamv0.RoleBinding]{},
	)
	ctx := identity.WithRequester(context.Background(), signedIn)
	decision, reason, err := authz.Authorize(ctx, authorizer.AttributesRecord{
		ResourceRequest: true,
		Verb:            "list",
		APIGroup:        iamv0.TeamResourceInfo.GroupResource().Group,
		Resource:        "searchTeams",
		Namespace:       signedIn.GetNamespace(),
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision, reason)
}
