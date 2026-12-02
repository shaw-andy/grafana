package iam

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	claims "github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

func TestResourcePermissionAuthorizerAllowsSignedInList(t *testing.T) {
	authz := newIAMAuthorizer(
		&fakeAccessClient{},
		&fakeAccessClient{},
		&NoopApiInstaller[*iamv0.Role]{},
		&NoopApiInstaller[*iamv0.GlobalRole]{},
		&NoopApiInstaller[*iamv0.TeamLBACRule]{},
		&NoopApiInstaller[*iamv0.RoleBinding]{},
	)

	// An ordinary org viewer, not a Grafana administrator.
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:           claims.TypeUser,
		UserID:         2,
		UserUID:        "viewer",
		OrgID:          1,
		OrgRole:        identity.RoleViewer,
		IsGrafanaAdmin: false,
	})
	list := authorizer.AttributesRecord{
		ResourceRequest: true,
		Verb:            "list",
		APIGroup:        iamv0.ResourcePermissionInfo.GroupResource().Group,
		Resource:        iamv0.ResourcePermissionInfo.GetName(),
		Namespace:       "default",
	}

	decision, _, err := authz.Authorize(ctx, list)
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision, "a signed-in non-admin can list resource permissions; storage filters the page afterwards")

	watch := list
	watch.Verb = "watch"
	decision, _, err = authz.Authorize(ctx, watch)
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)
}
