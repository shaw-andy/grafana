package router

import (
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/appplugin"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
)

func requesterWithPermissions(orgID int64, permissions map[string][]string) *identity.StaticRequester {
	return &identity.StaticRequester{
		UserUID:     "test-user",
		OrgID:       orgID,
		Permissions: map[int64]map[string][]string{orgID: permissions},
	}
}

func TestPluginManifestAccessControl(t *testing.T) {
	appAccess := accesscontrol.EvalPermission(pluginaccesscontrol.ActionAppAccess, "plugins:id:test-app")
	otherPermission := accesscontrol.EvalPermission("plugins:write", "plugins:id:test-app")
	granted := requesterWithPermissions(1, map[string][]string{
		pluginaccesscontrol.ActionAppAccess: {"plugins:id:test-app"},
	})
	for _, tc := range []struct {
		name      string
		user      identity.Requester
		evaluator accesscontrol.Evaluator
		allowed   bool
	}{
		{name: "granted app access", user: granted, evaluator: appAccess, allowed: true},
		{name: "grant does not cover another app", user: granted, evaluator: accesscontrol.EvalPermission(pluginaccesscontrol.ActionAppAccess, "plugins:id:another-app")},
		{name: "unrelated action", user: granted, evaluator: otherPermission},
		{name: "all requires unrelated permission", user: granted, evaluator: accesscontrol.EvalAll(appAccess, otherPermission)},
		{name: "any accepts app access", user: granted, evaluator: accesscontrol.EvalAny(otherPermission, appAccess), allowed: true},
		{name: "wildcard grant", user: requesterWithPermissions(1, map[string][]string{pluginaccesscontrol.ActionAppAccess: {"plugins:*"}}), evaluator: appAccess, allowed: true},
		{name: "global permissions for requester outside an org", user: requesterWithPermissions(accesscontrol.NoOrgID, nil), evaluator: appAccess},
		{name: "requester without permissions", user: &identity.StaticRequester{UserUID: "test-user", OrgID: 1}, evaluator: appAccess},
		{name: "nil requester", user: nil, evaluator: appAccess},
		{name: "typed nil requester", user: (*identity.StaticRequester)(nil), evaluator: appAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, ac := range []accesscontrol.AccessControl{pluginManifestAccessControl{}, pluginManifestAccessControl{}.WithoutResolvers()} {
				allowed, err := ac.Evaluate(t.Context(), tc.user, tc.evaluator)
				require.NoError(t, err)
				require.Equal(t, tc.allowed, allowed)
			}
		})
	}
}

func TestPluginManifestAccessChecker(t *testing.T) {
	check := appplugin.NewPluginAccessChecker(pluginManifestAccessControl{})

	granted := requesterWithPermissions(1, map[string][]string{
		pluginaccesscontrol.ActionAppAccess: {pluginaccesscontrol.ScopeProvider.GetResourceScope("test-app")},
	})
	decision, reason, err := check(t.Context(), granted, "test-app")
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
	require.Empty(t, reason)

	decision, _, err = check(t.Context(), granted, "another-app")
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)

	decision, _, err = check(t.Context(), &identity.StaticRequester{UserUID: "test-user", OrgID: 1}, "test-app")
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)
}
