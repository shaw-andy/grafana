package router

import (
	"context"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
)

// Remote deployments have no local RBAC store or scope resolvers, so access is
// decided only by the permissions the authenticated requester itself carries.
// A requester without a matching permission (for example plugins.app:access
// scoped to the requested plugin id) is denied.
type pluginManifestAccessControl struct{}

var _ accesscontrol.AccessControl = pluginManifestAccessControl{}

func (pluginManifestAccessControl) Evaluate(_ context.Context, user identity.Requester, evaluator accesscontrol.Evaluator) (bool, error) {
	if user == nil || user.IsNil() || evaluator == nil {
		return false, nil
	}
	permissions := user.GetPermissions()
	if user.GetOrgID() == accesscontrol.NoOrgID {
		permissions = user.GetGlobalPermissions()
	}
	if len(permissions) == 0 {
		return false, nil
	}
	return evaluator.Evaluate(permissions), nil
}

func (pluginManifestAccessControl) RegisterScopeAttributeResolver(string, accesscontrol.ScopeAttributeResolver) {
}

func (a pluginManifestAccessControl) WithoutResolvers() accesscontrol.AccessControl {
	return a
}

func (pluginManifestAccessControl) InvalidateResolverCache(int64, string) {}
