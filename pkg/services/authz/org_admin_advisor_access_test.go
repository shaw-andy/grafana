package authz

import (
	"context"
	"testing"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"
	grpcAuth "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth"
	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/registry/apps/advisor"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

// TestOrgAdminCanReadAdvisorChecksButNotSSOSettings is the permission boundary
// for the advisor SSO report. Organization administrators receive advisor check
// create and read. Reading the SSO provider, through the legacy evaluator and
// through the resource authorizer, stays with Grafana server administrators.
func TestOrgAdminCanReadAdvisorChecksButNotSSOSettings(t *testing.T) {
	orgAdminPerms := permissionsForBuiltInRole(string(org.RoleAdmin))
	grafanaAdminPerms := permissionsForBuiltInRole(accesscontrol.RoleGrafanaAdmin)
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())

	orgAdmin := signedInUser(2, "org-admin", 2, "org-2", false)
	orgAdmin.Permissions = map[int64]map[string][]string{
		2: accesscontrol.GroupScopesByActionContext(context.Background(), orgAdminPerms),
	}
	grafanaAdmin := signedInUser(1, "grafana-admin", 1, "default", true)
	grafanaAdmin.Permissions = map[int64]map[string][]string{
		1: accesscontrol.GroupScopesByActionContext(context.Background(), grafanaAdminPerms),
	}

	ctx := context.Background()
	ssoRead := accesscontrol.EvalPermission(
		accesscontrol.ActionSettingsRead,
		accesscontrol.Scope("settings", "auth."+social.GenericOAuthProviderName, "*"),
	)
	ssoWrite := accesscontrol.EvalPermission(
		accesscontrol.ActionSettingsWrite,
		accesscontrol.Scope("settings", "auth."+social.GenericOAuthProviderName, "*"),
	)
	checkRead := accesscontrol.EvalPermission(advisor.ActionAdvisorCheckRead, advisor.ScopeAllAdvisorCheck)
	checkCreate := accesscontrol.EvalPermission(advisor.ActionAdvisorCheckCreate, advisor.ScopeAllAdvisorCheck)

	allowed, err := ac.Evaluate(ctx, orgAdmin, ssoRead)
	require.NoError(t, err)
	require.False(t, allowed, "organization administrator must not have settings:read for the SSO provider")
	allowed, err = ac.Evaluate(ctx, orgAdmin, ssoWrite)
	require.NoError(t, err)
	require.False(t, allowed, "organization administrator must not have settings:write for the SSO provider")
	allowed, err = ac.Evaluate(ctx, orgAdmin, checkRead)
	require.NoError(t, err)
	require.True(t, allowed, "organization administrator must be able to read advisor checks")
	allowed, err = ac.Evaluate(ctx, orgAdmin, checkCreate)
	require.NoError(t, err)
	require.True(t, allowed, "organization administrator must be able to create advisor checks")
	allowed, err = ac.Evaluate(ctx, grafanaAdmin, ssoRead)
	require.NoError(t, err)
	require.True(t, allowed, "Grafana server administrator must be able to read the SSO provider")

	orgAuthz := grafanaauthorizer.NewResourceAuthorizer(newRBACAccessClient(t, "org-admin", orgAdminPerms))
	adminAuthz := grafanaauthorizer.NewResourceAuthorizer(newRBACAccessClient(t, "grafana-admin", grafanaAdminPerms))

	decision, _, err := orgAuthz.Authorize(identity.WithRequester(ctx, orgAdmin), advisorCheckAttributes("get", "org-2", "check-1"))
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
	decision, _, err = orgAuthz.Authorize(identity.WithRequester(ctx, orgAdmin), advisorCheckAttributes("create", "org-2", ""))
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
	decision, _, err = orgAuthz.Authorize(identity.WithRequester(ctx, orgAdmin), ssoSettingsAttributes("get", "org-2"))
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)

	decision, _, err = adminAuthz.Authorize(identity.WithRequester(ctx, grafanaAdmin), ssoSettingsAttributes("get", "default"))
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
}

func signedInUser(id int64, uid string, orgID int64, namespace string, grafanaAdmin bool) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:         id,
		UserUID:        uid,
		OrgID:          orgID,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: grafanaAdmin,
		Namespace:      namespace,
		// AccessClaimsHook fills the same delegated permissions for a session
		// that has no upstream access token.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func permissionsForBuiltInRole(role string) []accesscontrol.Permission {
	regs := append(accesscontrol.FixedRoleRegistrations(), advisor.FixedRoleRegistrations()...)
	perms := make([]accesscontrol.Permission, 0)
	for _, reg := range regs {
		for builtIn := range accesscontrol.BuiltInRolesWithParents(reg.Grants) {
			if builtIn != role {
				continue
			}
			for _, perm := range reg.Role.Permissions {
				perm.Kind, perm.Attribute, perm.Identifier = accesscontrol.SplitScope(perm.Scope)
				perms = append(perms, perm)
			}
		}
	}
	return perms
}

func advisorCheckAttributes(verb, namespace, name string) authorizer.AttributesRecord {
	return authorizer.AttributesRecord{
		Verb:            verb,
		APIGroup:        "advisor.grafana.app",
		Resource:        "checks",
		Name:            name,
		Namespace:       namespace,
		ResourceRequest: true,
	}
}

func ssoSettingsAttributes(verb, namespace string) authorizer.AttributesRecord {
	return authorizer.AttributesRecord{
		Verb:            verb,
		APIGroup:        "setting.grafana.app",
		Resource:        "settings",
		Name:            "auth." + social.GenericOAuthProviderName,
		Namespace:       namespace,
		ResourceRequest: true,
	}
}

// newRBACAccessClient is the in-process client ProvideAuthZClient builds: the
// RBAC service is registered on a loopback connection and the authlib client
// checks delegated service permissions before it asks that service.
func newRBACAccessClient(t *testing.T, userUID string, perms []accesscontrol.Permission) types.AccessClient {
	t.Helper()
	svc := rbac.NewTestService(userUID, perms, nil)
	channel := &inprocgrpc.Channel{}
	authenticate := func(ctx context.Context) (context.Context, error) {
		// The authlib client starts a new outgoing context without the caller.
		// The in-process server accepts that call as the authz service itself,
		// which is allowed to answer for every namespace.
		return types.WithAuthInfo(ctx, authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{Namespace: "*"},
		})), nil
	}
	channel.WithServerUnaryInterceptor(grpcAuth.UnaryServerInterceptor(authenticate))
	authzv1.RegisterAuthzServiceServer(channel, svc)
	return authzlib.NewClient(channel, authzlib.WithCacheClientOption(&NoopCache{}))
}
