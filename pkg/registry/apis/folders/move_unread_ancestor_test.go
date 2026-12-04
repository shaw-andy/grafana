package folders

import (
	"context"
	"fmt"
	"testing"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	rbacstore "github.com/grafana/grafana/pkg/services/authz/rbac/store"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
)

// Admission compares the caller's folder role on the source with the role they
// would have under the destination. A custom grant on an ancestor of the
// destination is outside that comparison, but it still applies to resources in
// the moved folder. These cases are the grants that comparison has to reject.
func TestCheckMoveAccess_UnreadableAncestorSubresourceGrantIsEscalation(t *testing.T) {
	cases := []struct {
		name   string
		action string
	}{
		{name: "dashboards write", action: "dashboards:write"},
		{name: "dashboards read", action: "dashboards:read"},
		{name: "library panels write", action: "library.panels:write"},
		{name: "alert rules write", action: "alert.rules:write"},
		{name: "annotations write", action: "annotations:write"},
		{name: "variables write", action: "variables:write"},
		{name: "notebooks write", action: "notebooks:write"},
		{name: "silences write", action: "alert.silences:write"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			usr, client := moveAccessClient(t, tc.action, false)
			ctx := identity.WithRequester(context.Background(), usr)

			err := checkMoveAccess(ctx, "default", moveSourceUID, "", moveDestUID, client)

			require.Error(t, err)
			require.ErrorContains(t, err, "folders.accessEscalation")
		})
	}
}

func TestCheckMoveAccess_SubresourceGrantAlreadyHeldOnSourceIsNotEscalation(t *testing.T) {
	usr, client := moveAccessClient(t, "dashboards:write", true)
	ctx := identity.WithRequester(context.Background(), usr)

	err := checkMoveAccess(ctx, "default", moveSourceUID, "", moveDestUID, client)
	require.NoError(t, err)
}

func TestCheckMoveAccess_NoExtraAncestorGrantIsNotEscalation(t *testing.T) {
	usr, client := moveAccessClient(t, "", false)
	ctx := identity.WithRequester(context.Background(), usr)

	err := checkMoveAccess(ctx, "default", moveSourceUID, "", moveDestUID, client)
	require.NoError(t, err)
}

const (
	moveSourceUID = "source"
	moveDestUID   = "dest"
	moveGrandUID  = "grand"
	moveUserUID   = "mover"
)

func moveAccessClient(t *testing.T, ancestorAction string, alsoOnSource bool) (*user.SignedInUser, authlib.AccessClient) {
	t.Helper()
	source := folder.ScopeFoldersProvider.GetResourceScopeUID(moveSourceUID)
	dest := folder.ScopeFoldersProvider.GetResourceScopeUID(moveDestUID)
	grand := folder.ScopeFoldersProvider.GetResourceScopeUID(moveGrandUID)
	perms := map[string][]string{
		folder.ActionFoldersRead:   {source, dest},
		folder.ActionFoldersWrite:  {source},
		folder.ActionFoldersCreate: {source, dest},
		folder.ActionFoldersDelete: {source},
	}
	if ancestorAction != "" {
		perms[ancestorAction] = []string{grand}
		if alsoOnSource {
			perms[ancestorAction] = append(perms[ancestorAction], source)
		}
	}
	usr := &user.SignedInUser{
		UserID:    7,
		UserUID:   moveUserUID,
		OrgID:     1,
		Namespace: "default",
		Permissions: map[int64]map[string][]string{
			1: perms,
		},
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
	svc := rbac.NewTestService(moveUserUID, rbacPermissions(perms), []rbacstore.Folder{
		{UID: moveGrandUID},
		{UID: moveDestUID, ParentUID: new(moveGrandUID)},
		{UID: moveSourceUID},
	})
	return usr, rbacBackedAccessClient{svc: svc}
}

func rbacPermissions(perms map[string][]string) []accesscontrol.Permission {
	out := make([]accesscontrol.Permission, 0)
	for action, scopes := range perms {
		for _, scope := range scopes {
			kind, attribute, identifier := accesscontrol.SplitScope(scope)
			out = append(out, accesscontrol.Permission{
				Action: action, Scope: scope, Kind: kind, Attribute: attribute, Identifier: identifier,
			})
		}
	}
	return out
}

// rbacBackedAccessClient performs the same service-token gate and request
// mapping as authlib's ClientImpl, then evaluates the user against the in-process
// RBAC service. Answers come from that service, not from a scripted allow-list.
type rbacBackedAccessClient struct {
	svc *rbac.Service
}

func (c rbacBackedAccessClient) Check(ctx context.Context, id authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	decision := authzlib.CheckServicePermissions(id, req.Group, req.Resource, req.Verb)
	if decision.ServiceCall || !decision.Allowed {
		return authlib.CheckResponse{Allowed: decision.Allowed && decision.ServiceCall}, nil
	}
	resp, err := c.svc.Check(ctx, &authzv1.CheckRequest{
		Subject:     id.GetUID(),
		Teams:       id.GetGroups(),
		Verb:        req.Verb,
		Group:       req.Group,
		Resource:    req.Resource,
		Namespace:   req.Namespace,
		Name:        req.Name,
		Subresource: req.Subresource,
		Path:        req.Path,
		Folder:      folder,
	})
	if err != nil {
		return authlib.CheckResponse{}, err
	}
	return authlib.CheckResponse{Allowed: resp.GetAllowed()}, nil
}

func (c rbacBackedAccessClient) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, nil, fmt.Errorf("move admission does not compile a list checker")
}

func (c rbacBackedAccessClient) BatchCheck(ctx context.Context, id authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	if err := req.Validate(); err != nil {
		return authlib.BatchCheckResponse{}, err
	}
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	protoChecks := make([]*authzv1.BatchCheckItem, 0, len(req.Checks))
	servicePerms := make(map[string]authzlib.ServiceEvaluationResult)
	for _, check := range req.Checks {
		key := check.Group + "/" + check.Resource + ":" + check.Verb
		decision, ok := servicePerms[key]
		if !ok {
			decision = authzlib.CheckServicePermissions(id, check.Group, check.Resource, check.Verb)
			servicePerms[key] = decision
		}
		if decision.ServiceCall {
			results[check.CorrelationID] = authlib.BatchCheckResult{Allowed: decision.Allowed}
			continue
		}
		if !decision.Allowed {
			results[check.CorrelationID] = authlib.BatchCheckResult{Allowed: false}
			continue
		}
		protoChecks = append(protoChecks, &authzv1.BatchCheckItem{
			CorrelationId:      check.CorrelationID,
			Verb:               check.Verb,
			Group:              check.Group,
			Resource:           check.Resource,
			Name:               check.Name,
			Subresource:        check.Subresource,
			Path:               check.Path,
			Folder:             check.Folder,
			FreshnessTimestamp: check.FreshnessTimestamp.UnixMilli(),
		})
	}
	if len(protoChecks) == 0 {
		return authlib.BatchCheckResponse{Results: results}, nil
	}
	resp, err := c.svc.BatchCheck(ctx, &authzv1.BatchCheckRequest{
		Subject:   id.GetUID(),
		Teams:     id.GetGroups(),
		Namespace: req.Namespace,
		Checks:    protoChecks,
	})
	if err != nil {
		return authlib.BatchCheckResponse{}, err
	}
	for _, check := range protoChecks {
		result, ok := resp.Results[check.CorrelationId]
		if !ok {
			continue
		}
		var resultErr error
		if result.Error != "" {
			resultErr = fmt.Errorf("%s", result.Error)
		}
		results[check.CorrelationId] = authlib.BatchCheckResult{Allowed: result.Allowed, Error: resultErr}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}
