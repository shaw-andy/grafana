package historian

import (
	"context"

	"k8s.io/apiserver/pkg/authorization/authorizer"
)

type customRoute struct {
	resource string
	name     string
	verb     string
}

// customRoutes are the namespaced routes served by the historian app, as the
// apiserver parses them into request attributes. Their handlers filter results
// by the caller's alert rule and folder permissions, so the authorizer only has
// to make sure nothing else in the group is reachable.
var customRoutes = map[customRoute]struct{}{
	{resource: "alertstate", name: "history", verb: "get"}:           {},
	{resource: "notification", name: "query", verb: "create"}:        {},
	{resource: "notifications", name: "queryalerts", verb: "create"}: {},
}

// newAuthorizer denies every request in the historian group except the custom
// query routes. The Dummy kind is a placeholder required by the app SDK and
// has no permission model, so it must not be readable or writable through the
// API: writes would otherwise land in the shared resource store unchecked.
func newAuthorizer() authorizer.Authorizer {
	return authorizer.AuthorizerFunc(
		func(_ context.Context, attr authorizer.Attributes) (authorizer.Decision, string, error) {
			if !attr.IsResourceRequest() {
				return authorizer.DecisionNoOpinion, "", nil
			}
			route := customRoute{resource: attr.GetResource(), name: attr.GetName(), verb: attr.GetVerb()}
			if attr.GetSubresource() == "" {
				if _, ok := customRoutes[route]; ok {
					return authorizer.DecisionAllow, "", nil
				}
			}
			return authorizer.DecisionDeny, "access to this historian resource is not allowed", nil
		},
	)
}
