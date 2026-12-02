package iam

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	iamv0 "github.com/grafana/grafana/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	gfauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/user"
)

// A viewer with no permissions can GET display. The route is registered on the
// IAM apiserver, and display get/list are unchecked, so the request reaches
// the handler.
func TestViewerCanRequestDisplay(t *testing.T) {
	ac := &denyAllAccessControl{}
	displayAuthz := &iamAuthorizer{resourceAuthorizer: map[string]authorizer.Authorizer{
		"display": gfauthorizer.NewResourceAuthorizer(newLegacyAccessClient(ac, nil)),
	}}
	chain := gfauthorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(schema.GroupVersion{Group: iamv0.GROUP, Version: iamv0.VERSION}, displayAuthz)

	viewer := &user.SignedInUser{
		UserID:    2,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
	}
	ctx := identity.WithRequester(context.Background(), viewer)

	query := url.Values{}
	for i := 0; i < 50; i++ {
		query.Add("key", "uid")
	}
	path := "/apis/iam.grafana.app/v0alpha1/namespaces/default/display?" + query.Encode()
	attrs := displayAttributes(t, http.MethodGet, path)

	require.True(t, attrs.IsResourceRequest())
	require.Equal(t, "list", attrs.GetVerb())
	require.Equal(t, "display", attrs.GetResource())
	require.Equal(t, "default", attrs.GetNamespace())
	require.Empty(t, attrs.GetName())

	decision, _, err := chain.Authorize(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
	require.False(t, ac.evaluated, "display list was authorized by a permission check")

	named := displayAttributes(t, http.MethodGet, "/apis/iam.grafana.app/v0alpha1/namespaces/default/display/some-name")
	require.Equal(t, "get", named.GetVerb())
	decision, _, err = chain.Authorize(ctx, named)
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
	require.False(t, ac.evaluated, "display get was authorized by a permission check")
}

type denyAllAccessControl struct {
	evaluated bool
}

func (d *denyAllAccessControl) Evaluate(context.Context, identity.Requester, accesscontrol.Evaluator) (bool, error) {
	d.evaluated = true
	return false, nil
}

func (d *denyAllAccessControl) RegisterScopeAttributeResolver(string, accesscontrol.ScopeAttributeResolver) {
}

func (d *denyAllAccessControl) WithoutResolvers() accesscontrol.AccessControl { return d }

func (d *denyAllAccessControl) InvalidateResolverCache(int64, string) {}

func displayAttributes(t *testing.T, method, path string) authorizer.Attributes {
	t.Helper()
	parser := &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}
	req, err := http.NewRequest(method, path, nil)
	require.NoError(t, err)
	info, err := parser.NewRequestInfo(req)
	require.NoError(t, err)
	return authorizer.AttributesRecord{
		Verb:            info.Verb,
		Namespace:       info.Namespace,
		APIGroup:        info.APIGroup,
		APIVersion:      info.APIVersion,
		Resource:        info.Resource,
		Subresource:     info.Subresource,
		Name:            info.Name,
		ResourceRequest: info.IsResourceRequest,
		Path:            path,
	}
}
