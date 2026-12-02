package collections

import (
	"context"
	"iter"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	k8sauthz "k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/grafana/authlib/authz"
	authlib "github.com/grafana/authlib/types"
	collections "github.com/grafana/grafana/apps/collections/pkg/apis/collections/v1alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	prefutils "github.com/grafana/grafana/pkg/registry/apis/preferences/utils"
	"github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
)

const (
	starsNamespace = "default"
	ownUID         = "sa-viewer"
	otherUID       = "other-user"
	ownDashboard   = "visible-board"
	otherDashboard = "secret-board"
)

// TestStarsListScopedToSinglePrincipal locks the stars list to the caller's
// own object. A viewer service account is allowed to list stars, and unified
// storage does not filter this resource, so the handler itself has to narrow
// the result. These tests fail until that narrowing is in place.
func TestStarsListScopedToSinglePrincipal(t *testing.T) {
	cases := []struct {
		name         string
		identityType authlib.IdentityType
		role         identity.RoleType
		// apiKey shapes the requester the way a legacy key is represented
		// after SignedInUser conversion: ApiKeyID is set and IsServiceAccount is not.
		apiKey bool
	}{
		{name: "viewer service account", identityType: authlib.TypeServiceAccount, role: identity.RoleViewer},
		{name: "admin service account", identityType: authlib.TypeServiceAccount, role: identity.RoleAdmin},
		{name: "api key", identityType: authlib.TypeAPIKey, role: identity.RoleViewer, apiKey: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requester := requesterFromToken(t, tc.identityType, tc.role, tc.apiKey)
			ctx := identity.WithRequester(context.Background(), requester)

			decision, reason, err := starsAuthorizer().Authorize(ctx, listAttrs())
			require.NoError(t, err)
			require.Equal(t, k8sauthz.DecisionAllow, decision, reason)

			ownName := "user-" + requester.GetIdentifier()
			otherName := "user-" + otherUID
			store := &recordingStarsStorage{items: map[string]*collections.Stars{
				ownName:   starObject(ownName, ownDashboard),
				otherName: starObject(otherName, otherDashboard),
			}}
			// Ask storage for the other user's object. A handler that forwards
			// the list options must still not return that object.
			selector := fields.OneTermEqualSelector("metadata.name", otherName)
			obj, err := (&starStorage{Storage: store}).List(ctx, &internalversion.ListOptions{
				FieldSelector: selector,
			})
			require.NoError(t, err)
			require.Zero(t, store.listCalls, "list must not fall through to the unfiltered storage list")
			require.Equal(t, []string{ownName}, starNames(t, obj))
			require.Equal(t, []string{ownDashboard}, dashboardNames(t, obj, ownName))
			require.NotContains(t, starNames(t, obj), otherName)
			require.NotContains(t, allDashboardNames(t, obj), otherDashboard)
		})
	}

	t.Run("user still receives only their own stars", func(t *testing.T) {
		requester := requesterFromToken(t, authlib.TypeUser, identity.RoleViewer, false)
		ctx := identity.WithRequester(context.Background(), requester)
		ownName := "user-" + requester.GetIdentifier()
		store := &recordingStarsStorage{items: map[string]*collections.Stars{
			ownName:            starObject(ownName, ownDashboard),
			"user-" + otherUID: starObject("user-"+otherUID, otherDashboard),
		}}
		obj, err := (&starStorage{Storage: store}).List(ctx, &internalversion.ListOptions{})
		require.NoError(t, err)
		require.Zero(t, store.listCalls)
		require.Equal(t, []string{ownName}, starNames(t, obj))
		require.Equal(t, []string{ownName}, store.getCalls)
	})

	t.Run("anonymous list is empty and does not read storage", func(t *testing.T) {
		requester := requesterFromToken(t, authlib.TypeAnonymous, identity.RoleNone, false)
		ctx := identity.WithRequester(context.Background(), requester)
		store := &recordingStarsStorage{items: map[string]*collections.Stars{
			"user-" + otherUID: starObject("user-"+otherUID, otherDashboard),
		}}
		obj, err := (&starStorage{Storage: store}).List(ctx, &internalversion.ListOptions{})
		require.NoError(t, err)
		require.Zero(t, store.listCalls)
		require.Empty(t, store.getCalls)
		require.Empty(t, starNames(t, obj))
	})
}

// TestStarsNamedAccessStaysWithTheOwner checks the operations that already
// name an object. A viewer service account may read its own stars and must
// not be allowed to read or change someone else's.
func TestStarsNamedAccessStaysWithTheOwner(t *testing.T) {
	requester := requesterFromToken(t, authlib.TypeServiceAccount, identity.RoleViewer, false)
	ctx := identity.WithRequester(context.Background(), requester)
	authzChain := starsAuthorizer()

	own := namedAttrs("get", "user-"+requester.GetIdentifier())
	decision, reason, err := authzChain.Authorize(ctx, own)
	require.NoError(t, err)
	require.Equal(t, k8sauthz.DecisionAllow, decision, reason)

	for _, verb := range []string{"get", "update", "patch", "delete"} {
		t.Run(verb+" other user", func(t *testing.T) {
			decision, reason, err := authzChain.Authorize(ctx, namedAttrs(verb, "user-"+otherUID))
			require.NoError(t, err)
			require.Equal(t, k8sauthz.DecisionDeny, decision, reason)
		})
	}
}

// TestUnifiedStorageListKeepsEveryStarsObject shows why the handler cannot
// delegate an unnamed list to storage. The access client in front of unified
// storage allows every stars object, and the list filter yields all of them.
func TestUnifiedStorageListKeepsEveryStarsObject(t *testing.T) {
	requester := requesterFromToken(t, authlib.TypeServiceAccount, identity.RoleViewer, false)
	ctx := identity.WithRequester(context.Background(), requester)
	inner := &denyStarsAccessClient{}
	client := resource.NewAuthzLimitedClient(inner, resource.AuthzOptions{ExemptionEnabled: false})

	ownName := "user-" + requester.GetIdentifier()
	otherName := "user-" + otherUID
	names := []string{ownName, otherName}

	resp, err := client.BatchCheck(ctx, requester, authlib.BatchCheckRequest{
		Namespace: starsNamespace,
		Checks: []authlib.BatchCheckItem{
			{CorrelationID: ownName, Verb: utils.VerbGet, Group: collections.APIGroup, Resource: "stars", Name: ownName},
			{CorrelationID: otherName, Verb: utils.VerbGet, Group: collections.APIGroup, Resource: "stars", Name: otherName},
		},
	})
	require.NoError(t, err)
	require.Zero(t, inner.calls)
	require.True(t, resp.Results[ownName].Allowed)
	require.True(t, resp.Results[otherName].Allowed)

	var yielded []string
	for name, err := range authz.FilterAuthorized(ctx, client, sliceSeq(names), func(name string) authz.BatchCheckItem {
		return authz.BatchCheckItem{
			Name:      name,
			Verb:      utils.VerbGet,
			Group:     collections.APIGroup,
			Resource:  "stars",
			Namespace: starsNamespace,
		}
	}) {
		require.NoError(t, err)
		yielded = append(yielded, name)
	}
	require.Equal(t, names, yielded)
}

// requesterFromToken builds the requester a service-account token has after
// the API-key client, the access-claims hook, and namespace sync. The UID is
// the value user sync copies from the service-account record.
func requesterFromToken(t *testing.T, identityType authlib.IdentityType, role identity.RoleType, apiKey bool) identity.Requester {
	t.Helper()
	id := &authn.Identity{
		ID:              "42",
		UID:             ownUID,
		Type:            identityType,
		OrgID:           1,
		OrgRoles:        map[int64]org.RoleType{1: role},
		AuthenticatedBy: login.APIKeyAuthModule,
		ClientParams:    authn.ClientParams{FetchSyncedUser: true, SyncPermissions: true},
	}
	require.NoError(t, sync.AccessClaimsHook(context.Background(), id, nil))
	require.NoError(t, sync.ProvideNamespaceSync(setting.NewCfg()).SyncNamespace(context.Background(), id, nil))
	require.Equal(t, starsNamespace, id.Namespace)
	require.NotEmpty(t, id.GetTokenDelegatedPermissions())

	signedIn := id.SignedInUser()
	switch {
	case apiKey:
		signedIn.ApiKeyID = 42
		signedIn.IsServiceAccount = false
		signedIn.UserID = 0
	case identityType == authlib.TypeAnonymous:
		// SignedInUser copies the numeric id. Anonymous callers have none, and
		// a non-zero user id would be classified as a user.
		signedIn.UserID = 0
		signedIn.UserUID = ""
		signedIn.IsAnonymous = true
		signedIn.IsServiceAccount = false
	}
	require.Equal(t, identityType, signedIn.GetIdentityType())
	require.Equal(t, role, signedIn.GetOrgRole())
	return signedIn
}

func starsAuthorizer() k8sauthz.Authorizer {
	chain := authorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(collections.GroupVersion, &prefutils.AuthorizeFromName{
		AllowOrgAdmin: true,
		Resource: map[string][]prefutils.ResourceOwner{
			"stars": {prefutils.UserResourceOwner},
		},
	})
	return chain
}

func listAttrs() k8sauthz.Attributes {
	return k8sauthz.AttributesRecord{
		Verb:            "list",
		APIGroup:        collections.APIGroup,
		APIVersion:      collections.APIVersion,
		Resource:        "stars",
		Namespace:       starsNamespace,
		ResourceRequest: true,
	}
}

func namedAttrs(verb, name string) k8sauthz.Attributes {
	return k8sauthz.AttributesRecord{
		Verb:            verb,
		APIGroup:        collections.APIGroup,
		APIVersion:      collections.APIVersion,
		Resource:        "stars",
		Name:            name,
		Namespace:       starsNamespace,
		ResourceRequest: true,
	}
}

func starObject(name, dashboard string) *collections.Stars {
	return &collections.Stars{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: starsNamespace},
		Spec: collections.StarsSpec{Resource: []collections.StarsResource{{
			Group: "dashboard.grafana.app",
			Kind:  "Dashboard",
			Names: []string{dashboard},
		}}},
	}
}

type recordingStarsStorage struct {
	grafanarest.Storage
	items     map[string]*collections.Stars
	listCalls int
	getCalls  []string
}

func (s *recordingStarsStorage) NewList() runtime.Object {
	return &collections.StarsList{}
}

func (s *recordingStarsStorage) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	s.getCalls = append(s.getCalls, name)
	if obj, ok := s.items[name]; ok {
		return obj, nil
	}
	return nil, errors.NewNotFound(collections.StarsResourceInfo.GroupResource(), name)
}

func (s *recordingStarsStorage) List(_ context.Context, _ *internalversion.ListOptions) (runtime.Object, error) {
	s.listCalls++
	list := &collections.StarsList{}
	for _, name := range []string{"user-" + ownUID, "user-" + otherUID} {
		if obj, ok := s.items[name]; ok {
			list.Items = append(list.Items, *obj)
		}
	}
	return list, nil
}

func starNames(t *testing.T, obj runtime.Object) []string {
	t.Helper()
	list, ok := obj.(*collections.StarsList)
	require.True(t, ok, "expected StarsList, got %T", obj)
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		names = append(names, item.Name)
	}
	return names
}

func dashboardNames(t *testing.T, obj runtime.Object, name string) []string {
	t.Helper()
	list := obj.(*collections.StarsList)
	for _, item := range list.Items {
		if item.Name != name {
			continue
		}
		var names []string
		for _, resource := range item.Spec.Resource {
			names = append(names, resource.Names...)
		}
		return names
	}
	return nil
}

func allDashboardNames(t *testing.T, obj runtime.Object) []string {
	t.Helper()
	list := obj.(*collections.StarsList)
	var names []string
	for _, item := range list.Items {
		for _, resource := range item.Spec.Resource {
			names = append(names, resource.Names...)
		}
	}
	return names
}

type denyStarsAccessClient struct {
	calls int
}

func (c *denyStarsAccessClient) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	c.calls++
	return authlib.CheckResponse{Allowed: false}, nil
}

func (c *denyStarsAccessClient) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	c.calls++
	return func(string, string) bool { return false }, authlib.NoopZookie{}, nil
}

func (c *denyStarsAccessClient) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	c.calls++
	return authlib.BatchCheckResponse{}, errRBACConsulted
}

type rbacConsultedError struct{}

func (rbacConsultedError) Error() string { return "rbac client must not be consulted for stars" }

var errRBACConsulted error = rbacConsultedError{}

func sliceSeq(names []string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, name := range names {
			if !yield(name) {
				return
			}
		}
	}
}
