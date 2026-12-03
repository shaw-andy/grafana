package user_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	iamuser "github.com/grafana/grafana/pkg/registry/apis/iam/user"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

const (
	victimEmail = "victim-unique-email@example.com"
	victimLogin = "victim-unique-login"
	freshEmail  = "fresh-unique-email@example.com"
	freshLogin  = "fresh-unique-login"
	otherEmail  = "other-unique-email@example.com"
	otherLogin  = "other-unique-login"
)

// TestUniquenessSearchIgnoresCallerReadScope stores a user the caller cannot
// read and requires create and update to reject that user's email and login.
// The search client is the real legacy org search, which applies the caller's
// org.users:read scopes, or the real unified bleve index, which authorizes each
// hit as the identity on the context. Both must still see the existing user.
func TestUniquenessSearchIgnoresCallerReadScope(t *testing.T) {
	legacy := newLegacyUniquenessSearch(t)
	unified := newUnifiedUniquenessSearch(t, legacy.victimUID)

	clients := []struct {
		name   string
		client resourcepb.ResourceIndexClient
	}{
		{name: "legacy", client: legacy.client},
		{name: "unified", client: unified},
	}

	for _, backend := range clients {
		t.Run(backend.name, func(t *testing.T) {
			caller := limitedCaller(legacy.callerID)
			readable := readableCaller()

			t.Run("create rejects email the caller cannot read", func(t *testing.T) {
				err := iamuser.ValidateOnCreate(callerCtx(caller), backend.client, userObj("new-user", victimEmail, freshLogin))
				requireConflict(t, err)
			})
			t.Run("create rejects login the caller cannot read", func(t *testing.T) {
				err := iamuser.ValidateOnCreate(callerCtx(caller), backend.client, userObj("new-user", freshEmail, victimLogin))
				requireConflict(t, err)
			})
			t.Run("update rejects email the caller cannot read", func(t *testing.T) {
				err := iamuser.ValidateOnUpdate(callerCtx(caller), backend.client,
					userObj("editable-user", otherEmail, otherLogin),
					userObj("editable-user", victimEmail, otherLogin))
				requireConflict(t, err)
			})
			t.Run("update rejects login the caller cannot read", func(t *testing.T) {
				err := iamuser.ValidateOnUpdate(callerCtx(caller), backend.client,
					userObj("editable-user", otherEmail, otherLogin),
					userObj("editable-user", otherEmail, victimLogin))
				requireConflict(t, err)
			})
			t.Run("create rejects email the caller can read", func(t *testing.T) {
				err := iamuser.ValidateOnCreate(callerCtx(readable), backend.client, userObj("new-user", victimEmail, freshLogin))
				requireConflict(t, err)
			})
			t.Run("create allows an email and login nobody has", func(t *testing.T) {
				err := iamuser.ValidateOnCreate(callerCtx(caller), backend.client, userObj("new-user", freshEmail, freshLogin))
				require.NoError(t, err)
			})
		})
	}
}

func requireConflict(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Truef(t, apierrors.IsConflict(err), "expected a conflict, got %v", err)
}

func callerCtx(caller *identity.StaticRequester) context.Context {
	return identity.WithRequester(context.Background(), caller)
}

func userObj(name, email, login string) *iamv0alpha1.User {
	return &iamv0alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: iamv0alpha1.UserSpec{
			Email: email,
			Login: login,
			Role:  string(identity.RoleViewer),
		},
	}
}

// limitedCaller can pass admission's role check and holds org.users:read only
// for its own id and uid. It cannot read the victim. It is an access policy so
// an email or login change is not rejected before the uniqueness search.
func limitedCaller(callerID int64) *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      types.TypeAccessPolicy,
		UserID:    callerID,
		UserUID:   "caller-uid",
		OrgID:     1,
		OrgRole:   identity.RoleAdmin,
		Namespace: "default",
		Login:     "caller",
		Permissions: map[int64]map[string][]string{
			1: {
				accesscontrol.ActionOrgUsersRead: {
					accesscontrol.ScopeUsersPrefix + strconv.FormatInt(callerID, 10),
					"users:uid:caller-uid",
				},
			},
		},
	}
}

func readableCaller() *identity.StaticRequester {
	caller := limitedCaller(1)
	caller.Permissions = map[int64]map[string][]string{
		1: {accesscontrol.ActionOrgUsersRead: {accesscontrol.ScopeUsersAll, "*"}},
	}
	return caller
}

type legacyUniquenessSearch struct {
	client    resourcepb.ResourceIndexClient
	victimUID string
	callerID  int64
}

func newLegacyUniquenessSearch(t *testing.T) legacyUniquenessSearch {
	t.Helper()

	cfg := setting.NewCfg()
	store := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))
	dbProvider := legacysql.NewDatabaseProvider(store)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), dbProvider, cfgProvider)
	orgService, err := orgimpl.ProvideService(dbProvider, cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		dbProvider, orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	createdOrg, err := orgService.CreateWithMember(context.Background(), &org.CreateOrgCommand{Name: "uniqueness"})
	require.NoError(t, err)
	require.Equal(t, int64(1), createdOrg.ID, "namespace default is org 1")
	// Without auto-assign, creating a user ignores the requested org and inserts a new one.
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1

	victim, err := userService.Create(context.Background(), &user.CreateUserCommand{
		UID:   "victim-uid",
		Email: victimEmail,
		Login: victimLogin,
		OrgID: createdOrg.ID,
	})
	require.NoError(t, err)
	require.NotEmpty(t, victim.UID)

	caller, err := userService.Create(context.Background(), &user.CreateUserCommand{
		UID:   "caller-uid",
		Email: "caller-unique-email@example.com",
		Login: "caller-unique-login",
		OrgID: createdOrg.ID,
	})
	require.NoError(t, err)

	return legacyUniquenessSearch{
		client:    iamuser.NewUserLegacySearchClient(orgService, tracing.InitializeTracerForTest(), cfg),
		victimUID: victim.UID,
		callerID:  caller.ID,
	}
}

func newUnifiedUniquenessSearch(t *testing.T, victimUID string) resourcepb.ResourceIndexClient {
	t.Helper()

	gr := iamv0alpha1.UserResourceInfo.GroupResource()
	key := resource.NamespacedResource{Namespace: "default", Group: gr.Group, Resource: gr.Resource}
	index := newUserTestIndex(t, key)
	require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{
		Items: []*resource.BulkIndexItem{
			userDoc(key, victimUID, "Victim", victimEmail, victimLogin),
			userDoc(key, "caller-uid", "Caller", "caller-unique-email@example.com", "caller-unique-login"),
		},
	}))

	inner := &callerPermissionAccessClient{mapper: rbac.NewMapperRegistry()}
	return &indexSearchClient{
		index:  index,
		access: resource.NewAuthzLimitedClient(inner, resource.AuthzOptions{}),
	}
}

func userDoc(key resource.NamespacedResource, name, title, email, login string) *resource.BulkIndexItem {
	return &resource.BulkIndexItem{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  name,
			Title: title,
			Key: &resourcepb.ResourceKey{
				Name: name, Namespace: key.Namespace, Group: key.Group, Resource: key.Resource,
			},
			Fields: map[string]any{"email": email, "login": login},
		},
	}
}

func newUserTestIndex(t *testing.T, key resource.NamespacedResource) resource.ResourceIndex {
	t.Helper()

	gvr := schema.GroupVersionResource{Group: key.Group, Version: "v0alpha1", Resource: key.Resource}
	columns := []resource.SearchFieldDefinition{
		{Name: "email", Type: resource.SearchFieldTypeString, Capabilities: []resource.SearchCapability{resource.SearchCapabilityFilter, resource.SearchCapabilityRetrieve}},
		{Name: "login", Type: resource.SearchFieldTypeString, Capabilities: []resource.SearchCapability{resource.SearchCapabilityFilter, resource.SearchCapabilityRetrieve}},
	}
	provider := resource.NewMapProvider(
		map[schema.GroupVersionResource][]resource.SearchFieldDefinition{gvr: columns},
		map[schema.GroupResource]string{gvr.GroupResource(): gvr.Version},
	)
	sfKey := resource.NewLowerGroupResource(key.Group, key.Resource)
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 9999,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			sfKey: provider,
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: "default", OrgID: 1})
	index, err := backend.BuildIndex(ctx, key, 2, "test", func(resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)
	return index
}

type indexSearchClient struct {
	resourcepb.ResourceIndexClient
	index  resource.ResourceIndex
	access types.AccessClient
}

func (c *indexSearchClient) Search(ctx context.Context, req *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	return c.index.Search(ctx, c.access, req, nil, resource.NewSearchStats("uniqueness"))
}

// callerPermissionAccessClient applies the users mapping from the real RBAC
// mapper to the permissions carried by the identity that search extracted from
// the context. A wildcard org.users:read grant allows every user. A grant of
// one uid does not allow any other user.
type callerPermissionAccessClient struct {
	mapper rbac.MapperRegistry
}

func (c *callerPermissionAccessClient) Check(_ context.Context, id types.AuthInfo, req types.CheckRequest, _ string) (types.CheckResponse, error) {
	return types.CheckResponse{Allowed: c.allow(id, req.Group, req.Resource, req.Verb, req.Name)}, nil
}

func (c *callerPermissionAccessClient) Compile(_ context.Context, id types.AuthInfo, req types.ListRequest) (types.ItemChecker, types.Zookie, error) {
	return func(name, _ string) bool {
		return c.allow(id, req.Group, req.Resource, req.Verb, name)
	}, types.NoopZookie{}, nil
}

func (c *callerPermissionAccessClient) BatchCheck(_ context.Context, id types.AuthInfo, req types.BatchCheckRequest) (types.BatchCheckResponse, error) {
	results := make(map[string]types.BatchCheckResult, len(req.Checks))
	for _, check := range req.Checks {
		results[check.CorrelationID] = types.BatchCheckResult{
			Allowed: c.allow(id, check.Group, check.Resource, check.Verb, check.Name),
		}
	}
	return types.BatchCheckResponse{Results: results}, nil
}

func (c *callerPermissionAccessClient) allow(id types.AuthInfo, group, resourceName, verb, name string) bool {
	mapping, ok := c.mapper.Get(group, resourceName, "")
	if !ok {
		return false
	}
	action, ok := mapping.Action(verb)
	if !ok {
		return false
	}
	requester, ok := id.(identity.Requester)
	if !ok {
		return false
	}
	scopes := scopeSet(requester.GetPermissions()[action])
	if mapping.SkipScope(verb) {
		return scopes[""]
	}
	if !mapping.SkipWildcard() && scopes["*"] {
		return true
	}
	return scopes[mapping.Scope(name)]
}

// scopeSet collapses scopes the same way rbac.Service.getScopeMap does: any
// wildcard kind, attribute, or identifier allows every name.
func scopeSet(scopes []string) map[string]bool {
	out := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		kind, attribute, identifier := accesscontrol.SplitScope(scope)
		if kind == "*" || attribute == "*" || identifier == "*" {
			return map[string]bool{"*": true}
		}
		out[scope] = true
	}
	return out
}
