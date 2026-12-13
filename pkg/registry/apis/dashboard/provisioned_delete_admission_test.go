package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	authnlib "github.com/grafana/authlib/authn"
	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/handlers"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/storagebackend"
	"k8s.io/client-go/tools/cache"

	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanaregistry "github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/ossaccesscontrol"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	apiserverbuilder "github.com/grafana/grafana/pkg/services/apiserver/builder"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// TestFileProvisionedDashboardDeleteRejectsClientGracePeriod is the security
// property for classic file-provisioned dashboards: an org Editor, who holds
// dashboards:delete, cannot remove one through the dashboard API, including
// when the delete request sets gracePeriodSeconds to 0. The dashboard named
// in the request must still be stored afterward. The same Editor can delete a
// dashboard that is not file provisioned, and a Viewer cannot delete either.
func TestFileProvisionedDashboardDeleteRejectsClientGracePeriod(t *testing.T) {
	const (
		namespace      = "default"
		provisionedUID = "provisioned-dash"
		plainUID       = "plain-dash"
	)

	editor := sessionUser("Editor", identity.RoleEditor)
	viewer := sessionUser("Viewer", identity.RoleViewer)
	authz := dashboardAuthorizer(t)

	cases := []struct {
		name     string
		user     *identity.StaticRequester
		target   string
		body     string
		query    string
		wantGone bool
	}{
		{
			name:     "editor body grace period zero does not delete file provisioned dashboard",
			user:     editor,
			target:   provisionedUID,
			body:     `{"apiVersion":"v1","kind":"DeleteOptions","gracePeriodSeconds":0}`,
			wantGone: false,
		},
		{
			name:     "editor query grace period zero does not delete file provisioned dashboard",
			user:     editor,
			target:   provisionedUID,
			query:    "gracePeriodSeconds=0",
			wantGone: false,
		},
		{
			name:     "editor without grace period does not delete file provisioned dashboard",
			user:     editor,
			target:   provisionedUID,
			body:     `{"apiVersion":"v1","kind":"DeleteOptions"}`,
			wantGone: false,
		},
		{
			name:     "editor deletes a dashboard that is not file provisioned",
			user:     editor,
			target:   plainUID,
			body:     `{"apiVersion":"v1","kind":"DeleteOptions","gracePeriodSeconds":0}`,
			wantGone: true,
		},
		{
			name:     "viewer cannot delete a dashboard",
			user:     viewer,
			target:   plainUID,
			body:     `{"apiVersion":"v1","kind":"DeleteOptions","gracePeriodSeconds":0}`,
			wantGone: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			objects := newDashboardObjectStore()
			objects.put(provisionedDashboard(t, provisionedUID, namespace))
			objects.put(plainDashboard(plainUID, namespace))

			ctx := requestContext(tc.user, namespace, tc.target)
			decision, reason, err := authz.Authorize(ctx, authorizer.AttributesRecord{
				User:            tc.user,
				Verb:            "delete",
				Namespace:       namespace,
				APIGroup:        dashv1.DashboardResourceInfo.GroupVersionResource().Group,
				APIVersion:      dashv1.DashboardResourceInfo.GroupVersion().Version,
				Resource:        dashv1.DashboardResourceInfo.GroupVersionResource().Resource,
				Name:            tc.target,
				ResourceRequest: true,
			})
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionAllow, decision, "session user must reach the delete handler, reason: %s", reason)

			status, deletedName := deleteThroughDashboardAPI(t, ctx, objects, namespace, tc.target, tc.body, tc.query)
			other := plainUID
			if tc.target == plainUID {
				other = provisionedUID
			}

			if tc.wantGone {
				require.False(t, objects.has(tc.target), "dashboard %s should have been deleted, status %d", tc.target, status)
				require.Equal(t, tc.target, deletedName, "deleted object must be the object the request named")
				require.Less(t, status, 300)
			} else {
				require.True(t, objects.has(tc.target), "dashboard %s must still exist, status %d, deleted %q", tc.target, status, deletedName)
				require.GreaterOrEqual(t, status, 400)
				require.NotEqual(t, tc.target, deletedName)
			}
			require.True(t, objects.has(other), "delete must not remove a different dashboard")
		})
	}
}

func sessionUser(name string, role identity.RoleType) *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		Name:      name,
		UserID:    42,
		UserUID:   strings.ToLower(name) + "-uid",
		OrgID:     1,
		OrgRole:   role,
		Login:     strings.ToLower(name),
		Namespace: "default",
		// Session authentication has no access token. AccessClaimsHook fills delegated
		// permissions from the in-process service identity so the API authorizer can run.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: append([]string{}, identity.ServiceIdentityClaims.Rest.DelegatedPermissions...),
			},
		},
	}
}

func dashboardAuthorizer(t *testing.T) authorizer.Authorizer {
	t.Helper()
	chain := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	builder := &DashboardsAPIBuilder{}
	for _, gv := range builder.GetGroupVersions() {
		if gv.Group == dashv1.DashboardResourceInfo.GroupVersion().Group {
			chain.Register(gv, builder.GetAuthorizer())
		}
	}
	return chain
}

func requestContext(user *identity.StaticRequester, namespace, name string) context.Context {
	ctx := identity.WithRequester(context.Background(), user)
	ctx = request.WithUser(ctx, user)
	ctx = request.WithNamespace(ctx, namespace)
	ctx = request.WithRequestInfo(ctx, &request.RequestInfo{
		IsResourceRequest: true,
		Verb:              "delete",
		APIGroup:          dashv1.DashboardResourceInfo.GroupVersionResource().Group,
		APIVersion:        dashv1.DashboardResourceInfo.GroupVersion().Version,
		Resource:          dashv1.DashboardResourceInfo.GroupVersionResource().Resource,
		Namespace:         namespace,
		Name:              name,
	})
	return ctx
}

func provisionedDashboard(t *testing.T, name, namespace string) *unstructured.Unstructured {
	t.Helper()
	obj := plainDashboard(name, namespace)
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	meta.SetManagerProperties(utils.ManagerProperties{
		Kind:     utils.ManagerKindClassicFP, //nolint:staticcheck
		Identity: "file-provisioning",
	})
	return obj
}

func plainDashboard(name, namespace string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": dashv1.DashboardResourceInfo.GroupVersion().String(),
		"kind":       "Dashboard",
		"metadata": map[string]interface{}{
			"name":            name,
			"namespace":       namespace,
			"resourceVersion": "1",
		},
		"spec": map[string]interface{}{},
	}}
}

func deleteThroughDashboardAPI(t *testing.T, ctx context.Context, objects *dashboardObjectStore, namespace, name, body, query string) (int, string) {
	t.Helper()
	gr := dashv1.DashboardResourceInfo.GroupVersionResource().GroupResource()
	backend := &dashboardResourceClient{objects: objects, mapper: rbac.NewMapperRegistry()}
	store, _, err := apistore.NewStorage(
		&storagebackend.ConfigForResource{GroupResource: gr},
		backend,
		func(obj runtime.Object) (string, error) {
			accessor, err := utils.MetaAccessor(obj)
			if err != nil {
				return "", err
			}
			return accessor.GetName(), nil
		},
		nil,
		func() runtime.Object { return &unstructured.Unstructured{} },
		func() runtime.Object { return &unstructured.UnstructuredList{} },
		storage.DefaultNamespaceScopedAttr,
		storage.IndexerFuncs{},
		&cache.Indexers{},
		nil,
		apistore.StorageOptions{Serializer: jsonObjectSerializer{}},
	)
	require.NoError(t, err)

	builder := &DashboardsAPIBuilder{dashboardK8sClient: &storeDashboardClient{objects: objects}}
	gv := dashv1.DashboardResourceInfo.GroupVersion()
	admit := apiserverbuilder.NewAdmission(nil, map[schema.GroupVersion]apiserverbuilder.APIGroupValidation{
		gv: builder,
	})

	statusScheme := runtime.NewScheme()
	metav1.AddToGroupVersion(statusScheme, metav1.SchemeGroupVersion)
	scope := &handlers.RequestScope{
		Namer:            requestInfoNamer{},
		Serializer:       serializer.NewCodecFactory(statusScheme),
		MetaGroupVersion: metav1.SchemeGroupVersion,
		Resource:         dashv1.DashboardResourceInfo.GroupVersionResource(),
		Kind:             dashv1.DashboardResourceInfo.GroupVersionKind(),
	}
	handler := handlers.DeleteResource(&storageDeleter{store: store, gr: gr}, true, scope, admit)

	target := "/apis/" + gv.Group + "/" + gv.Version + "/namespaces/" + namespace + "/dashboards/" + name
	if query != "" {
		target += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder.Code, backend.deletedName()
}

type storageDeleter struct {
	store storage.Interface
	gr    schema.GroupResource
}

func (d *storageDeleter) Delete(ctx context.Context, name string, validate rest.ValidateObjectFunc, _ *metav1.DeleteOptions) (runtime.Object, bool, error) {
	key, err := grafanaregistry.NamespaceKeyFunc(d.gr)(ctx, name)
	if err != nil {
		return nil, false, err
	}
	out := &unstructured.Unstructured{}
	if err := d.store.Delete(ctx, key, out, nil, storage.ValidateObjectFunc(validate), nil, storage.DeleteOptions{}); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

type requestInfoNamer struct{}

func (requestInfoNamer) Namespace(req *http.Request) (string, error) {
	info, ok := request.RequestInfoFrom(req.Context())
	if !ok {
		return "", fmt.Errorf("missing requestInfo")
	}
	return info.Namespace, nil
}

func (requestInfoNamer) Name(req *http.Request) (string, string, error) {
	info, ok := request.RequestInfoFrom(req.Context())
	if !ok || info.Name == "" {
		return "", "", fmt.Errorf("missing name")
	}
	return info.Namespace, info.Name, nil
}

func (requestInfoNamer) ObjectName(runtime.Object) (string, string, error) {
	return "", "", fmt.Errorf("unused")
}

type jsonObjectSerializer struct{}

func (jsonObjectSerializer) Encode(_ context.Context, obj runtime.Object) (json.RawMessage, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("expected unstructured, got %T", obj)
	}
	return json.Marshal(u.Object)
}

func (jsonObjectSerializer) Decode(_ context.Context, data []byte, into runtime.Object) (runtime.Object, error) {
	u, ok := into.(*unstructured.Unstructured)
	if !ok || u == nil {
		u = &unstructured.Unstructured{}
	}
	parsed := map[string]interface{}{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	u.Object = parsed
	return u, nil
}

type dashboardObjectStore struct {
	mu      sync.Mutex
	objects map[string]*unstructured.Unstructured
}

func newDashboardObjectStore() *dashboardObjectStore {
	return &dashboardObjectStore{objects: map[string]*unstructured.Unstructured{}}
}

func (s *dashboardObjectStore) put(obj *unstructured.Unstructured) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[obj.GetName()] = obj.DeepCopy()
}

func (s *dashboardObjectStore) has(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.objects[name]
	return ok
}

func (s *dashboardObjectStore) get(name string) (*unstructured.Unstructured, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[name]
	if !ok {
		return nil, false
	}
	return obj.DeepCopy(), true
}

func (s *dashboardObjectStore) remove(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.objects[name]; !ok {
		return false
	}
	delete(s.objects, name)
	return true
}

// dashboardResourceClient is the unified-storage client apistore calls after admission.
// Delete allows the write only when the caller's fixed org role grants the RBAC action
// the dashboard verb maps to, and only for the name in the storage key.
type dashboardResourceClient struct {
	resourcepb.ResourceStoreClient
	resourcepb.ResourceStatsClient
	resourcepb.ResourceIndexClient
	resourcepb.ManagedObjectIndexClient
	resourcepb.BulkStoreClient
	resourcepb.BlobStoreClient
	resourcepb.DiagnosticsClient
	resourcepb.QuotasClient

	objects *dashboardObjectStore
	mapper  rbac.MapperRegistry

	mu      sync.Mutex
	deleted string
}

func (c *dashboardResourceClient) Read(_ context.Context, req *resourcepb.ReadRequest, _ ...grpc.CallOption) (*resourcepb.ReadResponse, error) {
	obj, ok := c.objects.get(req.GetKey().GetName())
	if !ok {
		return &resourcepb.ReadResponse{Error: &resourcepb.ErrorResult{Code: http.StatusNotFound, Message: "not found"}}, nil
	}
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		return nil, err
	}
	return &resourcepb.ReadResponse{ResourceVersion: 1, Value: raw}, nil
}

func (c *dashboardResourceClient) Delete(ctx context.Context, req *resourcepb.DeleteRequest, _ ...grpc.CallOption) (*resourcepb.DeleteResponse, error) {
	info, ok := authlib.AuthInfoFrom(ctx)
	if !ok || info == nil {
		return &resourcepb.DeleteResponse{Error: &resourcepb.ErrorResult{Code: http.StatusUnauthorized, Message: "no user"}}, nil
	}
	if !c.allowsDelete(info, req.GetKey()) {
		return &resourcepb.DeleteResponse{Error: &resourcepb.ErrorResult{Code: http.StatusForbidden, Message: "not allowed to delete resource"}}, nil
	}
	if !c.objects.remove(req.GetKey().GetName()) {
		return &resourcepb.DeleteResponse{Error: &resourcepb.ErrorResult{Code: http.StatusNotFound, Message: "not found"}}, nil
	}
	c.mu.Lock()
	c.deleted = req.GetKey().GetName()
	c.mu.Unlock()
	return &resourcepb.DeleteResponse{ResourceVersion: 2}, nil
}

func (c *dashboardResourceClient) deletedName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deleted
}

// allowsDelete follows the unified storage delete check: verb "delete" on the key's
// name, mapped to an RBAC action, granted by the caller's fixed dashboard role.
// A wildcard scope (dashboards:*) allows every name. A uid scope allows only that name.
func (c *dashboardResourceClient) allowsDelete(info authlib.AuthInfo, key *resourcepb.ResourceKey) bool {
	if key == nil || key.GetName() == "" {
		return false
	}
	requester, ok := info.(identity.Requester)
	if !ok {
		return false
	}
	mapping, ok := c.mapper.Get(key.GetGroup(), key.GetResource(), "")
	if !ok {
		return false
	}
	action, ok := mapping.Action("delete")
	if !ok {
		return false
	}
	scopes := scopesForAction(fixedDashboardPermissions(requester.GetOrgRole()), action)
	if len(scopes) == 0 {
		return false
	}
	if scopes["*"] {
		return true
	}
	return scopes[mapping.Scope(key.GetName())]
}

func fixedDashboardPermissions(role identity.RoleType) []accesscontrol.Permission {
	for _, reg := range ossaccesscontrol.DashboardFixedRoleRegistrations(true) {
		for _, grant := range reg.Grants {
			if grant == string(role) {
				return reg.Role.Permissions
			}
		}
	}
	return nil
}

// scopesForAction collapses wildcard scopes the way the RBAC service does for a single action.
func scopesForAction(perms []accesscontrol.Permission, action string) map[string]bool {
	scopes := map[string]bool{}
	for _, perm := range perms {
		if perm.Action != action {
			continue
		}
		kind, attribute, identifier := accesscontrol.SplitScope(perm.Scope)
		if kind == "*" || attribute == "*" || identifier == "*" {
			return map[string]bool{"*": true}
		}
		scopes[perm.Scope] = true
	}
	return scopes
}

type storeDashboardClient struct {
	objects *dashboardObjectStore
}

func (c *storeDashboardClient) Get(_ context.Context, name string, _ int64, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	obj, ok := c.objects.get(name)
	if !ok {
		return nil, apierrors.NewNotFound(dashv1.DashboardResourceInfo.GroupResource(), name)
	}
	return obj, nil
}

func (c *storeDashboardClient) GetNamespace(_ int64) string { return "default" }
func (c *storeDashboardClient) Create(context.Context, *unstructured.Unstructured, int64, metav1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) Update(context.Context, *unstructured.Unstructured, int64, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) Patch(context.Context, string, types.PatchType, []byte, int64, metav1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) Delete(context.Context, string, int64, metav1.DeleteOptions) error {
	return fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) DeleteCollection(context.Context, int64, metav1.ListOptions) error {
	return fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) List(context.Context, int64, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, fmt.Errorf("not implemented")
}
func (c *storeDashboardClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, fmt.Errorf("not implemented")
}
