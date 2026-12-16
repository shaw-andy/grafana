package folders

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

// basicRoleGrant is a Viewer/Editor (or other basic-role) permission written
// onto a folder. The security property is which roles receive which verbs,
// not the resource-permission object's name.
type basicRoleGrant struct {
	role string
	verb string
}

func TestFolderStorageDoesNotGrantOrgRolesOnK6Root(t *testing.T) {
	sa := &user.SignedInUser{UserID: 7, UserUID: "k6-sa", IsServiceAccount: true}

	k6 := createRootThroughFolderStorage(t, sa, accesscontrol.K6FolderUID)
	require.False(t, hasBuiltinGrant(k6, org.RoleViewer, dashboardaccess.PERMISSION_VIEW.String()),
		"creating the reserved k6 root must not grant Viewer view")
	require.False(t, hasBuiltinGrant(k6, org.RoleEditor, dashboardaccess.PERMISSION_EDIT.String()),
		"creating the reserved k6 root must not grant Editor edit")

	// The same create path still grants org roles on an ordinary root folder.
	// That keeps this test from passing just because permission writes stopped.
	ordinary := createRootThroughFolderStorage(t, sa, "team-metrics")
	require.True(t, hasBuiltinGrant(ordinary, org.RoleViewer, dashboardaccess.PERMISSION_VIEW.String()))
	require.True(t, hasBuiltinGrant(ordinary, org.RoleEditor, dashboardaccess.PERMISSION_EDIT.String()))
}

func TestAppPlatformSetterDoesNotGrantOrgRolesOnK6Root(t *testing.T) {
	sa := &user.SignedInUser{UserUID: "k6-sa", IsServiceAccount: true}

	t.Run("create", func(t *testing.T) {
		k6 := applyAppPlatformRootGrants(t, sa, accesscontrol.K6FolderUID, false)
		require.NotContains(t, k6, basicRoleGrant{role: string(org.RoleViewer), verb: "view"})
		require.NotContains(t, k6, basicRoleGrant{role: string(org.RoleEditor), verb: "edit"})

		ordinary := applyAppPlatformRootGrants(t, sa, "team-metrics", false)
		require.Contains(t, ordinary, basicRoleGrant{role: string(org.RoleViewer), verb: "view"})
		require.Contains(t, ordinary, basicRoleGrant{role: string(org.RoleEditor), verb: "edit"})
	})

	t.Run("update replaces an existing permission object", func(t *testing.T) {
		// The setter updates a resource permission that already exists. A fix
		// that only changes the create branch would still publish org-role grants here.
		k6 := applyAppPlatformRootGrants(t, sa, accesscontrol.K6FolderUID, true)
		require.NotContains(t, k6, basicRoleGrant{role: string(org.RoleViewer), verb: "view"})
		require.NotContains(t, k6, basicRoleGrant{role: string(org.RoleEditor), verb: "edit"})
	})
}

func createRootThroughFolderStorage(t *testing.T, requester identity.Requester, uid string) []accesscontrol.SetResourcePermissionCommand {
	t.Helper()

	var recorded []accesscontrol.SetResourcePermissionCommand
	perms := acmock.NewMockedPermissionsService()
	perms.On("SetPermissions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return([]accesscontrol.ResourcePermission{}, nil).
		Run(func(args mock.Arguments) {
			if args.String(2) == uid {
				recorded = args.Get(3).([]accesscontrol.SetResourcePermissionCommand)
			}
		})

	created := &folders.Folder{}
	created.Name = uid
	store := grafanarest.NewMockStorage(t)
	store.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(created, nil)

	fs := folderStorage{
		folderPermissionsSvc: perms,
		store:                store,
		permissionsOnCreate:  true,
	}
	ctx := request.WithNamespace(context.Background(), "org-2")
	ctx = identity.WithRequester(ctx, requester)

	out, err := fs.Create(ctx, &folders.Folder{}, func(context.Context, runtime.Object) error { return nil }, &metav1.CreateOptions{})
	require.NoError(t, err)
	require.NotNil(t, out)
	return recorded
}

func hasBuiltinGrant(cmds []accesscontrol.SetResourcePermissionCommand, role org.RoleType, permission string) bool {
	for _, cmd := range cmds {
		if cmd.BuiltinRole == string(role) && cmd.Permission == permission {
			return true
		}
	}
	return false
}

func applyAppPlatformRootGrants(t *testing.T, id authlib.AuthInfo, uid string, alreadyExists bool) []basicRoleGrant {
	t.Helper()

	store := &permissionRecord{exists: map[string]*unstructured.Unstructured{}}
	if alreadyExists {
		name := folderPermissionObjectName(uid)
		store.exists[name] = &unstructured.Unstructured{Object: map[string]any{
			"metadata": map[string]any{"name": name, "namespace": "org-2"},
		}}
	}
	var iface dynamic.NamespaceableResourceInterface = store
	builder := &FolderAPIBuilder{resourcePermissionsSvc: &iface}

	folderObj := &folders.Folder{Spec: folders.FolderSpec{Title: uid}}
	folderObj.Name = uid
	folderObj.Namespace = "org-2"
	meta, err := utils.MetaAccessor(folderObj)
	require.NoError(t, err)

	err = builder.setDefaultFolderPermissions(context.Background(), nil, id, meta)
	require.NoError(t, err)

	if alreadyExists {
		require.NotNil(t, store.updated, "existing k6 permission object must be updated rather than left unread")
		return basicRoleGrants(t, store.updated)
	}
	if store.created == nil {
		return nil
	}
	return basicRoleGrants(t, store.created)
}

// permissionRecord is the resource-permission API the folder setter writes to.
// It keeps the object the setter built, including the permission list.
type permissionRecord struct {
	exists  map[string]*unstructured.Unstructured
	created *unstructured.Unstructured
	updated *unstructured.Unstructured
}

func (p *permissionRecord) Namespace(string) dynamic.ResourceInterface { return p }

func (p *permissionRecord) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	p.created = obj
	return obj, nil
}

func (p *permissionRecord) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	p.updated = obj
	return obj, nil
}

func (p *permissionRecord) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	obj, ok := p.exists[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: iamv0alpha1.GROUP, Resource: "resourcepermissions"}, name)
	}
	return obj, nil
}

func (p *permissionRecord) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (p *permissionRecord) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return nil
}
func (p *permissionRecord) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return nil
}
func (p *permissionRecord) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}
func (p *permissionRecord) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, nil
}
func (p *permissionRecord) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (p *permissionRecord) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, nil
}
func (p *permissionRecord) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, nil
}

func folderPermissionObjectName(uid string) string {
	gvr := folders.FolderResourceInfo.GroupVersionResource()
	return gvr.Group + "-" + gvr.Resource + "-" + uid
}

func basicRoleGrants(t *testing.T, obj *unstructured.Unstructured) []basicRoleGrant {
	t.Helper()
	spec, ok := obj.Object["spec"].(map[string]any)
	if !ok {
		return nil
	}
	// The setter stores permissions as []map[string]any, which unstructured's
	// nested-slice helper does not accept.
	raw, ok := spec["permissions"].([]map[string]any)
	if !ok {
		return nil
	}
	basicKind := string(iamv0alpha1.ResourcePermissionSpecPermissionKindBasicRole)
	grants := make([]basicRoleGrant, 0, len(raw))
	for _, perm := range raw {
		if perm["kind"] != basicKind {
			continue
		}
		role, _ := perm["name"].(string)
		verb, _ := perm["verb"].(string)
		grants = append(grants, basicRoleGrant{role: role, verb: verb})
	}
	return grants
}
