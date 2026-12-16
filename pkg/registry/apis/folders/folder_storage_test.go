package folders

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/endpoints/request"

	claims "github.com/grafana/authlib/types"
	folders "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

func TestSetDefaultPermissionsWhenCreatingFolder(t *testing.T) {
	type testCase struct {
		description                   string
		expectedCallsToSetPermissions int
	}

	tcs := []testCase{
		{
			description:                   "folder creation succeeds, via legacy storage",
			expectedCallsToSetPermissions: 1,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.description, func(t *testing.T) {
			folderPermService := acmock.NewMockedPermissionsService()
			folderPermService.On("SetPermissions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return([]accesscontrol.ResourcePermission{}, nil)

			cfg := setting.NewCfg()
			f := ini.Empty()
			f.Section("rbac").Key("resources_with_managed_permissions_on_creation").SetValue("folder")
			tempCfg, err := setting.NewCfgFromINIFile(f)
			require.NoError(t, err)
			cfg.RBAC = tempCfg.RBAC
			store := grafanarest.NewMockStorage(t)
			store.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Return(&folders.Folder{}, nil).Maybe() // we don't really care

			fs := folderStorage{
				folderPermissionsSvc: folderPermService,
				store:                store,
				permissionsOnCreate:  cfg.RBAC.PermissionsOnCreation("folder"),
			}
			obj := &folders.Folder{}

			ctx := request.WithNamespace(context.Background(), "org-2")
			ctx = identity.WithRequester(ctx, &user.SignedInUser{
				UserID: 1,
			})

			out, err := fs.Create(ctx, obj, func(ctx context.Context,
				obj runtime.Object) error {
				return nil
			},
				&metav1.CreateOptions{})

			require.NoError(t, err)
			require.NotNil(t, out)

			folderPermService.AssertNumberOfCalls(t, "SetPermissions", tc.expectedCallsToSetPermissions)
		})
	}
}

func TestDefaultPermissionsOnK6RootFolder(t *testing.T) {
	createRoot := func(t *testing.T, uid string) []accesscontrol.SetResourcePermissionCommand {
		t.Helper()
		var recorded []accesscontrol.SetResourcePermissionCommand
		folderPermService := acmock.NewMockedPermissionsService()
		folderPermService.On("SetPermissions", mock.Anything, mock.Anything, uid, mock.Anything).
			Return([]accesscontrol.ResourcePermission{}, nil).
			Run(func(args mock.Arguments) {
				recorded = args.Get(3).([]accesscontrol.SetResourcePermissionCommand)
			})

		created := &folders.Folder{}
		created.Name = uid
		store := grafanarest.NewMockStorage(t)
		store.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(created, nil)

		fs := folderStorage{
			folderPermissionsSvc: folderPermService,
			store:                store,
			permissionsOnCreate:  true,
		}
		ctx := request.WithNamespace(context.Background(), "org-2")
		ctx = identity.WithRequester(ctx, &user.SignedInUser{UserID: 7, IsServiceAccount: true})

		_, err := fs.Create(ctx, &folders.Folder{}, func(context.Context, runtime.Object) error { return nil }, &metav1.CreateOptions{})
		require.NoError(t, err)
		folderPermService.AssertNumberOfCalls(t, "SetPermissions", 1)
		return recorded
	}

	t.Run("k6 root only grants the creator admin", func(t *testing.T) {
		require.Equal(t, []accesscontrol.SetResourcePermissionCommand{
			{UserID: 7, Permission: dashboardaccess.PERMISSION_ADMIN.String()},
		}, createRoot(t, accesscontrol.K6FolderUID))
	})

	t.Run("ordinary root still grants Editor and Viewer", func(t *testing.T) {
		require.Equal(t, []accesscontrol.SetResourcePermissionCommand{
			{UserID: 7, Permission: dashboardaccess.PERMISSION_ADMIN.String()},
			{BuiltinRole: string(org.RoleEditor), Permission: dashboardaccess.PERMISSION_EDIT.String()},
			{BuiltinRole: string(org.RoleViewer), Permission: dashboardaccess.PERMISSION_VIEW.String()},
		}, createRoot(t, "team-metrics"))
	})
}

func TestBuildDefaultFolderPermissionsOmitsBasicRolesOnK6Root(t *testing.T) {
	sa := &identity.StaticRequester{Type: claims.TypeServiceAccount, UserUID: "k6-sa"}
	saAdmin := map[string]any{"kind": "ServiceAccount", "name": "k6-sa", "verb": "admin"}

	require.Equal(t, []map[string]any{saAdmin}, buildDefaultFolderPermissions(sa, accesscontrol.K6FolderUID))
	require.Equal(t, append([]map[string]any{saAdmin}, defaultPermissions...), buildDefaultFolderPermissions(sa, "team-metrics"))

	anon := &identity.StaticRequester{Type: claims.TypeAnonymous}
	require.Empty(t, buildDefaultFolderPermissions(anon, accesscontrol.K6FolderUID))
	require.Equal(t, defaultPermissions, buildDefaultFolderPermissions(anon, "team-metrics"))
}
