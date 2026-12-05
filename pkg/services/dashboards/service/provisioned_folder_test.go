package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/setting"
)

func TestClaimFolderForProvisioning(t *testing.T) {
	const orgID int64 = 1
	const creatorID int64 = 7

	defaultGrants := []accesscontrol.SetResourcePermissionCommand{
		{BuiltinRole: string(org.RoleEditor), Permission: dashboardaccess.PERMISSION_EDIT.String()},
		{BuiltinRole: string(org.RoleViewer), Permission: dashboardaccess.PERMISSION_VIEW.String()},
	}

	// The creator of a folder holds admin on it, so only folders:* counts as administering every folder.
	orgAdmin := []accesscontrol.Permission{{Action: folder.ActionFoldersPermissionsWrite, Scope: folder.ScopeFoldersAll}}
	folderCreator := []accesscontrol.Permission{{Action: folder.ActionFoldersPermissionsWrite, Scope: "folders:uid:own"}}

	newService := func(t *testing.T, folders *foldertest.FakeService, creatorPermissions []accesscontrol.Permission) (*DashboardServiceImpl, *acmock.MockPermissionsService) {
		t.Helper()
		f := ini.Empty()
		f.Section("rbac").Key("resources_with_managed_permissions_on_creation").SetValue("folder")
		cfg, err := setting.NewCfgFromINIFile(f)
		require.NoError(t, err)

		perms := acmock.NewMockedPermissionsService()
		t.Cleanup(func() { perms.AssertExpectations(t) })

		return &DashboardServiceImpl{
			cfg:               cfg,
			log:               log.NewNopLogger(),
			folderService:     folders,
			folderPermissions: perms,
			acService:         &actest.FakeService{ExpectedFilteredUserPermissions: creatorPermissions},
		}, perms
	}

	expectReset := func(perms *acmock.MockPermissionsService, uid string, root bool) {
		perms.On("GetPermissions", mock.Anything, mock.Anything, uid).
			Return([]accesscontrol.ResourcePermission{{UserID: creatorID, IsManaged: true}}, nil).Once()
		perms.On("DeleteResourcePermissions", mock.Anything, orgID, uid).Return(nil).Once()
		if root {
			perms.On("SetPermissions", mock.Anything, orgID, uid, defaultGrants).
				Return([]accesscontrol.ResourcePermission{}, nil).Once()
		}
	}

	t.Run("folder created by Grafana is used as is", func(t *testing.T) {
		svc, _ := newService(t, foldertest.NewFakeService(), folderCreator)
		f := &folder.Folder{OrgID: orgID, UID: "prov", Title: "Alerts", CreatedByIdentity: "access-policy:service"}

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, true, "")
		require.NoError(t, err)
		require.Equal(t, "prov", got.UID)
	})

	t.Run("folder created by an org admin is used as is", func(t *testing.T) {
		svc, _ := newService(t, foldertest.NewFakeService(), orgAdmin)
		f := &folder.Folder{OrgID: orgID, UID: "admin", Title: "Alerts", CreatedByIdentity: "user:abc", CreatedBy: creatorID}

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, true, "")
		require.NoError(t, err)
		require.Equal(t, "admin", got.UID)
	})

	t.Run("root folder created by an editor is reset to the provisioner defaults", func(t *testing.T) {
		svc, perms := newService(t, foldertest.NewFakeService(), folderCreator)
		f := &folder.Folder{OrgID: orgID, UID: "editor", Title: "Alerts", CreatedByIdentity: "user:abc", CreatedBy: creatorID}
		expectReset(perms, "editor", true)

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, true, "")
		require.NoError(t, err)
		require.Equal(t, "editor", got.UID)
	})

	t.Run("nested folder created by an editor loses its explicit grants", func(t *testing.T) {
		svc, perms := newService(t, foldertest.NewFakeService(), folderCreator)
		f := &folder.Folder{OrgID: orgID, UID: "child", ParentUID: "parent", Title: "Child", CreatedByIdentity: "user:abc", CreatedBy: creatorID}
		expectReset(perms, "child", false)

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, true, "")
		require.NoError(t, err)
		require.Equal(t, "child", got.UID)
	})

	t.Run("unresolved service account creator is not trusted", func(t *testing.T) {
		svc, perms := newService(t, foldertest.NewFakeService(), orgAdmin)
		f := &folder.Folder{OrgID: orgID, UID: "sa", Title: "Alerts", CreatedByIdentity: "service-account:xyz"}
		expectReset(perms, "sa", true)

		_, err := svc.ClaimFolderForProvisioning(context.Background(), f, true, "")
		require.NoError(t, err)
	})

	t.Run("title match prefers a trusted folder with the same title", func(t *testing.T) {
		folders := foldertest.NewFakeService()
		trusted := &folder.Folder{OrgID: orgID, UID: "prov", Title: "Alerts", CreatedByIdentity: "access-policy:service"}
		folders.AddFolder(trusted)
		folders.ExpectedHitList = model.HitList{
			{UID: "0decoy", Title: "Alerts"},
			{UID: "nested", Title: "Alerts", FolderUID: "other"},
			{UID: "prov", Title: "alerts"},
		}
		svc, _ := newService(t, folders, folderCreator)
		decoy := &folder.Folder{OrgID: orgID, UID: "0decoy", Title: "Alerts", CreatedByIdentity: "user:abc", CreatedBy: creatorID}

		got, err := svc.ClaimFolderForProvisioning(context.Background(), decoy, true, "")
		require.NoError(t, err)
		require.Equal(t, "prov", got.UID)
	})

	t.Run("folder found by UID is not swapped for another with the same title", func(t *testing.T) {
		folders := foldertest.NewFakeService()
		folders.AddFolder(&folder.Folder{OrgID: orgID, UID: "prov", Title: "Alerts", CreatedByIdentity: "access-policy:service"})
		folders.ExpectedHitList = model.HitList{{UID: "prov", Title: "Alerts"}}
		svc, perms := newService(t, folders, folderCreator)
		f := &folder.Folder{OrgID: orgID, UID: "explicit", Title: "Alerts", CreatedByIdentity: "user:abc", CreatedBy: creatorID}
		expectReset(perms, "explicit", true)

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, false, "")
		require.NoError(t, err)
		require.Equal(t, "explicit", got.UID)
	})

	t.Run("ancestors of a folder found by UID are claimed", func(t *testing.T) {
		folders := foldertest.NewFakeService()
		folders.AddFolder(&folder.Folder{OrgID: orgID, UID: "editor-root", Title: "Root", CreatedByIdentity: "user:abc", CreatedBy: creatorID})
		svc, perms := newService(t, folders, folderCreator)
		f := &folder.Folder{OrgID: orgID, UID: "explicit", ParentUID: "editor-root", Title: "Child", CreatedByIdentity: "access-policy:service"}
		expectReset(perms, "editor-root", true)

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, false, "")
		require.NoError(t, err)
		require.Equal(t, "explicit", got.UID)
	})

	t.Run("unmanaged folder is marked as managed by the file provisioner", func(t *testing.T) {
		folders := foldertest.NewFakeService()
		folders.ExpectedFolder = &folder.Folder{OrgID: orgID, UID: "prov", ManagedBy: utils.ManagerKindClassicFP} //nolint:staticcheck
		svc, _ := newService(t, folders, folderCreator)
		f := &folder.Folder{OrgID: orgID, UID: "prov", Title: "Alerts", CreatedByIdentity: "access-policy:service"}

		got, err := svc.ClaimFolderForProvisioning(context.Background(), f, true, "reader")
		require.NoError(t, err)
		require.Equal(t, utils.ManagerKindClassicFP, got.ManagedBy) //nolint:staticcheck
	})
}
