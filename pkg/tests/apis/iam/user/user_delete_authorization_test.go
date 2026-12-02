package user

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationOrgAdminUserDelete is the spec for Kubernetes user deletion.
//
// An organization administrator holds org.users:remove, and the user API maps
// DELETE to that action. The delete must therefore remove only the caller's
// organization membership. It must leave the user row, external sign-in links,
// and every other organization membership in place, and it must refuse a
// Grafana server administrator and the last organization administrator without
// changing any of those rows.
//
// These assertions fail while DELETE removes the account.
func TestIntegrationOrgAdminUserDelete(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction:      false,
		DisableAnonymous:       true,
		RBACSingleOrganization: true,
		APIServerStorageType:   "unified",
		UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
			"users.iam.grafana.app": {
				DualWriterMode: rest.Mode0,
			},
		},
		EnableFeatureToggles: []string{
			featuremgmt.FlagGrafanaAPIServerWithExperimentalAPIs,
			featuremgmt.FlagKubernetesUsersApi,
		},
	})
	t.Cleanup(func() {
		helper.Shutdown()
	})

	org1Admin := promoteToOrgAdmin(t, helper, "org-admin-only", apis.Org1)
	require.False(t, org1Admin.Identity.GetIsGrafanaAdmin(), "caller must be an organization administrator, not a server administrator")

	t.Run("editor delete is refused and changes nothing", func(t *testing.T) {
		target := helper.CreateUser("delete-target-editor-denied", apis.Org1, org.RoleViewer, nil)
		targetID := mustInternalID(t, target)
		authID := insertSignInLink(t, helper, targetID, "editor-denied")
		before := snapshotUser(t, helper, targetID)

		err := deleteUser(t, helper, helper.Org1.Editor, helper.Org1.OrgID, target.Identity.GetRawIdentifier())
		require.Error(t, err)
		require.Equal(t, before, snapshotUser(t, helper, targetID))
		require.Equal(t, int64(1), countSignInLinks(t, helper, authID))
	})

	t.Run("user outside the organization is not deleted", func(t *testing.T) {
		// The user is a member of OrgB only. Authorizing a delete in Org1 must
		// not remove that account or its OrgB membership.
		outsider := helper.CreateUser("delete-target-other-org", apis.Org2, org.RoleViewer, nil)
		outsiderID := mustInternalID(t, outsider)
		authID := insertSignInLink(t, helper, outsiderID, "other-org")
		before := snapshotUser(t, helper, outsiderID)
		require.NotContains(t, before.memberships, helper.Org1.OrgID)

		err := deleteUser(t, helper, org1Admin, helper.Org1.OrgID, outsider.Identity.GetRawIdentifier())
		require.Error(t, err)
		require.Equal(t, before, snapshotUser(t, helper, outsiderID))
		require.Equal(t, int64(1), countSignInLinks(t, helper, authID))
	})

	t.Run("delete removes only the caller organization", func(t *testing.T) {
		target := helper.CreateUser("delete-target-multi-org", apis.Org1, org.RoleEditor, nil)
		helper.AddUserToOrg(target, apis.Org2, org.RoleViewer)
		targetID := mustInternalID(t, target)
		authID := insertSignInLink(t, helper, targetID, "multi-org")

		bystander := helper.CreateUser("delete-bystander-multi-org", apis.Org1, org.RoleViewer, nil)
		helper.AddUserToOrg(bystander, apis.Org2, org.RoleEditor)
		bystanderID := mustInternalID(t, bystander)
		bystanderAuth := insertSignInLink(t, helper, bystanderID, "bystander")
		bystanderBefore := snapshotUser(t, helper, bystanderID)
		callerBefore := snapshotUser(t, helper, mustInternalID(t, org1Admin))

		err := deleteUser(t, helper, org1Admin, helper.Org1.OrgID, target.Identity.GetRawIdentifier())
		require.NoError(t, err)

		after := snapshotUser(t, helper, targetID)
		require.Equal(t, int64(1), countSignInLinks(t, helper, authID), "external sign-in link must be kept")
		require.True(t, after.exists, "user row must be kept")
		require.False(t, after.isAdmin)
		require.Equal(t, target.Identity.GetRawIdentifier(), after.uid)
		require.NotContains(t, after.memberships, helper.Org1.OrgID, "caller organization membership is the only row the delete may remove")
		require.Equal(t, string(org.RoleViewer), after.memberships[helper.OrgB.OrgID], "membership in another organization must be kept")

		require.Equal(t, bystanderBefore, snapshotUser(t, helper, bystanderID), "a user who was not named in the request must be unchanged")
		require.Equal(t, int64(1), countSignInLinks(t, helper, bystanderAuth))
		require.Equal(t, callerBefore, snapshotUser(t, helper, mustInternalID(t, org1Admin)), "the caller account must be unchanged")
	})

	t.Run("delete keeps a user who belongs only to the caller organization", func(t *testing.T) {
		target := helper.CreateUser("delete-target-single-org", apis.Org1, org.RoleViewer, nil)
		targetID := mustInternalID(t, target)
		authID := insertSignInLink(t, helper, targetID, "single-org")

		err := deleteUser(t, helper, org1Admin, helper.Org1.OrgID, target.Identity.GetRawIdentifier())
		require.NoError(t, err)

		after := snapshotUser(t, helper, targetID)
		require.Equal(t, int64(1), countSignInLinks(t, helper, authID), "external sign-in link must be kept")
		require.True(t, after.exists, "user row must be kept")
		require.False(t, after.isAdmin)
		require.Equal(t, target.Identity.GetRawIdentifier(), after.uid)
		require.NotContains(t, after.memberships, helper.Org1.OrgID)
		require.Empty(t, after.memberships)
	})

	t.Run("refuses removal of the last organization administrator", func(t *testing.T) {
		orgAdmin := helper.OrgB.Admin
		orgAdminID := mustInternalID(t, orgAdmin)
		require.False(t, orgAdmin.Identity.GetIsGrafanaAdmin())
		demoteOtherOrgAdmins(t, helper, helper.OrgB.OrgID, orgAdminID)
		require.Equal(t, 1, countOrgAdmins(t, helper, helper.OrgB.OrgID))

		authID := insertSignInLink(t, helper, orgAdminID, "last-admin")
		before := snapshotUser(t, helper, orgAdminID)
		require.Equal(t, string(identity.RoleAdmin), before.memberships[helper.OrgB.OrgID])

		err := deleteUser(t, helper, orgAdmin, helper.OrgB.OrgID, orgAdmin.Identity.GetRawIdentifier())
		after := snapshotUser(t, helper, orgAdminID)
		require.Equal(t, before, after, "refusing the last organization administrator must not delete the account (delete error: %v)", err)
		require.Error(t, err)
		require.Equal(t, int64(1), countSignInLinks(t, helper, authID))
		require.Equal(t, 1, countOrgAdmins(t, helper, helper.OrgB.OrgID))
	})

	t.Run("refuses deletion of a grafana server administrator", func(t *testing.T) {
		serverAdmin := helper.Org1.Admin
		serverAdminID := mustInternalID(t, serverAdmin)
		require.True(t, serverAdmin.Identity.GetIsGrafanaAdmin())

		authID := insertSignInLink(t, helper, serverAdminID, "server-admin")
		before := snapshotUser(t, helper, serverAdminID)
		require.True(t, before.isAdmin)
		require.Contains(t, before.memberships, helper.Org1.OrgID)

		callerBefore := snapshotUser(t, helper, mustInternalID(t, org1Admin))

		err := deleteUser(t, helper, org1Admin, helper.Org1.OrgID, serverAdmin.Identity.GetRawIdentifier())
		after := snapshotUser(t, helper, serverAdminID)
		require.Equal(t, before, after, "refusing a server administrator must not delete the account or its memberships (delete error: %v)", err)
		require.Error(t, err)
		require.Equal(t, int64(1), countSignInLinks(t, helper, authID))
		require.Equal(t, callerBefore, snapshotUser(t, helper, mustInternalID(t, org1Admin)))
	})
}

func promoteToOrgAdmin(t *testing.T, helper *apis.K8sTestHelper, name, orgName string) apis.User {
	t.Helper()
	// Org1 administrators created through the helper are also server administrators.
	// Create an ordinary member and grant only the organization role.
	created := helper.CreateUser(name, orgName, org.RoleEditor, nil)
	setOrgRole(t, helper, created.Identity.GetOrgID(), mustInternalID(t, created), string(identity.RoleAdmin))
	return created
}

func deleteUser(t *testing.T, helper *apis.K8sTestHelper, caller apis.User, orgID int64, name string) error {
	t.Helper()
	client := helper.GetResourceClient(apis.ResourceClientArgs{
		User:      caller,
		Namespace: helper.Namespacer(orgID),
		GVR:       gvrUsers,
	})
	return client.Resource.Delete(context.Background(), name, metav1.DeleteOptions{})
}

func mustInternalID(t *testing.T, u apis.User) int64 {
	t.Helper()
	id, err := u.Identity.GetInternalID()
	require.NoError(t, err)
	return id
}

func setOrgRole(t *testing.T, helper *apis.K8sTestHelper, orgID, userID int64, role string) {
	t.Helper()
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		res, err := sess.Exec("UPDATE org_user SET role = ? WHERE org_id = ? AND user_id = ?", role, orgID, userID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("updated %d org_user rows for user %d in org %d", n, userID, orgID)
		}
		return nil
	})
	require.NoError(t, err)
}

func demoteOtherOrgAdmins(t *testing.T, helper *apis.K8sTestHelper, orgID, keepUserID int64) {
	t.Helper()
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.Exec(
			"UPDATE org_user SET role = ? WHERE org_id = ? AND user_id <> ? AND role = ?",
			string(identity.RoleViewer), orgID, keepUserID, string(identity.RoleAdmin),
		)
		return err
	})
	require.NoError(t, err)
}

func countOrgAdmins(t *testing.T, helper *apis.K8sTestHelper, orgID int64) int {
	t.Helper()
	var count int64
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		n, err := sess.Table("org_user").Where("org_id = ? AND role = ?", orgID, string(identity.RoleAdmin)).Count()
		count = n
		return err
	})
	require.NoError(t, err)
	return int(count)
}

func insertSignInLink(t *testing.T, helper *apis.K8sTestHelper, userID int64, label string) string {
	t.Helper()
	authID := "signin-link-" + label
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.Exec(
			"INSERT INTO user_auth (user_id, auth_module, auth_id, created) VALUES (?, ?, ?, ?)",
			userID, "generic_oauth", authID, time.Now().UTC(),
		)
		return err
	})
	require.NoError(t, err)
	return authID
}

func countSignInLinks(t *testing.T, helper *apis.K8sTestHelper, authID string) int64 {
	t.Helper()
	var count int64
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		n, err := sess.Table("user_auth").Where("auth_id = ?", authID).Count()
		count = n
		return err
	})
	require.NoError(t, err)
	return count
}

type storedUser struct {
	exists      bool
	uid         string
	isAdmin     bool
	memberships map[int64]string
}

func snapshotUser(t *testing.T, helper *apis.K8sTestHelper, userID int64) storedUser {
	t.Helper()
	var snap storedUser
	snap.memberships = map[int64]string{}
	err := helper.GetEnv().SQLStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		row := struct {
			UID     string `xorm:"uid"`
			IsAdmin bool   `xorm:"is_admin"`
		}{}
		has, err := sess.Table("user").Where("id = ?", userID).Cols("uid", "is_admin").Get(&row)
		if err != nil {
			return err
		}
		snap.exists = has
		snap.uid = row.UID
		snap.isAdmin = row.IsAdmin
		if !has {
			return nil
		}
		memberships := []struct {
			OrgID int64  `xorm:"org_id"`
			Role  string `xorm:"role"`
		}{}
		if err := sess.Table("org_user").Where("user_id = ?", userID).Cols("org_id", "role").Find(&memberships); err != nil {
			return err
		}
		for _, membership := range memberships {
			snap.memberships[membership.OrgID] = membership.Role
		}
		return nil
	})
	require.NoError(t, err)
	return snap
}
