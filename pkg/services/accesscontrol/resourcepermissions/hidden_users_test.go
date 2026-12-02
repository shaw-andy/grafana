package resourcepermissions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientrest "k8s.io/client-go/rest"

	dashboardv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/api/dtos"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/serviceaccounts"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

const (
	hiddenUserLogin  = "hidden-user"
	visibleUserLogin = "visible-user"
	hiddenSALogin    = "hidden-service-account"
	hiddenUserEmail  = "hidden-user@example.com"
	visibleUserEmail = "visible-user@example.com"

	// otherResourceID is a second resource. Its assignee must not appear in the
	// list for resourceID, so a response for the wrong object fails the test.
	resourceID      = "42"
	otherResourceID = "99"
)

// TestIntegrationResourcePermissionsOmitHiddenUsers is the spec for the
// resource-permission lists. hidden_users names accounts that an organization
// administrator must not see. Grafana server administrators, and the hidden
// account itself, still receive that account's entry. These assertions fail
// while the lists copy every assignee into the response.
func TestIntegrationResourcePermissionsOmitHiddenUsers(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	resources := []Options{
		{
			Resource:          "dashboards",
			ResourceAttribute: "id",
			APIGroup:          dashboardv1.APIGroup,
			Assignments:       Assignments{Users: true, Teams: true, BuiltInRoles: true, ServiceAccounts: true},
			PermissionsToActions: map[string][]string{
				"View": {"dashboards:read"},
				"Edit": {"dashboards:read", "dashboards:write"},
			},
		},
		{
			Resource:          "folders",
			ResourceAttribute: "uid",
			Assignments:       Assignments{Users: true, Teams: true, BuiltInRoles: true, ServiceAccounts: true},
			PermissionsToActions: map[string][]string{
				"View": {"folders:read"},
				"Edit": {"folders:read", "folders:write"},
			},
		},
		{
			Resource:          "teams",
			ResourceAttribute: "id",
			Assignments:       Assignments{Users: true},
			PermissionsToActions: map[string][]string{
				"Member": {"teams:read"},
				"Admin":  {"teams:read", "teams:write"},
			},
		},
		{
			Resource:          "serviceaccounts",
			ResourceAttribute: "id",
			APIGroup:          "iam.grafana.app",
			Assignments:       Assignments{Users: true, Teams: true, ServiceAccounts: true},
			PermissionsToActions: map[string][]string{
				"Edit":  {serviceaccounts.ActionRead, serviceaccounts.ActionWrite},
				"Admin": {serviceaccounts.ActionRead, serviceaccounts.ActionWrite, serviceaccounts.ActionDelete},
			},
		},
		{
			Resource:          "receivers",
			ResourceAttribute: "uid",
			APIGroup:          accesscontrol.AlertingNotificationsApiGroup,
			Assignments:       Assignments{Users: true, Teams: true, BuiltInRoles: true, ServiceAccounts: true},
			PermissionsToActions: map[string][]string{
				"View": {"alert.notifications.receivers:read"},
				"Edit": {"alert.notifications.receivers:read", "alert.notifications.receivers:write"},
			},
		},
		{
			Resource:          accesscontrol.AlertingRoutesResource,
			ResourceAttribute: "uid",
			APIGroup:          accesscontrol.AlertingNotificationsApiGroup,
			K8sActionFormat:   true,
			Assignments:       Assignments{Users: true, Teams: true, BuiltInRoles: true, ServiceAccounts: true},
			PermissionsToActions: map[string][]string{
				"View": {accesscontrol.ActionAlertingManagedRoutesRead},
				"Edit": {accesscontrol.ActionAlertingManagedRoutesRead, accesscontrol.ActionAlertingManagedRoutesWrite},
			},
		},
	}

	for _, options := range resources {
		t.Run(options.Resource, func(t *testing.T) {
			testLegacyList(t, options, false)
		})
	}

	t.Run("dashboards enforcement enabled", func(t *testing.T) {
		testLegacyList(t, resources[0], true)
	})

	t.Run("kubernetes adapter", func(t *testing.T) {
		testKubernetesAdapterList(t)
	})

	t.Run("kubernetes adapter provisioned permissions", func(t *testing.T) {
		testKubernetesProvisionedList(t)
	})

	t.Run("kubernetes team members", func(t *testing.T) {
		testKubernetesTeamMemberList(t)
	})
}

func testLegacyList(t *testing.T, options Options, enforcement bool) {
	t.Helper()

	service, userSvc, _, cfg := setupTestEnvironmentWithCfg(t, options, featuremgmt.WithFeatures())
	setLicensingEnforcement(service, enforcement)
	hideAccounts(cfg)

	level := permissionLevel(options)
	hidden, visible := seedHiddenAndVisibleUsers(t, userSvc)
	hiddenSA := seedHiddenServiceAccount(t, userSvc)
	assignUser(t, service, hidden.ID, resourceID, level)
	assignUser(t, service, visible.ID, resourceID, level)
	assignUser(t, service, hiddenSA.ID, resourceID, level)
	// A permission on a different resource must not leak into this list.
	other, err := userSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: "other-resource-user",
		Email: "other-resource-user@example.com",
		OrgID: 1,
	})
	require.NoError(t, err)
	assignUser(t, service, other.ID, otherResourceID, level)

	hiddenAvatar := dtos.GetGravatarUrl(cfg, hiddenUserEmail)
	visibleAvatar := dtos.GetGravatarUrl(cfg, visibleUserEmail)
	// CreateServiceAccount stores the login in the email column, and the legacy
	// list hashes that column.
	saAvatar := dtos.GetGravatarUrl(cfg, hiddenSALogin)
	require.NotEmpty(t, hiddenAvatar)
	require.NotEqual(t, hiddenAvatar, visibleAvatar)

	t.Run("organization admin", func(t *testing.T) {
		perms := getPermissionsFor(t, service, options, resourceID, orgAdminCaller(options))
		requireAssignment(t, perms, visible.ID, visibleUserLogin, visibleAvatar)
		requireNoAssignment(t, perms, hidden.ID, hiddenUserLogin, hiddenAvatar)
		requireNoAssignment(t, perms, hiddenSA.ID, hiddenSALogin, saAvatar)
		requireNoAssignment(t, perms, other.ID, other.Login, dtos.GetGravatarUrl(cfg, other.Email))
	})

	t.Run("grafana server admin still sees hidden accounts", func(t *testing.T) {
		perms := getPermissionsFor(t, service, options, resourceID, grafanaAdminCaller(options))
		requireAssignment(t, perms, hidden.ID, hiddenUserLogin, hiddenAvatar)
		requireAssignment(t, perms, hiddenSA.ID, hiddenSALogin, saAvatar)
		requireAssignment(t, perms, visible.ID, visibleUserLogin, visibleAvatar)
	})

	t.Run("hidden user still sees their own entry", func(t *testing.T) {
		caller := orgAdminCaller(options)
		caller.UserID = hidden.ID
		caller.UserUID = hidden.UID
		caller.Login = hidden.Login
		caller.Email = hidden.Email
		perms := getPermissionsFor(t, service, options, resourceID, caller)
		requireAssignment(t, perms, hidden.ID, hiddenUserLogin, hiddenAvatar)
		requireAssignment(t, perms, visible.ID, visibleUserLogin, visibleAvatar)
		requireNoAssignment(t, perms, hiddenSA.ID, hiddenSALogin, saAvatar)
	})

	t.Run("missing reader permission", func(t *testing.T) {
		server := setupTestServer(t, &user.SignedInUser{OrgID: 1, OrgRole: org.RoleEditor, Login: "editor"}, service)
		_, recorder := getPermission(t, server, options.Resource, resourceID)
		require.Equal(t, http.StatusForbidden, recorder.Code, recorder.Body.String())
	})
}

func testKubernetesAdapterList(t *testing.T) {
	t.Helper()

	setOpenFeatureFlags(t, map[string]bool{
		featuremgmt.FlagKubernetesAuthZResourcePermissionsRedirect: true,
		featuremgmt.FlagKubernetesAuthzResourcePermissionApis:      true,
	})

	options := testOptions
	k8sServer := newResourcePermissionAPIServer(t)
	options.RestConfigProvider = &mockDirectRestConfigProvider{restConfig: &clientrest.Config{Host: k8sServer.URL}}

	service, userSvc, _, cfg := setupTestEnvironmentWithCfg(t, options, featuremgmt.WithFeatures())
	setLicensingEnforcement(service, false)
	cfg.UnifiedStorage = map[string]setting.UnifiedStorageConfig{
		iamv0.ResourcePermissionInfo.GroupResource().String(): {DualWriterMode: grafanarest.Mode5},
	}
	hideAccounts(cfg)

	hidden, visible := seedHiddenAndVisibleUsers(t, userSvc)
	hiddenSA := seedHiddenServiceAccount(t, userSvc)

	writer := orgAdminCaller(options)
	writer.Namespace = "default"
	writer.Permissions = orgAdminPermissionMap(options, accesscontrol.Permission{
		Action: options.GetAction("write"), Scope: options.GetScope("*"),
	})
	server := setupTestServer(t, writer, service)
	for _, id := range []int64{hidden.ID, visible.ID, hiddenSA.ID} {
		recorder := setPermission(t, server, options.Resource, "1", "View", "users", strconv.FormatInt(id, 10))
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	}

	hiddenAvatar := dtos.GetGravatarUrl(cfg, hiddenUserEmail)
	visibleAvatar := dtos.GetGravatarUrl(cfg, visibleUserEmail)

	admin := grafanaAdminCaller(options)
	admin.Namespace = "default"
	adminPerms := getPermissionsFor(t, service, options, "1", admin)
	requireAssignment(t, adminPerms, hidden.ID, hiddenUserLogin, hiddenAvatar)
	// The adapter builds a service-account avatar from an empty email. The login
	// is still taken from the account, and a server administrator keeps it.
	requireAssignment(t, adminPerms, hiddenSA.ID, hiddenSALogin, "")

	reader := orgAdminCaller(options)
	reader.Namespace = "default"
	perms := getPermissionsFor(t, service, options, "1", reader)
	requireAssignment(t, perms, visible.ID, visibleUserLogin, visibleAvatar)
	requireNoAssignment(t, perms, hidden.ID, hiddenUserLogin, hiddenAvatar)
	requireNoAssignment(t, perms, hiddenSA.ID, hiddenSALogin, "")
}

func testKubernetesProvisionedList(t *testing.T) {
	t.Helper()

	setOpenFeatureFlags(t, map[string]bool{
		featuremgmt.FlagKubernetesAuthZResourcePermissionsRedirect: true,
		featuremgmt.FlagKubernetesAuthzResourcePermissionApis:      true,
	})

	options := testOptions
	k8sServer := newResourcePermissionAPIServer(t)
	options.RestConfigProvider = &mockDirectRestConfigProvider{restConfig: &clientrest.Config{Host: k8sServer.URL}}

	service, userSvc, _, cfg := setupTestEnvironmentWithCfg(t, options, featuremgmt.WithFeatures())
	setLicensingEnforcement(service, false)
	cfg.UnifiedStorage = map[string]setting.UnifiedStorageConfig{
		iamv0.ResourcePermissionInfo.GroupResource().String(): {DualWriterMode: grafanarest.Mode5},
	}
	hideAccounts(cfg)

	hidden, visible := seedHiddenAndVisibleUsers(t, userSvc)
	assignUser(t, service, hidden.ID, "1", "View")
	assignUser(t, service, visible.ID, "1", "View")
	// Provisioned assignments are stored on roles whose names do not use the
	// managed prefix. Rename the roles the service just created so the adapter
	// reads them through getProvisionedPermissions.
	renameRole(t, service, accesscontrol.ManagedUserRoleName(hidden.ID), "provisioned:hidden-user")
	renameRole(t, service, accesscontrol.ManagedUserRoleName(visible.ID), "provisioned:visible-user")

	reader := orgAdminCaller(options)
	reader.Namespace = "default"
	perms := getPermissionsFor(t, service, options, "1", reader)
	requireAssignment(t, perms, visible.ID, visibleUserLogin, dtos.GetGravatarUrl(cfg, visibleUserEmail))
	requireNoAssignment(t, perms, hidden.ID, hiddenUserLogin, dtos.GetGravatarUrl(cfg, hiddenUserEmail))
}

func testKubernetesTeamMemberList(t *testing.T) {
	t.Helper()

	setOpenFeatureFlag(t, featuremgmt.FlagKubernetesTeamsRedirect, true)

	service, userSvc, teamSvc, cfg := setupTestEnvironmentWithCfg(t, testOptionsForTeams, featuremgmt.WithFeatures())
	setLicensingEnforcement(service, false)
	cfg.UnifiedStorage = map[string]setting.UnifiedStorageConfig{
		iamv0.TeamResourceInfo.GroupResource().String(): {DualWriterMode: grafanarest.Mode5},
	}
	hideAccounts(cfg)

	hidden, visible := seedHiddenAndVisibleUsers(t, userSvc)
	createdTeam, err := teamSvc.CreateTeam(context.Background(), &team.CreateTeamCommand{
		Name:  "hidden-member-team",
		Email: "team@example.com",
		OrgID: 1,
	})
	require.NoError(t, err)
	require.NotEmpty(t, createdTeam.UID)

	teamObj := iamv0.Team{
		TypeMeta: metav1.TypeMeta{
			APIVersion: iamv0.TeamResourceInfo.GroupVersion().String(),
			Kind:       iamv0.TeamResourceInfo.TypeMeta().Kind,
		},
		ObjectMeta: metav1.ObjectMeta{Name: createdTeam.UID, Namespace: "default"},
		Spec: iamv0.TeamSpec{Members: []iamv0.TeamTeamMember{
			{Kind: "User", Name: hidden.UID, Permission: iamv0.TeamTeamPermissionAdmin},
			{Kind: "User", Name: visible.UID, Permission: iamv0.TeamTeamPermissionMember},
		}},
	}
	payload, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&teamObj)
	require.NoError(t, err)
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	k8sServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(k8sServer.Close)
	// newApi copies the provider at construction. The team list reads that copy,
	// so the test server has to be installed on the handler after New returns.
	provider := &mockDirectRestConfigProvider{restConfig: &clientrest.Config{Host: k8sServer.URL}}
	service.options.RestConfigProvider = provider
	service.api.restConfigProvider = provider

	reader := orgAdminCaller(testOptionsForTeams)
	reader.Namespace = "default"
	teamResourceID := strconv.FormatInt(createdTeam.ID, 10)
	perms := getPermissionsFor(t, service, testOptionsForTeams, teamResourceID, reader)
	requireAssignment(t, perms, visible.ID, visibleUserLogin, dtos.GetGravatarUrl(cfg, visibleUserEmail))
	requireNoAssignment(t, perms, hidden.ID, hiddenUserLogin, dtos.GetGravatarUrl(cfg, hiddenUserEmail))

	admin := grafanaAdminCaller(testOptionsForTeams)
	admin.Namespace = "default"
	adminPerms := getPermissionsFor(t, service, testOptionsForTeams, teamResourceID, admin)
	requireAssignment(t, adminPerms, hidden.ID, hiddenUserLogin, dtos.GetGravatarUrl(cfg, hiddenUserEmail))
}

func setLicensingEnforcement(service *Service, enabled bool) {
	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", mock.Anything).Return(enabled).Maybe()
	service.license = license
}

func hideAccounts(cfg *setting.Cfg) {
	cfg.HiddenUsers = map[string]struct{}{
		hiddenUserLogin: {},
		hiddenSALogin:   {},
	}
}

func permissionLevel(options Options) string {
	switch options.Resource {
	case "teams":
		return "Member"
	case "serviceaccounts":
		return "Edit"
	default:
		return "View"
	}
}

func seedHiddenAndVisibleUsers(t *testing.T, userSvc user.Service) (*user.User, *user.User) {
	t.Helper()
	hidden, err := userSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: hiddenUserLogin,
		Email: hiddenUserEmail,
		OrgID: 1,
	})
	require.NoError(t, err)
	visible, err := userSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: visibleUserLogin,
		Email: visibleUserEmail,
		OrgID: 1,
	})
	require.NoError(t, err)
	require.NotEmpty(t, hidden.UID)
	require.NotEmpty(t, visible.UID)
	require.Equal(t, hiddenUserEmail, hidden.Email)
	return hidden, visible
}

func seedHiddenServiceAccount(t *testing.T, userSvc user.Service) *user.User {
	t.Helper()
	account, err := userSvc.CreateServiceAccount(context.Background(), &user.CreateUserCommand{
		Login: hiddenSALogin,
		OrgID: 1,
	})
	require.NoError(t, err)
	require.NotEmpty(t, account.UID)
	require.True(t, account.IsServiceAccount)
	return account
}

func assignUser(t *testing.T, service *Service, userID int64, resource, level string) {
	t.Helper()
	_, err := service.SetUserPermission(context.Background(), 1, accesscontrol.User{ID: userID}, resource, level)
	require.NoError(t, err)
}

func renameRole(t *testing.T, service *Service, oldName, newName string) {
	t.Helper()
	err := service.sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		res, err := sess.Exec("UPDATE role SET name = ? WHERE name = ?", newName, oldName)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("updated %d roles named %s", affected, oldName)
		}
		return nil
	})
	require.NoError(t, err)
}

func orgAdminCaller(options Options) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:         1000,
		OrgID:          1,
		OrgRole:        org.RoleAdmin,
		Login:          "org-admin",
		Email:          "org-admin@example.com",
		IsGrafanaAdmin: false,
		Permissions:    orgAdminPermissionMap(options),
	}
}

func grafanaAdminCaller(options Options) *user.SignedInUser {
	caller := orgAdminCaller(options)
	caller.UserID = 1001
	caller.Login = "server-admin"
	caller.Email = "server-admin@example.com"
	caller.IsGrafanaAdmin = true
	return caller
}

func orgAdminPermissionMap(options Options, extra ...accesscontrol.Permission) map[int64]map[string][]string {
	perms := []accesscontrol.Permission{
		{Action: options.GetAction("read"), Scope: options.GetScope("*")},
		{Action: accesscontrol.ActionOrgUsersRead, Scope: accesscontrol.ScopeUsersAll},
		{Action: serviceaccounts.ActionRead, Scope: serviceaccounts.ScopeAll},
	}
	perms = append(perms, extra...)
	return map[int64]map[string][]string{
		1: accesscontrol.GroupScopesByActionContext(context.Background(), perms),
	}
}

func getPermissionsFor(t *testing.T, service *Service, options Options, id string, caller *user.SignedInUser) []resourcePermissionDTO {
	t.Helper()
	server := setupTestServer(t, caller, service)
	perms, recorder := getPermission(t, server, options.Resource, id)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	return perms
}

func requireAssignment(t *testing.T, perms []resourcePermissionDTO, userID int64, login, avatar string) {
	t.Helper()
	for _, perm := range perms {
		if perm.UserID == userID || perm.UserLogin == login {
			require.Equal(t, userID, perm.UserID)
			require.Equal(t, login, perm.UserLogin)
			require.Equal(t, avatar, perm.UserAvatarUrl)
			return
		}
	}
	encoded, err := json.Marshal(perms)
	require.NoError(t, err)
	require.Failf(t, "missing assignment", "login %q id %d not in %s", login, userID, encoded)
}

func requireNoAssignment(t *testing.T, perms []resourcePermissionDTO, userID int64, login, avatar string) {
	t.Helper()
	for _, perm := range perms {
		require.NotEqual(t, userID, perm.UserID, "hidden user id %d was returned for %s", userID, login)
		require.NotEqual(t, login, perm.UserLogin)
		if avatar != "" {
			require.NotEqual(t, avatar, perm.UserAvatarUrl, "avatar derived from the hidden account email was returned for %s", login)
		}
	}
}
