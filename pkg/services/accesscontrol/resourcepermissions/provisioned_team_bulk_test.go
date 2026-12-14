package resourcepermissions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/database"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/preference/preftest"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/team/teamapi"
	"github.com/grafana/grafana/pkg/services/team/teamimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

const (
	provisionedDashboardUID  = "inherited-dashboard"
	provisionedFolderUID     = "inherited-folder"
	provisionedDatasourceUID = "inherited-datasource"
	openDashboardUID         = "open-dashboard"
	openFolderUID            = "open-folder"
	openDatasourceUID        = "open-datasource"
)

// TestIntegrationProvisionedTeamBulkUpdateBypassesMembershipGuard is the spec for
// provisioned-team membership. With SCIM group sync enabled, a team administrator
// who is not an organization administrator must not be able to add, change, or
// remove members of a provisioned team. The single-user permission route and the
// team member routes already refuse that caller. The bulk permission route must
// refuse as well, and must not grant or revoke the folder, dashboard, and data
// source access carried by the team. The same caller can still change membership
// of a team that is not provisioned.
func TestIntegrationProvisionedTeamBulkUpdateBypassesMembershipGuard(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := newProvisionedTeamHarness(t)

	t.Run("single-user permission route refuses to add a member", func(t *testing.T) {
		target := h.createUser(t, "single-user-target")
		recorder := h.postUserPermission(t, h.provisionedTeamID, target.ID, "Member")
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)
		h.requireRefused(t, recorder)
	})

	t.Run("team member routes refuse while SCIM group sync is enabled", func(t *testing.T) {
		target := h.createUser(t, "team-api-target")
		seeded := h.seedMember(t, h.provisionedTeamID, "team-api-seeded", team.PermissionTypeMember)

		h.requireRefused(t, h.postTeamMember(t, h.provisionedTeamID, target.ID))
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)

		h.requireRefused(t, h.putTeamMember(t, h.provisionedTeamID, seeded.ID, team.PermissionTypeAdmin))
		h.requireMembership(t, h.provisionedTeamID, seeded.ID, true, team.PermissionTypeMember)

		h.requireRefused(t, h.putTeamMemberships(t, h.provisionedTeamID, []string{target.Email}, []string{h.admin.Email}))
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireMembership(t, h.provisionedTeamID, seeded.ID, true, team.PermissionTypeMember)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)

		h.requireRefused(t, h.deleteTeamMember(t, h.provisionedTeamID, seeded.ID))
		h.requireMembership(t, h.provisionedTeamID, seeded.ID, true, team.PermissionTypeMember)
		h.requireInheritedAccess(t, seeded.ID, h.provisionedAccess)
	})

	t.Run("bulk update cannot add a member", func(t *testing.T) {
		target := h.createUser(t, "bulk-member")
		recorder := h.postBulk(t, h.provisionedTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: target.ID, Permission: "Member",
		})
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireRefused(t, recorder)
	})

	t.Run("bulk update cannot grant team admin", func(t *testing.T) {
		target := h.createUser(t, "bulk-admin")
		recorder := h.postBulk(t, h.provisionedTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: target.ID, Permission: "Admin",
		})
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)
		h.requireRefused(t, recorder)
		h.requireNoPermission(t, target.ID, accesscontrol.Permission{
			Action: accesscontrol.ActionTeamsPermissionsWrite,
			Scope:  teamScope(h.provisionedTeamID),
		})
	})

	t.Run("bulk update cannot change a member the identity provider assigned", func(t *testing.T) {
		seeded := h.seedMember(t, h.provisionedTeamID, "bulk-change", team.PermissionTypeMember)
		h.requireInheritedAccess(t, seeded.ID, h.provisionedAccess)

		recorder := h.postBulk(t, h.provisionedTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: seeded.ID, Permission: "Admin",
		})
		h.requireMembership(t, h.provisionedTeamID, seeded.ID, true, team.PermissionTypeMember)
		h.requireNoPermission(t, seeded.ID, accesscontrol.Permission{
			Action: accesscontrol.ActionTeamsPermissionsWrite,
			Scope:  teamScope(h.provisionedTeamID),
		})
		h.requireRefused(t, recorder)
	})

	t.Run("bulk update cannot remove a member the identity provider assigned", func(t *testing.T) {
		seeded := h.seedMember(t, h.provisionedTeamID, "bulk-remove", team.PermissionTypeMember)
		h.requireInheritedAccess(t, seeded.ID, h.provisionedAccess)

		recorder := h.postBulk(t, h.provisionedTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: seeded.ID, Permission: "",
		})
		h.requireMembership(t, h.provisionedTeamID, seeded.ID, true, team.PermissionTypeMember)
		h.requireInheritedAccess(t, seeded.ID, h.provisionedAccess)
		h.requireRefused(t, recorder)
	})

	t.Run("bulk update cannot mix an add and a removal", func(t *testing.T) {
		target := h.createUser(t, "bulk-batch-add")
		seeded := h.seedMember(t, h.provisionedTeamID, "bulk-batch-remove", team.PermissionTypeAdmin)

		recorder := h.postBulk(t, h.provisionedTeamID,
			accesscontrol.SetResourcePermissionCommand{UserID: target.ID, Permission: "Member"},
			accesscontrol.SetResourcePermissionCommand{UserID: seeded.ID, Permission: ""},
		)
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireMembership(t, h.provisionedTeamID, seeded.ID, true, team.PermissionTypeAdmin)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)
		h.requireInheritedAccess(t, seeded.ID, h.provisionedAccess)
		h.requireRefused(t, recorder)
	})

	t.Run("write permission on another team does not authorize this team", func(t *testing.T) {
		target := h.createUser(t, "wrong-team-target")
		h.caller.Permissions = teamAdminPermissions(h.openTeamID)
		t.Cleanup(func() {
			h.caller.Permissions = teamAdminPermissions(h.provisionedTeamID, h.openTeamID)
		})

		recorder := h.postBulk(t, h.provisionedTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: target.ID, Permission: "Member",
		})
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)
		h.requireRefused(t, recorder)
	})

	t.Run("bulk update can still add a member of a team that is not provisioned", func(t *testing.T) {
		target := h.createUser(t, "open-team-member")
		recorder := h.postBulk(t, h.openTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: target.ID, Permission: "Member",
		})
		require.GreaterOrEqual(t, recorder.Code, http.StatusOK, recorder.Body.String())
		require.Less(t, recorder.Code, http.StatusMultipleChoices, recorder.Body.String())
		h.requireMembership(t, h.openTeamID, target.ID, true, team.PermissionTypeMember)
		h.requireInheritedAccess(t, target.ID, h.openAccess)
	})

	t.Run("kubernetes membership redirect does not write before the provisioned team is refused", func(t *testing.T) {
		setOpenFeatureFlag(t, featuremgmt.FlagKubernetesTeamsRedirect, true)

		target := h.createUser(t, "k8s-bulk-member")
		var updateCalls int
		h.teamPermissions.dynamicClient = func(context.Context) (dynamic.Interface, error) {
			return &fakeDynamicClient{resourceInterface: &fakeResourceInterface{
				getFunc: func(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error) {
					return teamObjFor(t, h.provisionedTeamUID), nil
				},
				updateFunc: func(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
					updateCalls++
					return obj, nil
				},
			}}, nil
		}
		t.Cleanup(func() {
			h.teamPermissions.dynamicClient = h.teamPermissions.dynamicClientForContext
		})

		recorder := h.postBulk(t, h.provisionedTeamID, accesscontrol.SetResourcePermissionCommand{
			UserID: target.ID, Permission: "Member",
		})
		require.Zero(t, updateCalls, "provisioned team membership was written through the kubernetes redirect")
		h.requireMembership(t, h.provisionedTeamID, target.ID, false, 0)
		h.requireNoInheritedAccess(t, target.ID, h.provisionedAccess)
		h.requireRefused(t, recorder)
	})
}

type provisionedTeamHarness struct {
	server             *web.Mux
	userSvc            user.Service
	sql                db.DB
	acStore            *database.AccessControlStore
	teamPermissions    *Service
	dbHelper           *legacysql.LegacyDatabaseHelper
	caller             *user.SignedInUser
	admin              *user.User
	provisionedTeamID  int64
	provisionedTeamUID string
	openTeamID         int64
	provisionedAccess  []accesscontrol.Permission
	openAccess         []accesscontrol.Permission
}

func newProvisionedTeamHarness(t *testing.T) *provisionedTeamHarness {
	t.Helper()

	var dbHelper *legacysql.LegacyDatabaseHelper
	service, userSvc, teamSvc, cfg := setupTestEnvironmentWithCfg(t, teamPermissionOptions(&dbHelper), featuremgmt.WithFeatures())
	var err error
	dbHelper, err = legacysql.NewDatabaseProvider(service.sqlStore)(context.Background())
	require.NoError(t, err)

	// SCIM group sync is the setting that makes the team member API refuse
	// membership changes for a provisioned team. It is off unless configured.
	cfg.Raw.Section("auth.scim").Key("group_sync_enabled").SetValue("true")

	admin := createOrgUser(t, userSvc, "team-admin")
	provisioned, err := teamSvc.CreateTeam(context.Background(), &team.CreateTeamCommand{
		Name: "Provisioned", Email: "provisioned@example.com", OrgID: 1, IsProvisioned: true,
	})
	require.NoError(t, err)
	openTeam, err := teamSvc.CreateTeam(context.Background(), &team.CreateTeamCommand{
		Name: "Open", Email: "open@example.com", OrgID: 1,
	})
	require.NoError(t, err)

	h := &provisionedTeamHarness{
		userSvc:            userSvc,
		sql:                service.sqlStore,
		acStore:            database.ProvideService(service.sqlStore),
		teamPermissions:    service,
		dbHelper:           dbHelper,
		provisionedTeamID:  provisioned.ID,
		provisionedTeamUID: provisioned.UID,
		openTeamID:         openTeam.ID,
		admin:              admin,
	}
	require.NoError(t, h.insertMember(admin.ID, provisioned.ID, true, team.PermissionTypeAdmin))
	require.NoError(t, h.insertMember(admin.ID, openTeam.ID, false, team.PermissionTypeAdmin))

	h.provisionedAccess = grantTeamResourceAccess(t, service, provisioned.ID, provisionedDashboardUID, provisionedFolderUID, provisionedDatasourceUID)
	h.openAccess = grantTeamResourceAccess(t, service, openTeam.ID, openDashboardUID, openFolderUID, openDatasourceUID)

	h.caller = &user.SignedInUser{
		UserID:         admin.ID,
		OrgID:          1,
		OrgRole:        org.RoleViewer,
		IsGrafanaAdmin: false,
		Login:          admin.Login,
		Permissions:    teamAdminPermissions(provisioned.ID, openTeam.ID),
	}
	h.server = newPermissionServer(t, h.caller, service, teamSvc, userSvc, cfg)
	return h
}

// teamPermissionOptions matches ProvideTeamPermissions: user assignments run the
// team membership hook, and the resource validator only checks that the team
// exists. It does not treat a provisioned team as read-only.
func teamPermissionOptions(dbHelper **legacysql.LegacyDatabaseHelper) Options {
	return Options{
		Resource:          "teams",
		ResourceAttribute: "id",
		OnlyManaged:       true,
		Assignments:       Assignments{Users: true},
		PermissionsToActions: map[string][]string{
			"Member": {
				accesscontrol.ActionTeamsRead,
			},
			"Admin": {
				accesscontrol.ActionTeamsRead,
				accesscontrol.ActionTeamsDelete,
				accesscontrol.ActionTeamsWrite,
				accesscontrol.ActionTeamsPermissionsRead,
				accesscontrol.ActionTeamsPermissionsWrite,
			},
		},
		ReaderRoleName: "Permission reader",
		WriterRoleName: "Permission writer",
		RoleGroup:      "Teams",
		OnSetUser: func(session *db.Session, orgID int64, usr accesscontrol.User, resourceID, permission string) error {
			teamID, err := strconv.ParseInt(resourceID, 10, 64)
			if err != nil {
				return err
			}
			helper := *dbHelper
			switch permission {
			case "Member":
				return teamimpl.AddOrUpdateTeamMemberHook(helper, session, usr.ID, orgID, teamID, usr.IsExternal, team.PermissionTypeMember)
			case "Admin":
				return teamimpl.AddOrUpdateTeamMemberHook(helper, session, usr.ID, orgID, teamID, usr.IsExternal, team.PermissionTypeAdmin)
			case "":
				return teamimpl.RemoveTeamMemberHook(helper, session, &team.RemoveTeamMemberCommand{
					OrgID: orgID, UserID: usr.ID, TeamID: teamID,
				})
			default:
				return fmt.Errorf("invalid team permission type %s", permission)
			}
		},
	}
}

func newPermissionServer(t *testing.T, caller *user.SignedInUser, service *Service, teamSvc team.Service, userSvc user.Service, cfg *setting.Cfg) *web.Mux {
	t.Helper()

	features := featuremgmt.WithFeatures()
	teamRouter := routing.NewRouteRegister()
	teamapi.ProvideTeamAPI(
		teamRouter,
		teamSvc,
		actest.FakeService{},
		acimpl.ProvideAccessControl(features),
		service,
		userSvc,
		newTestLicense(),
		cfg,
		preftest.NewPreferenceServiceFake(),
		nil,
		dashboards.NewFakeDashboardService(t),
		features,
		nil,
		nil,
	)

	server := web.New()
	server.Use(contextProvider(&testContext{user: caller}))
	service.api.router.Register(server)
	teamRouter.Register(server)
	return server
}

func newTestLicense() *licensingtest.FakeLicensing {
	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", mock.Anything).Return(true).Maybe()
	return license
}

func grantTeamResourceAccess(t *testing.T, teamPermissions *Service, teamID int64, dashboardUID, folderUID, datasourceUID string) []accesscontrol.Permission {
	t.Helper()

	granted := []accesscontrol.Permission{
		{Action: dashboards.ActionDashboardsRead, Scope: accesscontrol.Scope("dashboards", "uid", dashboardUID)},
		{Action: folder.ActionFoldersRead, Scope: accesscontrol.Scope("folders", "uid", folderUID)},
		{Action: datasources.ActionRead, Scope: accesscontrol.Scope("datasources", "uid", datasourceUID)},
		{Action: datasources.ActionQuery, Scope: accesscontrol.Scope("datasources", "uid", datasourceUID)},
	}
	services := []*Service{
		newResourcePermissionService(t, teamPermissions, "dashboards", map[string][]string{
			"View": {dashboards.ActionDashboardsRead},
		}),
		newResourcePermissionService(t, teamPermissions, "folders", map[string][]string{
			"View": {folder.ActionFoldersRead},
		}),
		newResourcePermissionService(t, teamPermissions, "datasources", map[string][]string{
			"Query": {datasources.ActionRead, datasources.ActionQuery},
		}),
	}
	resourceIDs := []string{dashboardUID, folderUID, datasourceUID}
	permissions := []string{"View", "View", "Query"}
	for i, svc := range services {
		_, err := svc.SetTeamPermission(context.Background(), 1, teamID, resourceIDs[i], permissions[i])
		require.NoError(t, err)
	}
	return granted
}

func newResourcePermissionService(t *testing.T, teamPermissions *Service, resource string, permissions map[string][]string) *Service {
	t.Helper()

	features := featuremgmt.WithFeatures()
	svc, err := New(
		teamPermissions.cfg,
		Options{
			Resource:             resource,
			ResourceAttribute:    "uid",
			Assignments:          Assignments{Users: true, Teams: true, BuiltInRoles: true},
			PermissionsToActions: permissions,
		},
		features,
		routing.NewRouteRegister(),
		newTestLicense(),
		acimpl.ProvideAccessControl(features),
		&actest.FakeService{},
		teamPermissions.sqlStore,
		teamPermissions.teamService,
		teamPermissions.userService,
		teamPermissions.serviceAccountRetriever,
		NewActionSetService(),
	)
	require.NoError(t, err)
	return svc
}

func teamAdminPermissions(teamIDs ...int64) map[int64]map[string][]string {
	// A team Admin grant is these actions scoped to that team, not an organization
	// administrator grant. See TeamAdminActions.
	actions := []string{
		accesscontrol.ActionTeamsRead,
		accesscontrol.ActionTeamsWrite,
		accesscontrol.ActionTeamsDelete,
		accesscontrol.ActionTeamsPermissionsRead,
		accesscontrol.ActionTeamsPermissionsWrite,
	}
	permissions := make([]accesscontrol.Permission, 0, len(actions)*len(teamIDs))
	for _, teamID := range teamIDs {
		scope := teamScope(teamID)
		for _, action := range actions {
			permissions = append(permissions, accesscontrol.Permission{Action: action, Scope: scope})
		}
	}
	return map[int64]map[string][]string{
		1: accesscontrol.GroupScopesByActionContext(context.Background(), permissions),
	}
}

func teamScope(teamID int64) string {
	return accesscontrol.Scope("teams", "id", strconv.FormatInt(teamID, 10))
}

func createOrgUser(t *testing.T, userSvc user.Service, login string) *user.User {
	t.Helper()
	created, err := userSvc.Create(context.Background(), &user.CreateUserCommand{
		Login:          login,
		Email:          login + "@example.com",
		OrgID:          1,
		DefaultOrgRole: string(org.RoleViewer),
	})
	require.NoError(t, err)
	return created
}

func (h *provisionedTeamHarness) createUser(t *testing.T, login string) *user.User {
	t.Helper()
	return createOrgUser(t, h.userSvc, login)
}

func (h *provisionedTeamHarness) seedMember(t *testing.T, teamID int64, login string, permission team.PermissionType) *user.User {
	t.Helper()
	created := h.createUser(t, login)
	require.NoError(t, h.insertMember(created.ID, teamID, true, permission))
	return created
}

func (h *provisionedTeamHarness) insertMember(userID, teamID int64, external bool, permission team.PermissionType) error {
	return h.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		return teamimpl.AddOrUpdateTeamMemberHook(h.dbHelper, sess, userID, 1, teamID, external, permission)
	})
}

func (h *provisionedTeamHarness) postBulk(t *testing.T, teamID int64, commands ...accesscontrol.SetResourcePermissionCommand) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(setPermissionsCommand{Permissions: commands})
	require.NoError(t, err)
	return h.request(t, http.MethodPost, fmt.Sprintf("/api/access-control/teams/%d", teamID), string(body))
}

func (h *provisionedTeamHarness) postUserPermission(t *testing.T, teamID, userID int64, permission string) *httptest.ResponseRecorder {
	t.Helper()
	return h.request(t, http.MethodPost, fmt.Sprintf("/api/access-control/teams/%d/users/%d", teamID, userID), fmt.Sprintf(`{"permission":%q}`, permission))
}

func (h *provisionedTeamHarness) postTeamMember(t *testing.T, teamID, userID int64) *httptest.ResponseRecorder {
	t.Helper()
	return h.request(t, http.MethodPost, fmt.Sprintf("/api/teams/%d/members", teamID), fmt.Sprintf(`{"userId":%d}`, userID))
}

func (h *provisionedTeamHarness) putTeamMember(t *testing.T, teamID, userID int64, permission team.PermissionType) *httptest.ResponseRecorder {
	t.Helper()
	return h.request(t, http.MethodPut, fmt.Sprintf("/api/teams/%d/members/%d", teamID, userID), fmt.Sprintf(`{"permission":%d}`, permission))
}

func (h *provisionedTeamHarness) putTeamMemberships(t *testing.T, teamID int64, members, admins []string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(team.SetTeamMembershipsCommand{Members: members, Admins: admins})
	require.NoError(t, err)
	return h.request(t, http.MethodPut, fmt.Sprintf("/api/teams/%d/members", teamID), string(body))
}

func (h *provisionedTeamHarness) deleteTeamMember(t *testing.T, teamID, userID int64) *httptest.ResponseRecorder {
	t.Helper()
	return h.request(t, http.MethodDelete, fmt.Sprintf("/api/teams/%d/members/%d", teamID, userID), "")
}

func (h *provisionedTeamHarness) request(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest(method, path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	h.server.ServeHTTP(recorder, req)
	return recorder
}

func (h *provisionedTeamHarness) requireRefused(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	require.GreaterOrEqual(t, recorder.Code, http.StatusBadRequest, recorder.Body.String())
}

func (h *provisionedTeamHarness) requireMembership(t *testing.T, teamID, userID int64, wantMember bool, wantPermission team.PermissionType) {
	t.Helper()
	var member team.TeamMember
	var found bool
	err := h.sql.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		found, err = sess.Table(h.dbHelper.Table("team_member")).
			Where("org_id = ? AND team_id = ? AND user_id = ?", int64(1), teamID, userID).
			Get(&member)
		return err
	})
	require.NoError(t, err)
	if !wantMember {
		require.Falsef(t, found, "user %d is a member of team %d with permission %d", userID, teamID, member.Permission)
		return
	}
	require.Truef(t, found, "user %d is not a member of team %d", userID, teamID)
	require.Equal(t, wantPermission, member.Permission)
}

func (h *provisionedTeamHarness) requireInheritedAccess(t *testing.T, userID int64, access []accesscontrol.Permission) {
	t.Helper()
	for _, permission := range access {
		require.Truef(t, h.hasPermission(t, userID, permission), "user %d missing %s %s", userID, permission.Action, permission.Scope)
	}
}

func (h *provisionedTeamHarness) requireNoInheritedAccess(t *testing.T, userID int64, access []accesscontrol.Permission) {
	t.Helper()
	for _, permission := range access {
		require.Falsef(t, h.hasPermission(t, userID, permission), "user %d gained %s %s", userID, permission.Action, permission.Scope)
	}
}

func (h *provisionedTeamHarness) requireNoPermission(t *testing.T, userID int64, permission accesscontrol.Permission) {
	t.Helper()
	require.Falsef(t, h.hasPermission(t, userID, permission), "user %d gained %s %s", userID, permission.Action, permission.Scope)
}

func (h *provisionedTeamHarness) hasPermission(t *testing.T, userID int64, permission accesscontrol.Permission) bool {
	t.Helper()
	found, err := h.acStore.SearchUsersPermissions(context.Background(), 1, accesscontrol.SearchOptions{
		UserID: userID,
		Action: permission.Action,
		Scope:  permission.Scope,
	})
	require.NoError(t, err)
	for _, candidate := range found[userID] {
		if candidate.Action == permission.Action && candidate.Scope == permission.Scope {
			return true
		}
	}
	return false
}
