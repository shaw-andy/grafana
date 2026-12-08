package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/team/teamimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// TestIntegrationHiddenUserMemberCountNotDisclosed checks the signed-in user
// team list against team lookup, team search, and the team member list.
// hidden_users is supposed to hide those logins from anyone who is not a
// Grafana server administrator (and from everyone except the hidden user
// themselves). The user team list is available to every signed-in user.
func TestIntegrationHiddenUserMemberCountNotDisclosed(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const orgID int64 = 1
	const (
		loginVisible   = "visible-member"
		loginColleague = "visible-colleague"
		loginHidden    = "hidden-account"
		loginOther     = "hidden-other"
	)

	cfg := setting.NewCfg()
	cfg.HiddenUsers = map[string]struct{}{
		loginHidden: {},
		loginOther:  {},
	}
	sqlStore := db.InitTestDB(t, sqlstore.InitTestDBOpt{Cfg: cfg}) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	sql := legacysql.NewDatabaseProvider(sqlStore)
	teamSvc, err := teamimpl.ProvideService(sql, cfg, tracing.InitializeTracerForTest(), nil)
	require.NoError(t, err)
	orgSvc, err := orgimpl.ProvideService(sql, cfg, quotatest.New(false, nil))
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		sql, orgSvc, cfg, teamSvc, nil, tracing.InitializeTracerForTest(),
		quotatest.New(false, nil), supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	created := make(map[string]*user.User, 4)
	for _, login := range []string{loginVisible, loginColleague, loginHidden, loginOther} {
		usr, err := userSvc.Create(context.Background(), &user.CreateUserCommand{
			Email: login + "@example.com",
			Login: login,
			Name:  login,
			OrgID: orgID,
		})
		require.NoError(t, err)
		created[login] = usr
	}

	createdTeam, err := teamSvc.CreateTeam(context.Background(), &team.CreateTeamCommand{
		Name:  "hidden-member-count",
		Email: "team@example.com",
		OrgID: orgID,
	})
	require.NoError(t, err)

	dbHelper, err := sql(context.Background())
	require.NoError(t, err)
	err = sqlStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		for _, login := range []string{loginVisible, loginColleague, loginHidden, loginOther} {
			if err := teamimpl.AddOrUpdateTeamMemberHook(dbHelper, sess, created[login].ID, orgID, createdTeam.ID, false, team.PermissionTypeMember); err != nil {
				return err
			}
		}
		return nil
	})
	require.NoError(t, err)

	hs := &HTTPServer{Cfg: cfg, TeamService: teamSvc}
	teamScope := accesscontrol.Scope("teams", "id", strconv.FormatInt(createdTeam.ID, 10))

	caller := func(login string, grafanaAdmin bool) *user.SignedInUser {
		return &user.SignedInUser{
			UserID:         created[login].ID,
			Login:          login,
			OrgID:          orgID,
			IsGrafanaAdmin: grafanaAdmin,
			Permissions: map[int64]map[string][]string{
				orgID: {
					accesscontrol.ActionTeamsRead:    {teamScope},
					accesscontrol.ActionOrgUsersRead: {accesscontrol.ScopeUsersAll},
				},
			},
		}
	}

	// Counts a non-admin can already learn without the user team list:
	// team lookup and team search exclude hidden_users except the caller's
	// own login, and the member list drops the same logins.
	assertConsistent := func(t *testing.T, signedIn *user.SignedInUser, wantCount int, wantLogins []string) {
		t.Helper()

		req := httptest.NewRequest(http.MethodGet, "/api/user/teams", nil)
		reqCtx := &contextmodel.ReqContext{Context: &web.Context{Req: req}, SignedInUser: signedIn}
		resp := hs.getUserTeamList(reqCtx, orgID, signedIn.UserID)
		require.Equal(t, http.StatusOK, resp.Status(), string(resp.Body()))
		var listed []*team.TeamDTO
		require.NoError(t, json.Unmarshal(resp.Body(), &listed))
		require.Len(t, listed, 1)
		require.Equal(t, createdTeam.ID, listed[0].ID)

		byID, err := teamSvc.GetTeamByID(context.Background(), &team.GetTeamByIDQuery{
			OrgID:        orgID,
			ID:           createdTeam.ID,
			SignedInUser: signedIn,
			HiddenUsers:  cfg.HiddenUsers,
		})
		require.NoError(t, err)
		require.Equal(t, int64(wantCount), byID.MemberCount)

		searched, err := teamSvc.SearchTeams(context.Background(), &team.SearchTeamsQuery{
			OrgID:        orgID,
			Page:         1,
			Limit:        50,
			SignedInUser: signedIn,
			HiddenUsers:  cfg.HiddenUsers,
		})
		require.NoError(t, err)
		require.Len(t, searched.Teams, 1)
		require.Equal(t, int64(wantCount), searched.Teams[0].MemberCount)

		members, err := teamSvc.GetTeamMembers(context.Background(), &team.GetTeamMembersQuery{
			OrgID:        orgID,
			TeamID:       createdTeam.ID,
			SignedInUser: signedIn,
		})
		require.NoError(t, err)
		visibleLogins := make([]string, 0, len(members))
		for _, member := range members {
			if dtos.IsHiddenUser(member.Login, signedIn, cfg) {
				continue
			}
			visibleLogins = append(visibleLogins, member.Login)
		}
		require.ElementsMatch(t, wantLogins, visibleLogins)
		require.Len(t, visibleLogins, wantCount)

		require.Equal(t, int64(wantCount), listed[0].MemberCount)
		require.Equal(t, byID.MemberCount, listed[0].MemberCount)
	}

	t.Run("ordinary member", func(t *testing.T) {
		assertConsistent(t, caller(loginVisible, false), 2, []string{loginColleague, loginVisible})
	})

	t.Run("hidden member still counts themselves", func(t *testing.T) {
		assertConsistent(t, caller(loginHidden, false), 3, []string{loginColleague, loginHidden, loginVisible})
	})

	t.Run("grafana server admin counts concealed accounts", func(t *testing.T) {
		assertConsistent(t, caller(loginVisible, true), 4, []string{loginColleague, loginHidden, loginOther, loginVisible})
	})
}
