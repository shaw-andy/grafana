package teamk8s

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientrest "k8s.io/client-go/rest"

	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// TestTeamK8sService_MemberCountExcludesHiddenUsers covers the Kubernetes team
// redirect, which sets memberCount from the full team member list. The same
// hidden_users exclusion used by legacy team lookup applies: a caller who is
// not a Grafana server administrator does not count concealed logins, and a
// concealed caller still counts themselves.
func TestTeamK8sService_MemberCountExcludesHiddenUsers(t *testing.T) {
	const (
		loginVisible   = "visible-member"
		loginColleague = "visible-colleague"
		loginHidden    = "hidden-account"
		loginOther     = "hidden-other"
		teamUID        = "team-uid-1"
	)

	type account struct {
		id    int64
		uid   string
		login string
	}
	accounts := []account{
		{id: 11, uid: "user-visible", login: loginVisible},
		{id: 12, uid: "user-colleague", login: loginColleague},
		{id: 13, uid: "user-hidden", login: loginHidden},
		{id: 14, uid: "user-hidden-other", login: loginOther},
	}
	byUID := make(map[string]account, len(accounts))
	byID := make(map[int64]account, len(accounts))
	members := make([]iamv0alpha1.TeamTeamMember, 0, len(accounts))
	users := make([]iamv0alpha1.User, 0, len(accounts))
	for _, acct := range accounts {
		byUID[acct.uid] = acct
		byID[acct.id] = acct
		members = append(members, iamv0alpha1.TeamTeamMember{
			Kind:       "User",
			Name:       acct.uid,
			Permission: iamv0alpha1.TeamTeamPermissionMember,
		})
		users = append(users, iamv0alpha1.User{
			TypeMeta: metav1.TypeMeta{APIVersion: iamv0alpha1.GroupVersion.Identifier(), Kind: "User"},
			ObjectMeta: metav1.ObjectMeta{
				Name:      acct.uid,
				Namespace: "org-1",
				Labels:    map[string]string{"grafana.app/deprecatedInternalID": strconv.FormatInt(acct.id, 10)},
			},
			Spec: iamv0alpha1.UserSpec{Login: acct.login, Email: acct.login + "@example.com", Title: acct.login},
		})
	}
	teamObj := iamv0alpha1.Team{
		TypeMeta: metav1.TypeMeta{APIVersion: iamv0alpha1.GroupVersion.Identifier(), Kind: "Team"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      teamUID,
			Namespace: "org-1",
			Labels:    map[string]string{"grafana.app/deprecatedInternalID": "10"},
		},
		Spec: iamv0alpha1.TeamSpec{
			Title:   "Hidden count",
			Email:   "team@example.com",
			Members: members,
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.Contains(path, "/users/") && strings.HasSuffix(path, "/teams"):
			uid := strings.TrimSuffix(path[strings.LastIndex(path, "/users/")+len("/users/"):], "/teams")
			rows := []iamv0alpha1.GetUserTeamsUserTeam{}
			if _, ok := byUID[uid]; ok {
				rows = append(rows, iamv0alpha1.GetUserTeamsUserTeam{
					User: uid, Team: teamUID, Permission: string(iamv0alpha1.TeamTeamPermissionMember),
				})
			}
			require.NoError(t, json.NewEncoder(w).Encode(userTeamsResponse(rows)))
		case r.Method == http.MethodGet && strings.Contains(path, "/users") && !strings.Contains(path, "/users/"):
			selector := r.URL.Query().Get("labelSelector")
			items := make([]any, 0, len(users))
			for i := range users {
				id := users[i].Labels["grafana.app/deprecatedInternalID"]
				if selector != "" && !strings.Contains(selector, "grafana.app/deprecatedInternalID="+id) {
					continue
				}
				items = append(items, mustToUnstructured(t, &users[i]))
			}
			require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": iamv0alpha1.GroupVersion.Identifier(),
				"kind":       "UserList",
				"metadata":   map[string]any{"resourceVersion": "1"},
				"items":      items,
			}))
		case r.Method == http.MethodGet && strings.Contains(path, "/users/"):
			uid := path[strings.LastIndex(path, "/")+1:]
			acct, ok := byUID[uid]
			if !ok {
				http.NotFound(w, r)
				return
			}
			for i := range users {
				if users[i].Name == acct.uid {
					require.NoError(t, json.NewEncoder(w).Encode(mustToUnstructured(t, &users[i])))
					return
				}
			}
		case r.Method == http.MethodGet && strings.Contains(path, "/teams/"+teamUID):
			require.NoError(t, json.NewEncoder(w).Encode(mustToUnstructured(t, &teamObj)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	cfg := setting.NewCfg()
	cfg.HiddenUsers = map[string]struct{}{
		loginHidden: {},
		loginOther:  {},
	}
	svc := NewTeamK8sService(
		log.NewNopLogger(),
		cfg,
		&mockDirectRestConfigProvider{restConfig: &clientrest.Config{Host: server.URL}},
		tracing.InitializeTracerForTest(),
	)

	caller := func(login string, grafanaAdmin bool) *user.SignedInUser {
		var id int64
		for _, acct := range byID {
			if acct.login == login {
				id = acct.id
				break
			}
		}
		return &user.SignedInUser{
			UserID:         id,
			Login:          login,
			OrgID:          1,
			IsGrafanaAdmin: grafanaAdmin,
		}
	}

	assertCounts := func(t *testing.T, signedIn *user.SignedInUser, want int64) {
		t.Helper()
		ctx := identity.WithRequester(contextWithReqContext(), signedIn)

		listed, err := svc.GetTeamsByUser(ctx, &team.GetTeamsByUserQuery{
			OrgID:        signedIn.OrgID,
			UserID:       signedIn.UserID,
			SignedInUser: signedIn,
		})
		require.NoError(t, err)
		require.Len(t, listed, 1)
		require.Equal(t, teamUID, listed[0].UID)
		require.Equal(t, want, listed[0].MemberCount)

		got, err := svc.GetTeamByID(ctx, &team.GetTeamByIDQuery{
			OrgID:        signedIn.OrgID,
			UID:          teamUID,
			SignedInUser: signedIn,
			HiddenUsers:  cfg.HiddenUsers,
		})
		require.NoError(t, err)
		require.Equal(t, want, got.MemberCount)
		require.Equal(t, listed[0].MemberCount, got.MemberCount)
	}

	t.Run("ordinary member", func(t *testing.T) {
		assertCounts(t, caller(loginVisible, false), 2)
	})
	t.Run("hidden member still counts themselves", func(t *testing.T) {
		assertCounts(t, caller(loginHidden, false), 3)
	})
	t.Run("grafana server admin counts concealed accounts", func(t *testing.T) {
		assertCounts(t, caller(loginVisible, true), 4)
	})
}
