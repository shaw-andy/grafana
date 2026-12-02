package team

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationTeamReadHidesMembership proves that a caller who can read a
// team, but cannot read that team's permissions, does not learn the roster.
//
// A team member is granted teams:read on teams:id:<id> and not
// teams.permissions:read. With kubernetesTeamsApi enabled, get and list are
// authorized by teams:read after that id scope is translated to the team uid.
// The legacy team store then copies every binding into spec.members. These
// tests fail while that copy is unconditional.
//
// The check has to be for the team being returned. The caller below is only a
// member of team A and an admin of team B, so a check against the wrong team
// (or against "any" teams.permissions:read grant) still fails.
//
// go test -count=1 -timeout 180s -run '^TestIntegrationTeamReadHidesMembership$' ./pkg/tests/apis/iam/team/
func TestIntegrationTeamReadHidesMembership(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
		AppModeProduction:    false,
		DisableAnonymous:     true,
		APIServerStorageType: "unified",
		// Mode0 is the default for teams: reads and writes stay on the legacy
		// store, which is the path that hydrates spec.members.
		UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
			"teams.iam.grafana.app": {DualWriterMode: rest.Mode0},
		},
		EnableFeatureToggles: []string{
			featuremgmt.FlagGrafanaAPIServerWithExperimentalAPIs,
			featuremgmt.FlagKubernetesTeamsApi,
		},
	})

	ctx := context.Background()
	namespace := helper.Namespacer(helper.Org1.Admin.Identity.GetOrgID())

	// RoleNone carries no teams:* grant of its own. Membership below is what
	// gives the caller teams:read, and admin membership is what adds
	// teams.permissions:read, both scoped to one team.
	member := helper.CreateUser("team-read-member", apis.Org1, org.RoleNone, nil)
	hiddenPeer := helper.CreateUser("team-read-hidden-peer", apis.Org1, org.RoleNone, nil)
	visiblePeer := helper.CreateUser("team-read-visible-peer", apis.Org1, org.RoleNone, nil)
	stranger := helper.CreateUser("team-read-stranger", apis.Org1, org.RoleNone, nil)

	memberUID := member.Identity.GetIdentifier()
	hiddenUID := hiddenPeer.Identity.GetIdentifier()
	visibleUID := visiblePeer.Identity.GetIdentifier()
	require.NotEmpty(t, memberUID)
	require.NotEmpty(t, hiddenUID)
	require.NotEmpty(t, visibleUID)
	require.NotEqual(t, hiddenUID, visibleUID)

	teamA := createLegacyTeam(t, helper, "Roster A", "roster-a@example.com")
	teamB := createLegacyTeam(t, helper, "Roster B", "roster-b@example.com")
	t.Cleanup(func() {
		deleteLegacyTeam(t, helper, teamA.ID)
		deleteLegacyTeam(t, helper, teamB.ID)
	})

	// Member of A: teams:read on A only.
	addTeamMember(t, helper, teamA.UID, userInternalID(t, member))
	addTeamMember(t, helper, teamA.UID, userInternalID(t, hiddenPeer))
	// Admin of B: teams:read and teams.permissions:read on B, not on A.
	setTeamPermission(t, helper, teamB.UID, userInternalID(t, member), "Admin")
	addTeamMember(t, helper, teamB.UID, userInternalID(t, visiblePeer))

	memberClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User: member, Namespace: namespace, GVR: gvrTeams,
	})
	adminClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User: helper.Org1.Admin, Namespace: namespace, GVR: gvrTeams,
	})

	// The roster is stored. An org admin, who holds teams.permissions:read,
	// must still receive it. This is the behavior a correct fix keeps.
	adminTeamA, err := adminClient.Resource.Get(ctx, teamA.UID, metav1.GetOptions{})
	require.NoError(t, err)
	requireMember(t, adminTeamA, hiddenUID, "member")
	requireMember(t, adminTeamA, memberUID, "member")

	t.Run("get redacts the roster of a team the caller can only read", func(t *testing.T) {
		got, err := memberClient.Resource.Get(ctx, teamA.UID, metav1.GetOptions{})
		require.NoError(t, err, "teams:read on this team must still allow get")
		requireTeamIdentity(t, got, "Roster A", "roster-a@example.com")
		requireNoRoster(t, got, hiddenUID, visibleUID)
	})

	t.Run("get returns the roster of the team the caller can read permissions for", func(t *testing.T) {
		got, err := memberClient.Resource.Get(ctx, teamB.UID, metav1.GetOptions{})
		require.NoError(t, err)
		requireTeamIdentity(t, got, "Roster B", "roster-b@example.com")
		requireMember(t, got, visibleUID, "member")
		requireMember(t, got, memberUID, "admin")
		require.NotContains(t, memberNames(t, got), hiddenUID)
	})

	t.Run("list redacts per team, not per caller", func(t *testing.T) {
		list, err := memberClient.Resource.List(ctx, metav1.ListOptions{})
		require.NoError(t, err)

		byName := map[string]unstructured.Unstructured{}
		for _, item := range list.Items {
			byName[item.GetName()] = item
		}
		gotA, ok := byName[teamA.UID]
		require.True(t, ok, "teams:read must still list team A")
		gotB, ok := byName[teamB.UID]
		require.True(t, ok, "teams:read must still list team B")

		requireNoRoster(t, &gotA, hiddenUID, visibleUID)
		requireMember(t, &gotB, visibleUID, "member")
		require.NotContains(t, memberNames(t, &gotB), hiddenUID)
	})

	t.Run("members subresource stays gated on teams.permissions:read for that team", func(t *testing.T) {
		denied := getTeamSubresource(t, helper, member, namespace, teamA.UID, "members")
		require.Equal(t, http.StatusForbidden, denied.Response.StatusCode, "body: %s", denied.Body)
		require.NotContains(t, string(denied.Body), hiddenUID)

		allowed := getTeamSubresource(t, helper, member, namespace, teamB.UID, "members")
		require.Equal(t, http.StatusOK, allowed.Response.StatusCode, "body: %s", allowed.Body)
		require.Contains(t, string(allowed.Body), visibleUID)
		require.NotContains(t, string(allowed.Body), hiddenUID)
	})

	t.Run("a user with no teams:read cannot get the team", func(t *testing.T) {
		strangerClient := helper.GetResourceClient(apis.ResourceClientArgs{
			User: stranger, Namespace: namespace, GVR: gvrTeams,
		})
		_, err := strangerClient.Resource.Get(ctx, teamA.UID, metav1.GetOptions{})
		require.Truef(t, apierrors.IsForbidden(err), "user without teams:read must be forbidden, got %v", err)
	})
}

type legacyTeam struct {
	ID  int64
	UID string
}

func createLegacyTeam(t *testing.T, helper *apis.K8sTestHelper, name, email string) legacyTeam {
	t.Helper()
	body, err := json.Marshal(map[string]string{"name": name, "email": email})
	require.NoError(t, err)
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: helper.Org1.Admin, Method: http.MethodPost, Path: "/api/teams", Body: body,
	}, &struct {
		TeamID int64  `json:"teamId"`
		UID    string `json:"uid"`
	}{})
	require.Equal(t, http.StatusOK, resp.Response.StatusCode, "body: %s", resp.Body)
	require.NotZero(t, resp.Result.TeamID)
	require.NotEmpty(t, resp.Result.UID)
	return legacyTeam{ID: resp.Result.TeamID, UID: resp.Result.UID}
}

func deleteLegacyTeam(t *testing.T, helper *apis.K8sTestHelper, teamID int64) {
	t.Helper()
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: helper.Org1.Admin, Method: http.MethodDelete, Path: fmt.Sprintf("/api/teams/%d", teamID),
	}, &struct{}{})
	if resp.Response.StatusCode != http.StatusOK && resp.Response.StatusCode != http.StatusNotFound {
		t.Errorf("delete team %d: status %d body %s", teamID, resp.Response.StatusCode, resp.Body)
	}
}

// addTeamMember uses the legacy members route, which grants the Member
// permission set (teams:read on teams:id:<id>) and writes the team_member row.
func addTeamMember(t *testing.T, helper *apis.K8sTestHelper, teamUID string, userID int64) {
	t.Helper()
	body, err := json.Marshal(map[string]int64{"userId": userID})
	require.NoError(t, err)
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: helper.Org1.Admin, Method: http.MethodPost,
		Path: "/api/teams/" + teamUID + "/members", Body: body,
	}, &struct{}{})
	require.Equal(t, http.StatusOK, resp.Response.StatusCode, "add member %d to %s: %s", userID, teamUID, resp.Body)
}

// setTeamPermission assigns a team permission level ("Member" or "Admin")
// through the resource-permission API. "Admin" is the level that includes
// teams.permissions:read; "Member" does not.
func setTeamPermission(t *testing.T, helper *apis.K8sTestHelper, teamUID string, userID int64, permission string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"permission": permission})
	require.NoError(t, err)
	resp := apis.DoRequest(helper, apis.RequestParams{
		User: helper.Org1.Admin, Method: http.MethodPost,
		Path: fmt.Sprintf("/api/access-control/teams/%s/users/%d", teamUID, userID),
		Body: body,
	}, &struct{}{})
	require.Equal(t, http.StatusOK, resp.Response.StatusCode, "set %s on %s for user %d: %s", permission, teamUID, userID, resp.Body)
}

func userInternalID(t *testing.T, user apis.User) int64 {
	t.Helper()
	id, err := identity.UserIdentifier(user.Identity.GetID())
	require.NoError(t, err)
	require.Positive(t, id)
	return id
}

func getTeamSubresource(t *testing.T, helper *apis.K8sTestHelper, user apis.User, namespace, teamUID, subresource string) apis.K8sResponse[map[string]any] {
	t.Helper()
	return apis.DoRequest(helper, apis.RequestParams{
		User: user,
		Path: fmt.Sprintf("/apis/iam.grafana.app/v0alpha1/namespaces/%s/teams/%s/%s", namespace, teamUID, subresource),
	}, &map[string]any{})
}

func requireTeamIdentity(t *testing.T, obj *unstructured.Unstructured, title, email string) {
	t.Helper()
	gotTitle, found, err := unstructured.NestedString(obj.Object, "spec", "title")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, title, gotTitle)
	gotEmail, found, err := unstructured.NestedString(obj.Object, "spec", "email")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, email, gotEmail)
}

func requireNoRoster(t *testing.T, obj *unstructured.Unstructured, hiddenUIDs ...string) {
	t.Helper()
	members, found, err := unstructured.NestedSlice(obj.Object, "spec", "members")
	require.NoError(t, err)
	if found {
		require.Empty(t, members, "spec.members must be omitted or empty without teams.permissions:read on this team")
	}
	groups, found, err := unstructured.NestedStringSlice(obj.Object, "spec", "externalGroups")
	require.NoError(t, err)
	if found {
		require.Empty(t, groups, "spec.externalGroups must be omitted or empty without teams.permissions:read on this team")
	}
	encoded, err := json.Marshal(obj.Object)
	require.NoError(t, err)
	for _, uid := range hiddenUIDs {
		require.NotContains(t, string(encoded), uid, "team object disclosed user %s", uid)
	}
}

func requireMember(t *testing.T, obj *unstructured.Unstructured, uid, permission string) {
	t.Helper()
	members, found, err := unstructured.NestedSlice(obj.Object, "spec", "members")
	require.NoError(t, err)
	require.True(t, found, "spec.members missing; caller with teams.permissions:read on this team must see the roster")
	for _, raw := range members {
		member, ok := raw.(map[string]any)
		require.True(t, ok, "member entry type %T", raw)
		if member["name"] == uid {
			require.Equal(t, permission, member["permission"], "permission for %s", uid)
			return
		}
	}
	require.Failf(t, "member missing", "user %s with permission %s not in spec.members", uid, permission)
}

func memberNames(t *testing.T, obj *unstructured.Unstructured) []string {
	t.Helper()
	members, found, err := unstructured.NestedSlice(obj.Object, "spec", "members")
	require.NoError(t, err)
	if !found {
		return nil
	}
	names := make([]string, 0, len(members))
	for _, raw := range members {
		member, ok := raw.(map[string]any)
		require.True(t, ok, "member entry type %T", raw)
		name, _ := member["name"].(string)
		names = append(names, name)
	}
	return names
}
