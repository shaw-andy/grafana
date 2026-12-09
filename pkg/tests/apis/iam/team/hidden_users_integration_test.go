package team

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/resourcepermissions"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/apis"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationHiddenTeamMembers checks that a caller who can read a team,
// but is not a Grafana server administrator, does not learn the user id or
// team permission of an account listed in hidden_users.
//
// The same caller is still shown every other member. A Grafana server
// administrator, and the hidden account itself, still receive that membership.
// Reads (get, list, members) and the update response share this filter. An
// update from the non-admin must not delete the hidden membership.
func TestIntegrationHiddenTeamMembers(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// Mode 0 is the default legacy read path. Mode 5 reads the team object
	// from unified storage, which stores spec.members on the object itself.
	for _, mode := range []rest.DualWriterMode{rest.Mode0, rest.Mode5} {
		t.Run(fmt.Sprintf("dual writer mode %d", mode), func(t *testing.T) {
			helper := apis.NewK8sTestHelper(t, testinfra.GrafanaOpts{
				AppModeProduction:    false,
				DisableAnonymous:     true,
				APIServerStorageType: "unified",
				UnifiedStorageConfig: map[string]setting.UnifiedStorageConfig{
					"teams.iam.grafana.app": {
						DualWriterMode: mode,
					},
				},
				EnableFeatureToggles: []string{
					featuremgmt.FlagGrafanaAPIServerWithExperimentalAPIs,
					featuremgmt.FlagKubernetesTeamsApi,
				},
			})
			t.Cleanup(func() { helper.Shutdown() })

			doHiddenTeamMemberTests(t, helper, mode)
		})
	}
}

func doHiddenTeamMemberTests(t *testing.T, helper *apis.K8sTestHelper, mode rest.DualWriterMode) {
	t.Helper()
	ctx := context.Background()

	const hiddenLogin = "breakglass"

	hiddenUser := helper.CreateUser(hiddenLogin, apis.Org1, org.RoleViewer, nil)
	reader := helper.CreateUser("teamreader", apis.Org1, org.RoleNone, nil)
	hiddenUID := hiddenUser.Identity.GetIdentifier()
	readerUID := reader.Identity.GetIdentifier()
	require.NotEmpty(t, hiddenUID)
	require.NotEmpty(t, readerUID)

	orgID := helper.Org1.Admin.Identity.GetOrgID()
	ns := helper.Namespacer(orgID)

	adminClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User:      helper.Org1.Admin,
		Namespace: ns,
		GVR:       gvrTeams,
	})

	created, err := adminClient.Resource.Create(ctx, &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "iam.grafana.app/v0alpha1",
		"kind":       "Team",
		"metadata":   map[string]interface{}{"generateName": "hidden-member-"},
		"spec": map[string]interface{}{
			"title":       "Hidden member team",
			"email":       "hidden-member-team@example.com",
			"provisioned": false,
			"members": []map[string]interface{}{
				{"kind": "User", "name": readerUID, "permission": "admin", "external": false},
				{"kind": "User", "name": hiddenUID, "permission": "member", "external": true},
			},
		},
	}}, metav1.CreateOptions{})
	require.NoError(t, err)
	teamName := created.GetName()
	t.Cleanup(func() {
		_ = adminClient.Resource.Delete(context.Background(), teamName, metav1.DeleteOptions{})
	})

	// Membership is stored before the login is hidden, matching an operator
	// who hides an account that is already on a team.
	createdMembers := teamMemberNames(t, created)
	require.Contains(t, createdMembers, hiddenUID, "create response to a server admin includes the hidden account")
	require.Contains(t, createdMembers, readerUID)

	teamID := created.GetLabels()[utils.LabelKeyDeprecatedInternalID]
	require.NotEmpty(t, teamID, "team should expose its internal id")

	teamRead := []resourcepermissions.SetResourcePermissionCommand{
		{
			Actions: []string{
				accesscontrol.ActionTeamsRead,
				accesscontrol.ActionTeamsWrite,
				accesscontrol.ActionTeamsPermissionsRead,
			},
			Resource:          "teams",
			ResourceAttribute: "id",
			ResourceID:        teamID,
		},
		{
			Actions: []string{
				accesscontrol.ActionTeamsRead,
				accesscontrol.ActionTeamsWrite,
				accesscontrol.ActionTeamsPermissionsRead,
			},
			Resource:          "teams",
			ResourceAttribute: "uid",
			ResourceID:        teamName,
		},
		// org.users:read with a wildcard scope is what the legacy members
		// query uses to return rows at all. Without it the route is empty
		// for every login, which would not show that hidden_users is the filter.
		{
			Actions:           []string{accesscontrol.ActionOrgUsersRead},
			Resource:          "users",
			ResourceAttribute: "id",
			ResourceID:        "*",
		},
	}
	helper.SetPermissions(reader, teamRead)
	helper.SetPermissions(hiddenUser, []resourcepermissions.SetResourcePermissionCommand{
		{
			Actions:           []string{accesscontrol.ActionTeamsRead},
			Resource:          "teams",
			ResourceAttribute: "id",
			ResourceID:        teamID,
		},
		{
			Actions:           []string{accesscontrol.ActionTeamsRead},
			Resource:          "teams",
			ResourceAttribute: "uid",
			ResourceID:        teamName,
		},
	})

	helper.GetEnv().Cfg.HiddenUsers[hiddenLogin] = struct{}{}
	t.Cleanup(func() {
		delete(helper.GetEnv().Cfg.HiddenUsers, hiddenLogin)
	})

	readerClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User:      reader,
		Namespace: ns,
		GVR:       gvrTeams,
	})
	hiddenClient := helper.GetResourceClient(apis.ResourceClientArgs{
		User:      hiddenUser,
		Namespace: ns,
		GVR:       gvrTeams,
	})

	t.Run("get hides the account from a non-admin reader", func(t *testing.T) {
		fetched, err := readerClient.Resource.Get(ctx, teamName, metav1.GetOptions{})
		require.NoError(t, err)
		names := teamMemberNames(t, fetched)
		require.NotContains(t, names, hiddenUID)
		require.Contains(t, names, readerUID)
		requireMember(t, fetched, readerUID, "admin", false)
	})

	t.Run("list hides the account from a non-admin reader", func(t *testing.T) {
		list, err := readerClient.Resource.List(ctx, metav1.ListOptions{})
		require.NoError(t, err)
		var found *unstructured.Unstructured
		for i := range list.Items {
			if list.Items[i].GetName() == teamName {
				found = &list.Items[i]
				break
			}
		}
		require.NotNil(t, found, "reader with teams:read should see the team")
		names := teamMemberNames(t, found)
		require.NotContains(t, names, hiddenUID)
		require.Contains(t, names, readerUID)
	})

	t.Run("members route hides the account from a non-admin reader", func(t *testing.T) {
		res := getTeamMembers(t, helper, reader, ns, teamName)
		require.False(t, containsMember(res, hiddenUID), "members response included hidden user %s: %#v", hiddenUID, res.Items)
		require.True(t, containsMember(res, readerUID), "members response missing the visible member: %#v", res.Items)
		visible := findMember(res, readerUID)
		require.Equal(t, "admin", visible.Permission)
		require.False(t, visible.External)
		require.Equal(t, teamName, visible.Team)
	})

	t.Run("server administrator still sees the hidden account", func(t *testing.T) {
		fetched, err := adminClient.Resource.Get(ctx, teamName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Contains(t, teamMemberNames(t, fetched), hiddenUID)
		requireMember(t, fetched, hiddenUID, "member", true)

		list, err := adminClient.Resource.List(ctx, metav1.ListOptions{})
		require.NoError(t, err)
		var found *unstructured.Unstructured
		for i := range list.Items {
			if list.Items[i].GetName() == teamName {
				found = &list.Items[i]
				break
			}
		}
		require.NotNil(t, found)
		require.Contains(t, teamMemberNames(t, found), hiddenUID)

		res := getTeamMembers(t, helper, helper.Org1.Admin, ns, teamName)
		require.True(t, containsMember(res, hiddenUID), "server admin members response: %#v", res.Items)
		hidden := findMember(res, hiddenUID)
		require.Equal(t, "member", hidden.Permission)
		require.True(t, hidden.External)
	})

	t.Run("hidden account still sees its own membership", func(t *testing.T) {
		fetched, err := hiddenClient.Resource.Get(ctx, teamName, metav1.GetOptions{})
		require.NoError(t, err)
		names := teamMemberNames(t, fetched)
		require.Contains(t, names, hiddenUID)
		require.Contains(t, names, readerUID)
		requireMember(t, fetched, hiddenUID, "member", true)
	})

	t.Run("update response hides the account and keeps the membership", func(t *testing.T) {
		current, err := readerClient.Resource.Get(ctx, teamName, metav1.GetOptions{})
		require.NoError(t, err)
		require.NoError(t, unstructured.SetNestedField(current.Object, "Hidden member team renamed", "spec", "title"))

		updated, err := readerClient.Resource.Update(ctx, current, metav1.UpdateOptions{})
		require.NoError(t, err)
		require.NotContains(t, teamMemberNames(t, updated), hiddenUID)
		require.Contains(t, teamMemberNames(t, updated), readerUID)

		// The read filter must not turn into a delete of the membership the
		// caller was not shown.
		after, err := adminClient.Resource.Get(ctx, teamName, metav1.GetOptions{})
		require.NoError(t, err)
		require.Contains(t, teamMemberNames(t, after), hiddenUID)
		requireMember(t, after, hiddenUID, "member", true)
		title, _, err := unstructured.NestedString(after.Object, "spec", "title")
		require.NoError(t, err)
		require.Equal(t, "Hidden member team renamed", title)
	})

	// The legacy members route is the behavior the Kubernetes routes must
	// match. It reads team_member rows, which mode 5 does not write.
	if mode < rest.Mode4 {
		t.Run("legacy members route already hides the account", func(t *testing.T) {
			path := fmt.Sprintf("/api/teams/%s/members", teamID)
			var got []team.TeamMemberDTO
			rsp := apis.DoRequest(helper, apis.RequestParams{
				User:   reader,
				Method: http.MethodGet,
				Path:   path,
			}, &got)
			require.Equal(t, http.StatusOK, rsp.Response.StatusCode, "body: %s", rsp.Body)
			for _, member := range got {
				require.NotEqual(t, hiddenLogin, member.Login)
			}
			require.Truef(t, legacyHasLogin(got, reader.Identity.GetLogin()), "legacy members for the reader: %#v", got)

			var adminGot []team.TeamMemberDTO
			adminRsp := apis.DoRequest(helper, apis.RequestParams{
				User:   helper.Org1.Admin,
				Method: http.MethodGet,
				Path:   path,
			}, &adminGot)
			require.Equal(t, http.StatusOK, adminRsp.Response.StatusCode, "body: %s", adminRsp.Body)
			require.True(t, legacyHasLogin(adminGot, hiddenLogin), "server admin legacy response: %#v", adminGot)
		})
	}
}

func teamMemberNames(t *testing.T, obj *unstructured.Unstructured) []string {
	t.Helper()
	raw, _, err := unstructured.NestedSlice(obj.Object, "spec", "members")
	require.NoError(t, err)
	names := make([]string, 0, len(raw))
	for _, item := range raw {
		member, ok := item.(map[string]interface{})
		require.True(t, ok, "member entry type %T", item)
		name, _, err := unstructured.NestedString(member, "name")
		require.NoError(t, err)
		names = append(names, name)
	}
	return names
}

func requireMember(t *testing.T, obj *unstructured.Unstructured, uid, permission string, external bool) {
	t.Helper()
	raw, _, err := unstructured.NestedSlice(obj.Object, "spec", "members")
	require.NoError(t, err)
	for _, item := range raw {
		member, ok := item.(map[string]interface{})
		require.True(t, ok)
		name, _, err := unstructured.NestedString(member, "name")
		require.NoError(t, err)
		if name != uid {
			continue
		}
		gotPerm, _, err := unstructured.NestedString(member, "permission")
		require.NoError(t, err)
		require.Equal(t, permission, gotPerm)
		gotExternal, _, err := unstructured.NestedBool(member, "external")
		require.NoError(t, err)
		require.Equal(t, external, gotExternal)
		return
	}
	require.Failf(t, "missing member", "user %s not in %#v", uid, raw)
}

func getTeamMembers(t *testing.T, helper *apis.K8sTestHelper, user apis.User, namespace, teamName string) teamMembersResponse {
	t.Helper()
	path := fmt.Sprintf("/apis/iam.grafana.app/v0alpha1/namespaces/%s/teams/%s/members", namespace, teamName)
	var res teamMembersResponse
	rsp := apis.DoRequest(helper, apis.RequestParams{
		User:   user,
		Method: http.MethodGet,
		Path:   path,
	}, &res)
	require.Equal(t, http.StatusOK, rsp.Response.StatusCode, "body: %s", rsp.Body)
	return res
}

func legacyHasLogin(members []team.TeamMemberDTO, login string) bool {
	for _, member := range members {
		if member.Login == login {
			return true
		}
	}
	return false
}
