package orgimpl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	iamuser "github.com/grafana/grafana/pkg/registry/apis/iam/user"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationHiddenUserConfiguredSpellingDoesNotDiscloseAccount covers the
// organization user list and the identity check that list, team, and permission
// responses use. User creation stores a lowercase login. The hidden_users value
// is the spelling an administrator typed for that same account. An organization
// administrator, who is not a Grafana server administrator, must not receive
// the account. A Grafana server administrator and the account itself still see it.
func TestIntegrationHiddenUserConfiguredSpellingDoesNotDiscloseAccount(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore, cfg := db.InitTestDBWithCfg(t)
	// Create joins the requested organization only when auto-assign is on.
	// Otherwise each new user is placed in a new organization and the list is empty.
	cfg.AutoAssignOrg = true
	parsed, err := setting.NewCfgFromBytes([]byte(`
[users]
hidden_users = CaseHidden, RenamedHidden
`))
	require.NoError(t, err)
	cfg.HiddenUsers = parsed.HiddenUsers

	orgSvc, userSvc := createOrgAndUserSvc(t, sqlStore, cfg)
	ctx := context.Background()

	organization, err := orgSvc.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "hidden user org"})
	require.NoError(t, err)

	createdHidden, err := userSvc.Create(ctx, &user.CreateUserCommand{
		Login:          "CaseHidden",
		Email:          "CaseHidden@Example.com",
		Name:           "Hidden Person",
		OrgID:          organization.ID,
		DefaultOrgRole: string(org.RoleEditor),
	})
	require.NoError(t, err)
	visible, err := userSvc.Create(ctx, &user.CreateUserCommand{
		Login:          "plainviewer",
		Email:          "plainviewer@example.com",
		Name:           "Plain Viewer",
		OrgID:          organization.ID,
		DefaultOrgRole: string(org.RoleViewer),
	})
	require.NoError(t, err)
	orgAdminUser, err := userSvc.Create(ctx, &user.CreateUserCommand{
		Login:          "org-admin",
		Email:          "org-admin@example.com",
		Name:           "Org Admin",
		OrgID:          organization.ID,
		DefaultOrgRole: string(org.RoleAdmin),
	})
	require.NoError(t, err)

	stored, err := userSvc.GetByID(ctx, &user.GetUserByIDQuery{ID: createdHidden.ID})
	require.NoError(t, err)

	orgAdmin := orgUserReader(organization.ID, orgAdminUser, false)
	serverAdmin := orgUserReader(organization.ID, orgAdminUser, true)
	serverAdmin.Login = "server-admin"
	self := orgUserReader(organization.ID, stored, false)

	t.Run("organization administrator list hides the account", func(t *testing.T) {
		result := searchOrgUsers(t, orgSvc, organization.ID, orgAdmin)
		requireAccountAbsent(t, result, stored.ID)
		requireAccountPresent(t, result, visible.ID)
	})

	t.Run("server administrator list still returns the account", func(t *testing.T) {
		result := searchOrgUsers(t, orgSvc, organization.ID, serverAdmin)
		account := requireAccountPresent(t, result, stored.ID)
		require.NotEmpty(t, account.Login)
		require.NotEmpty(t, account.Email)
		require.NotEmpty(t, account.Name)
		require.NotEmpty(t, account.Role)
	})

	t.Run("the account still sees itself", func(t *testing.T) {
		result := searchOrgUsers(t, orgSvc, organization.ID, self)
		requireAccountPresent(t, result, stored.ID)
	})

	t.Run("identity check hides the stored login from an organization administrator", func(t *testing.T) {
		require.True(t, dtos.IsHiddenUser(stored.Login, orgAdmin, cfg))
		require.False(t, dtos.IsHiddenUser(stored.Login, serverAdmin, cfg))
		require.False(t, dtos.IsHiddenUser(stored.Login, self, cfg))
		require.False(t, dtos.IsHiddenUser(visible.Login, orgAdmin, cfg))
	})

	require.NoError(t, userSvc.Update(ctx, &user.UpdateUserCommand{
		UserID: stored.ID,
		Login:  "RenamedHidden",
		Email:  "RenamedHidden@Example.com",
		Name:   "Hidden Person",
	}))
	renamed, err := userSvc.GetByID(ctx, &user.GetUserByIDQuery{ID: stored.ID})
	require.NoError(t, err)
	renamedSelf := orgUserReader(organization.ID, renamed, false)

	t.Run("organization administrator list hides the account after its login is updated", func(t *testing.T) {
		result := searchOrgUsers(t, orgSvc, organization.ID, orgAdmin)
		requireAccountAbsent(t, result, renamed.ID)
		requireAccountPresent(t, result, visible.ID)
	})

	t.Run("the renamed account still sees itself", func(t *testing.T) {
		result := searchOrgUsers(t, orgSvc, organization.ID, renamedSelf)
		requireAccountPresent(t, result, renamed.ID)
	})

	client := iamuser.NewUserLegacySearchClient(orgSvc, tracing.InitializeTracerForTest(), cfg)
	searchReq := &resourcepb.ResourceSearchRequest{
		Limit: 50,
		Page:  1,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{Namespace: "default"},
		},
		Fields: []string{resource.SEARCH_FIELD_TITLE, "email", "login", "role"},
	}

	t.Run("legacy user search hides the account from an organization administrator", func(t *testing.T) {
		resp := legacySearch(t, client, orgAdmin, searchReq)
		requireLegacyAccountAbsent(t, resp, renamed)
		requireLegacyAccountPresent(t, resp, visible.Email)
	})

	t.Run("legacy user search still returns the account to a server administrator", func(t *testing.T) {
		resp := legacySearch(t, client, serverAdmin, searchReq)
		requireLegacyAccountPresent(t, resp, renamed.Email)
	})

	t.Run("legacy user search still returns the account to itself", func(t *testing.T) {
		resp := legacySearch(t, client, renamedSelf, searchReq)
		requireLegacyAccountPresent(t, resp, renamed.Email)
	})
}

func orgUserReader(orgID int64, account *user.User, serverAdmin bool) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:         account.ID,
		Login:          account.Login,
		OrgID:          orgID,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: serverAdmin,
		Permissions: map[int64]map[string][]string{
			orgID: {accesscontrol.ActionOrgUsersRead: {accesscontrol.ScopeUsersAll}},
		},
	}
}

func searchOrgUsers(t *testing.T, orgSvc org.Service, orgID int64, requester *user.SignedInUser) *org.SearchOrgUsersQueryResult {
	t.Helper()
	result, err := orgSvc.SearchOrgUsers(context.Background(), &org.SearchOrgUsersQuery{
		OrgID:              orgID,
		User:               requester,
		ExcludeHiddenUsers: true,
	})
	require.NoError(t, err)
	return result
}

func requireAccountAbsent(t *testing.T, result *org.SearchOrgUsersQueryResult, userID int64) {
	t.Helper()
	for _, account := range result.OrgUsers {
		if account.UserID == userID {
			t.Fatalf("organization user list included hidden account login=%q email=%q name=%q role=%q", account.Login, account.Email, account.Name, account.Role)
		}
	}
}

func requireAccountPresent(t *testing.T, result *org.SearchOrgUsersQueryResult, userID int64) *org.OrgUserDTO {
	t.Helper()
	for _, account := range result.OrgUsers {
		if account.UserID == userID {
			return account
		}
	}
	t.Fatalf("organization user list did not include user %d", userID)
	return nil
}

func legacySearch(t *testing.T, client *iamuser.UserLegacySearchClient, requester identity.Requester, req *resourcepb.ResourceSearchRequest) *resourcepb.ResourceSearchResponse {
	t.Helper()
	resp, err := client.Search(identity.WithRequester(context.Background(), requester), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotNil(t, resp.Results)
	return resp
}

func requireLegacyAccountAbsent(t *testing.T, resp *resourcepb.ResourceSearchResponse, account *user.User) {
	t.Helper()
	for _, row := range resp.Results.Rows {
		for _, cell := range row.Cells {
			text := string(cell)
			if text == account.Login || text == account.Email || text == account.Name {
				t.Fatalf("legacy user search included hidden account field %q", text)
			}
		}
	}
}

func requireLegacyAccountPresent(t *testing.T, resp *resourcepb.ResourceSearchResponse, email string) {
	t.Helper()
	for _, row := range resp.Results.Rows {
		for _, cell := range row.Cells {
			if string(cell) == email {
				return
			}
		}
	}
	t.Fatalf("legacy user search did not include %q", email)
}
