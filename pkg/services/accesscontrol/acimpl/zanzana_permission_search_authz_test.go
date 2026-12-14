package acimpl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/api"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	permSearchOrgID = int64(1)

	// Caller may read permissions only for this account.
	permSearchAllowedUserID  = int64(2)
	permSearchAllowedUserUID = "allowed-user"

	// Caller may read this account (users:read) but not its permission grants.
	permSearchOtherUserID  = int64(3)
	permSearchOtherUserUID = "other-user"

	// Caller may neither read this account nor its permission grants.
	permSearchHiddenUserID  = int64(4)
	permSearchHiddenUserUID = "hidden-user"

	// Service accounts are omitted from user search; a namespaced id still addresses them.
	permSearchServiceAccountID  = int64(5)
	permSearchServiceAccountUID = "other-service-account"
)

const (
	allowedLegacyScope = "dashboards:uid:allowed-legacy"
	otherZanzanaItem   = "other-user-dashboard"
	hiddenZanzanaItem  = "hidden-user-dashboard"
	serviceZanzanaItem = "other-service-account-dashboard"
)

// usersReadDirectory applies the same users:read filter as the legacy user
// search store, and omits service accounts the way that query does.
type usersReadDirectory struct {
	usertest.FakeUserService
	users []directoryUser
}

type directoryUser struct {
	id             int64
	uid            string
	serviceAccount bool
}

func (d *usersReadDirectory) Search(_ context.Context, query *user.SearchUsersQuery) (*user.SearchUserQueryResult, error) {
	acFilter, err := accesscontrol.Filter(query.SignedInUser, "u.id", "global.users:id:", accesscontrol.ActionUsersRead)
	if err != nil {
		return nil, err
	}

	matched := make([]*user.UserSearchHitDTO, 0)
	if acFilter.AllowsAllRecords() {
		for _, u := range d.users {
			if u.serviceAccount {
				continue
			}
			matched = append(matched, &user.UserSearchHitDTO{ID: u.id, UID: u.uid})
		}
	} else if len(acFilter.Args) > 0 {
		allowed := map[int64]struct{}{}
		for _, arg := range acFilter.Args {
			switch id := arg.(type) {
			case int64:
				allowed[id] = struct{}{}
			case int:
				allowed[int64(id)] = struct{}{}
			}
		}
		for _, u := range d.users {
			if u.serviceAccount {
				continue
			}
			if _, ok := allowed[u.id]; ok {
				matched = append(matched, &user.UserSearchHitDTO{ID: u.id, UID: u.uid})
			}
		}
	}

	page := query.Page
	if page < 1 {
		page = 1
	}
	start := 0
	if query.Limit > 0 {
		start = (page - 1) * query.Limit
		if start > len(matched) {
			start = len(matched)
		}
	}
	end := len(matched)
	if query.Limit > 0 && start+query.Limit < end {
		end = start + query.Limit
	}

	return &user.SearchUserQueryResult{
		Users:      matched[start:end],
		TotalCount: int64(len(matched)),
		Page:       page,
		PerPage:    query.Limit,
	}, nil
}

func (d *usersReadDirectory) GetByID(_ context.Context, query *user.GetUserByIDQuery) (*user.User, error) {
	for _, u := range d.users {
		if u.id == query.ID {
			return &user.User{ID: u.id, UID: u.uid, IsServiceAccount: u.serviceAccount}, nil
		}
	}
	return nil, user.ErrUserNotFound
}

// grantsBySubjectClient returns the Zanzana list items stored for the requested subject.
type grantsBySubjectClient struct {
	fakeZanzanaClient
	mu    sync.Mutex
	items map[string][]string
}

func (c *grantsBySubjectClient) List(_ context.Context, req *authzv1.ListRequest) (*authzv1.ListResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	items := append([]string(nil), c.items[req.Subject]...)
	return &authzv1.ListResponse{Items: items}, nil
}

func permSearchCaller(perms map[string][]string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID: 1,
		OrgID:  permSearchOrgID,
		Login:  "limited-reader",
		Permissions: map[int64]map[string][]string{
			permSearchOrgID: perms,
		},
	}
}

func limitedPermissionReader() *user.SignedInUser {
	return permSearchCaller(map[string][]string{
		accesscontrol.ActionUsersPermissionsRead: {accesscontrol.Scope("users", "id", "2")},
		accesscontrol.ActionUsersRead: {
			accesscontrol.Scope("global.users", "id", "2"),
			accesscontrol.Scope("global.users", "id", "3"),
		},
	})
}

func newPermissionSearchHarness(t *testing.T) (*Service, *usersReadDirectory, *webtest.Server) {
	t.Helper()

	directory := &usersReadDirectory{
		users: []directoryUser{
			{id: permSearchAllowedUserID, uid: permSearchAllowedUserUID},
			{id: permSearchOtherUserID, uid: permSearchOtherUserUID},
			{id: permSearchHiddenUserID, uid: permSearchHiddenUserUID},
			{id: permSearchServiceAccountID, uid: permSearchServiceAccountUID, serviceAccount: true},
		},
	}
	zClient := &grantsBySubjectClient{
		items: map[string][]string{
			authlib.NewTypeID(authlib.TypeUser, permSearchAllowedUserUID):              {"allowed-user-dashboard"},
			authlib.NewTypeID(authlib.TypeUser, permSearchOtherUserUID):                {otherZanzanaItem},
			authlib.NewTypeID(authlib.TypeUser, permSearchHiddenUserUID):               {hiddenZanzanaItem},
			authlib.NewTypeID(authlib.TypeServiceAccount, permSearchServiceAccountUID): {serviceZanzanaItem},
		},
	}
	store := &actest.FakeStore{
		ExpectedUsersRoles: map[int64][]string{
			permSearchAllowedUserID:    {"Viewer"},
			permSearchOtherUserID:      {"Viewer"},
			permSearchHiddenUserID:     {"Viewer"},
			permSearchServiceAccountID: {"Viewer"},
		},
		ExpectedUsersPermissions: map[int64][]accesscontrol.Permission{
			permSearchAllowedUserID: {{Action: "dashboards:read", Scope: allowedLegacyScope}},
			permSearchOtherUserID:   {{Action: "dashboards:read", Scope: "dashboards:uid:other-legacy"}},
			permSearchHiddenUserID:  {{Action: "dashboards:read", Scope: "dashboards:uid:hidden-legacy"}},
		},
	}

	svc := setupServiceWithFakeStore(t, store, zClient, directory)
	accessAPI := api.NewAccessControlAPI(routing.NewRouteRegister(), ProvideAccessControlTest(), svc, directory)
	accessAPI.RegisterAPIEndpoints()
	server := webtest.NewServer(t, accessAPI.RouteRegister)
	return svc, directory, server
}

func permissionSearch(t *testing.T, server *webtest.Server, caller *user.SignedInUser, rawQuery string) (int, map[int64]map[string][]string, string) {
	t.Helper()

	req := server.NewGetRequest("/api/access-control/users/permissions/search?" + rawQuery)
	webtest.RequestWithSignedInUser(req, caller)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, res.Body.Close()) }()

	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	if res.StatusCode != http.StatusOK {
		return res.StatusCode, nil, string(body)
	}
	var output map[int64]map[string][]string
	require.NoError(t, json.Unmarshal(body, &output))
	return res.StatusCode, output, string(body)
}

func responseContains(output map[int64]map[string][]string, fragment string) bool {
	for _, actions := range output {
		for action, scopes := range actions {
			if strings.Contains(action, fragment) {
				return true
			}
			for _, scope := range scopes {
				if strings.Contains(scope, fragment) {
					return true
				}
			}
		}
	}
	return false
}

func TestPermissionSearch_ZanzanaMergeHidesUnauthorizedGrants(t *testing.T) {
	svc, directory, server := newPermissionSearchHarness(t)
	caller := limitedPermissionReader()

	readable, err := directory.Search(context.Background(), &user.SearchUsersQuery{
		SignedInUser: caller,
		OrgID:        permSearchOrgID,
		Page:         1,
		Limit:        500,
	})
	require.NoError(t, err)
	readableIDs := map[int64]string{}
	for _, u := range readable.Users {
		readableIDs[u.ID] = u.UID
	}
	require.Contains(t, readableIDs, permSearchOtherUserID, "users:read must select the account whose grants must stay hidden")
	require.NotContains(t, readableIDs, permSearchHiddenUserID)
	require.NotContains(t, readableIDs, permSearchServiceAccountID)

	queries := []string{
		"actionPrefix=dashboards",
		"action=dashboards:read",
		"action=folders:read",
		"actionPrefix=folders",
	}
	for _, rawQuery := range queries {
		t.Run(rawQuery, func(t *testing.T) {
			status, output, body := permissionSearch(t, server, caller, rawQuery)
			require.Equal(t, http.StatusOK, status)
			require.Contains(t, output, permSearchAllowedUserID)
			require.Contains(t, output[permSearchAllowedUserID]["dashboards:read"], allowedLegacyScope)

			require.NotContains(t, output, permSearchOtherUserID)
			require.NotContains(t, output, permSearchHiddenUserID)
			require.NotContains(t, output, permSearchServiceAccountID)
			require.NotContains(t, body, otherZanzanaItem)
			require.NotContains(t, body, hiddenZanzanaItem)
			require.NotContains(t, body, serviceZanzanaItem)
			require.NotContains(t, body, "other-legacy")
			require.NotContains(t, body, "hidden-legacy")
		})
	}

	// A namespaced id selects one account. Zanzana grants for an account outside
	// users.permissions:read must not be added to that account's result.
	t.Run("namespaced service account", func(t *testing.T) {
		_, _, body := permissionSearch(t, server, caller, "namespacedId=service-account:5&action=dashboards:read")
		require.NotContains(t, body, serviceZanzanaItem)
	})

	t.Run("namespaced user outside permissions read", func(t *testing.T) {
		_, _, body := permissionSearch(t, server, caller, "namespacedId=user:3&action=dashboards:read")
		require.NotContains(t, body, otherZanzanaItem)
	})

	t.Run("service search without http", func(t *testing.T) {
		got, err := svc.SearchUsersPermissions(context.Background(), caller, accesscontrol.SearchOptions{ActionPrefix: "dashboards"})
		require.NoError(t, err)
		require.Contains(t, got, permSearchAllowedUserID)
		require.NotContains(t, got, permSearchOtherUserID)
		for _, perms := range got {
			for _, perm := range perms {
				require.NotContains(t, perm.Scope, otherZanzanaItem)
				require.NotContains(t, perm.Scope, hiddenZanzanaItem)
			}
		}
	})

	t.Run("wildcard permissions read still returns readable accounts", func(t *testing.T) {
		broad := permSearchCaller(map[string][]string{
			accesscontrol.ActionUsersPermissionsRead: {accesscontrol.ScopeUsersAll},
			accesscontrol.ActionUsersRead: {
				accesscontrol.Scope("global.users", "id", "2"),
				accesscontrol.Scope("global.users", "id", "3"),
			},
		})
		status, output, _ := permissionSearch(t, server, broad, "actionPrefix=dashboards")
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, output, permSearchOtherUserID)
		require.True(t, responseContains(output, otherZanzanaItem))
		require.False(t, responseContains(output, hiddenZanzanaItem))
	})
}
