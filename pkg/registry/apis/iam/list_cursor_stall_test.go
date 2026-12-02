package iam

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	authlib "github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/iam/common"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/registry/apis/iam/serviceaccount"
	"github.com/grafana/grafana/pkg/registry/apis/iam/team"
	"github.com/grafana/grafana/pkg/registry/apis/iam/user"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	sa "github.com/grafana/grafana/pkg/services/serviceaccounts"
	teamsvc "github.com/grafana/grafana/pkg/services/team"
	usersvc "github.com/grafana/grafana/pkg/services/user"
)

const listNamespace = "stacks-1"

// pageByID reproduces the cursor in legacySQLStore.ListTeams, queryUsers, and
// ListServiceAccounts. The SQL templates select id >= continue (the predicate
// is omitted when the token is 0), order by id, and limit to the requested
// page plus one. The extra row is removed and its id is the next continue token.
func pageByID(ids []int64, p common.Pagination) (kept []int64, cont int64) {
	limit := p.Limit
	if limit < 1 {
		limit = common.DefaultListLimit
	}
	limit++
	matched := make([]int64, 0, limit)
	for _, id := range ids {
		if p.Continue != 0 && id < p.Continue {
			continue
		}
		matched = append(matched, id)
		if int64(len(matched)) >= limit {
			break
		}
	}
	if len(matched) > int(limit)-1 {
		cont = matched[len(matched)-1]
		matched = matched[:len(matched)-1]
	}
	return matched, cont
}

type cursorLog struct {
	counts    map[int64]int
	calls     int
	namespace string
}

func (c *cursorLog) use(ns string, cont int64) error {
	if c.counts == nil {
		c.counts = map[int64]int{}
	}
	c.calls++
	c.namespace = ns
	c.counts[cont]++
	if c.counts[cont] > 1 {
		return fmt.Errorf("continue token %d was queried again", cont)
	}
	if c.calls > 6 {
		return fmt.Errorf("list issued %d queries", c.calls)
	}
	return nil
}

type idRow struct {
	id  int64
	uid string
}

type pagingIdentityStore struct {
	legacy.LegacyIdentityStore
	rows []idRow
	log  *cursorLog
}

func (s *pagingIdentityStore) page(ns authlib.NamespaceInfo, p common.Pagination) ([]idRow, int64, error) {
	if err := s.log.use(ns.Value, p.Continue); err != nil {
		return nil, 0, err
	}
	ids := make([]int64, len(s.rows))
	byID := make(map[int64]idRow, len(s.rows))
	for i, row := range s.rows {
		ids[i] = row.id
		byID[row.id] = row
	}
	kept, cont := pageByID(ids, p)
	out := make([]idRow, len(kept))
	for i, id := range kept {
		out[i] = byID[id]
	}
	return out, cont, nil
}

func (s *pagingIdentityStore) ListTeams(_ context.Context, ns authlib.NamespaceInfo, q legacy.ListTeamQuery) (*legacy.ListTeamResult, error) {
	rows, cont, err := s.page(ns, q.Pagination)
	if err != nil {
		return nil, err
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	teams := make([]teamsvc.Team, len(rows))
	for i, row := range rows {
		teams[i] = teamsvc.Team{ID: row.id, UID: row.uid, Name: row.uid, OrgID: ns.OrgID, Created: now, Updated: now}
	}
	return &legacy.ListTeamResult{Teams: teams, Continue: cont}, nil
}

func (s *pagingIdentityStore) ListTeamBindings(context.Context, authlib.NamespaceInfo, legacy.ListTeamBindingsQuery) (*legacy.ListTeamBindingsResult, error) {
	return &legacy.ListTeamBindingsResult{}, nil
}

func (s *pagingIdentityStore) ListUsers(_ context.Context, ns authlib.NamespaceInfo, q legacy.ListUserQuery) (*legacy.ListUserResult, error) {
	rows, cont, err := s.page(ns, q.Pagination)
	if err != nil {
		return nil, err
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	items := make([]common.UserWithRole, len(rows))
	for i, row := range rows {
		items[i] = common.UserWithRole{User: usersvc.User{ID: row.id, UID: row.uid, Login: row.uid, Created: now, Updated: now, LastSeenAt: now}}
	}
	return &legacy.ListUserResult{Items: items, Continue: cont}, nil
}

func (s *pagingIdentityStore) ListServiceAccounts(_ context.Context, ns authlib.NamespaceInfo, q legacy.ListServiceAccountsQuery) (*legacy.ListServiceAccountResult, error) {
	rows, cont, err := s.page(ns, q.Pagination)
	if err != nil {
		return nil, err
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	items := make([]legacy.ServiceAccount, len(rows))
	for i, row := range rows {
		items[i] = legacy.ServiceAccount{ID: row.id, UID: row.uid, Name: row.uid, Created: now, Updated: now}
	}
	return &legacy.ListServiceAccountResult{Items: items, Continue: cont}, nil
}

func restrictedClient(resource, action string) authlib.AccessClient {
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	return accesscontrol.NewLegacyAccessClient(ac, accesscontrol.ResourceAuthorizerOptions{
		Resource: resource,
		Attr:     "uid",
		Mapping:  map[string]string{utils.VerbList: action},
	})
}

func viewerContext(action, allowedUID string) context.Context {
	ident := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: listNamespace,
		Permissions: map[int64]map[string][]string{
			1: {action: {accesscontrol.Scope(actionScopeResource(action), "uid", allowedUID)}},
		},
	}
	return request.WithNamespace(identity.WithRequester(context.Background(), ident), listNamespace)
}

// actionScopeResource is the resource segment of the scope the list filter
// checks. It matches the RBAC translation used for these APIs (teams:uid,
// users:uid, serviceaccounts:uid) after id scopes have been resolved to uids.
func actionScopeResource(action string) string {
	switch action {
	case accesscontrol.ActionTeamsRead:
		return "teams"
	case accesscontrol.ActionOrgUsersRead:
		return "users"
	case sa.ActionRead:
		return "serviceaccounts"
	default:
		return ""
	}
}

func hiddenThenVisible() []idRow {
	return []idRow{{id: 10, uid: "hidden-a"}, {id: 20, uid: "hidden-b"}, {id: 30, uid: "visible"}}
}

func TestLegacyListsDoNotReuseHiddenContinueToken(t *testing.T) {
	tracer := noop.NewTracerProvider().Tracer("iam-list-cursor")
	opts := &internalversion.ListOptions{Limit: 1}

	cases := []struct {
		name      string
		resource  string
		action    string
		authorize func(authlib.AccessClient) authorizer.Authorizer
		list      func(ctx context.Context, store *pagingIdentityStore, client authlib.AccessClient) (names []string, continueToken string, err error)
	}{
		{
			name:      "teams",
			resource:  iamv0.TeamResourceInfo.GroupResource().Resource,
			action:    accesscontrol.ActionTeamsRead,
			authorize: newTeamAuthorizer,
			list: func(ctx context.Context, store *pagingIdentityStore, client authlib.AccessClient) ([]string, string, error) {
				obj, err := team.NewLegacyStore(store, client, tracer, nil).List(ctx, opts)
				if err != nil {
					return nil, "", err
				}
				list := obj.(*iamv0.TeamList)
				names := make([]string, len(list.Items))
				for i := range list.Items {
					names[i] = list.Items[i].Name
				}
				return names, list.Continue, nil
			},
		},
		{
			name:      "users",
			resource:  iamv0.UserResourceInfo.GroupResource().Resource,
			action:    accesscontrol.ActionOrgUsersRead,
			authorize: newUserAuthorizer,
			list: func(ctx context.Context, store *pagingIdentityStore, client authlib.AccessClient) ([]string, string, error) {
				obj, err := user.NewLegacyStore(store, client, tracer).List(ctx, opts)
				if err != nil {
					return nil, "", err
				}
				list := obj.(*iamv0.UserList)
				names := make([]string, len(list.Items))
				for i := range list.Items {
					names[i] = list.Items[i].Name
				}
				return names, list.Continue, nil
			},
		},
		{
			name:      "serviceaccounts",
			resource:  iamv0.ServiceAccountResourceInfo.GroupResource().Resource,
			action:    sa.ActionRead,
			authorize: newServiceAccountAuthorizer,
			list: func(ctx context.Context, store *pagingIdentityStore, client authlib.AccessClient) ([]string, string, error) {
				obj, err := serviceaccount.NewLegacyStore(store, client, tracer).List(ctx, opts)
				if err != nil {
					return nil, "", err
				}
				list := obj.(*iamv0.ServiceAccountList)
				names := make([]string, len(list.Items))
				for i := range list.Items {
					names[i] = list.Items[i].Name
				}
				return names, list.Continue, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := viewerContext(tc.action, "visible")
			// A nameless list is allowed for any signed-in caller. Per-item
			// filtering happens in the legacy store, which is what stalls.
			decision, _, err := tc.authorize(denyingAccessClient{}).Authorize(ctx, authorizer.AttributesRecord{
				ResourceRequest: true,
				APIGroup:        iamv0.TeamResourceInfo.GroupResource().Group,
				Resource:        tc.resource,
				Verb:            utils.VerbList,
				Namespace:       listNamespace,
			})
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionAllow, decision)

			log := &cursorLog{}
			store := &pagingIdentityStore{rows: hiddenThenVisible(), log: log}
			client := restrictedClient(tc.resource, tc.action)
			names, token, err := tc.list(ctx, store, client)
			require.NoError(t, err)
			require.Equal(t, []string{"visible"}, names)
			require.Empty(t, token)
			require.Equal(t, listNamespace, log.namespace)
			require.Equal(t, 3, log.calls)
		})
	}
}

// denyingAccessClient refuses every Check. A nameless list must still be
// allowed, because that decision is made before per-item filtering.
type denyingAccessClient struct{}

func (denyingAccessClient) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: false}, nil
}

func (denyingAccessClient) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(string, string) bool { return false }, authlib.NoopZookie{}, nil
}

func (denyingAccessClient) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, nil
}
