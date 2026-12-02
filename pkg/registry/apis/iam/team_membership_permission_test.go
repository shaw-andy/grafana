package iam

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/registry/apis/iam/team"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/sqlstore/session"
	teamsvc "github.com/grafana/grafana/pkg/services/team"
)

// TestTeamMembershipRequiresPermissionsWrite locks the legacy split between
// team metadata (teams:write / teams:create) and membership or IdP group
// mapping (teams.permissions:write on the team that is actually written).
func TestTeamMembershipRequiresPermissionsWrite(t *testing.T) {
	const (
		teamA    = "team-a"
		teamB    = "team-b"
		userA    = "user-a"
		userB    = "user-b"
		groupOld = "kept-group"
		groupNew = "mapped-group"
	)

	t.Run("metadata update with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Old title", "old@example.com", nil, nil)
		obj := h.teamObject(teamA, "New title", "new@example.com", nil, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.NoError(t, err)
		h.requireTeamWrite(t, teamA, "New title", "new@example.com", nil, nil, nil)
	})

	t.Run("metadata update keeps existing members and groups with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Old title", "old@example.com", []seedMember{{uid: userA, permission: teamsvc.PermissionTypeMember}}, []string{groupOld})
		obj := h.teamObject(teamA, "New title", "new@example.com", []iamv0.TeamTeamMember{member(userA, iamv0.TeamTeamPermissionMember)}, []string{groupOld})

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.NoError(t, err)
		h.requireTeamWrite(t, teamA, "New title", "new@example.com", nil, nil, []string{groupOld})
	})

	t.Run("update that adds a member is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)
		obj := h.teamObject(teamA, "Title", "a@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionMember)}, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("patch that adds a member is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)
		obj := h.teamObject(teamA, "Title", "a@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionAdmin)}, nil)

		err := h.authorizedUpdate(t, utils.VerbPatch, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("update that changes a member permission is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", []seedMember{{uid: userA, permission: teamsvc.PermissionTypeMember}}, nil)
		obj := h.teamObject(teamA, "Title", "a@example.com", []iamv0.TeamTeamMember{member(userA, iamv0.TeamTeamPermissionAdmin)}, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("update that removes a member is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", []seedMember{{uid: userA, permission: teamsvc.PermissionTypeMember}}, nil)
		obj := h.teamObject(teamA, "Title", "a@example.com", nil, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("update that rewrites external groups is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, []string{groupOld})
		obj := h.teamObject(teamA, "Title", "a@example.com", nil, []string{groupNew})

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
		require.Equal(t, []string{groupOld}, h.groups.byUID[teamA])
	})

	t.Run("permissions write on a different team does not allow member changes", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA), grantPermissions(teamB))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)
		h.seedTeam(teamB, "Other", "b@example.com", nil, nil)
		obj := h.teamObject(teamA, "Title", "a@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionMember)}, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("member write is refused when the stored object is not the authorized team", func(t *testing.T) {
		// teams:write and teams.permissions:write are both held on team-a, the
		// team named by the request. The object applied afterwards names team-b.
		h := newMembershipHarness(t, grantWrite(teamA), grantPermissions(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)
		h.seedTeam(teamB, "Other", "b@example.com", nil, nil)
		obj := h.teamObject(teamB, "Other", "b@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionAdmin)}, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
		require.Empty(t, h.backend.members[teamB])
	})

	t.Run("update adds a member when teams write and permissions write match that team", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA), grantPermissions(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)
		obj := h.teamObject(teamA, "Renamed", "a@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionMember)}, nil)

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.NoError(t, err)
		h.requireTeamWrite(t, teamA, "Renamed", "a@example.com", []string{userB}, nil, nil)
	})

	t.Run("update rewrites external groups when permissions write matches that team", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA), grantPermissions(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, []string{groupOld})
		obj := h.teamObject(teamA, "Title", "a@example.com", nil, []string{groupNew})

		err := h.authorizedUpdate(t, utils.VerbUpdate, teamA, obj)
		require.NoError(t, err)
		h.requireTeamWrite(t, teamA, "Title", "a@example.com", nil, nil, []string{groupNew})
	})

	t.Run("create without members or groups needs only teams create", func(t *testing.T) {
		h := newMembershipHarness(t, grantCreate())
		obj := h.teamObject(teamA, "Created", "c@example.com", nil, nil)

		err := h.authorizedCreate(t, obj)
		require.NoError(t, err)
		h.requireTeamCreate(t, teamA, nil, nil)
	})

	t.Run("create with members is denied with only teams create", func(t *testing.T) {
		h := newMembershipHarness(t, grantCreate())
		obj := h.teamObject(teamA, "Created", "c@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionAdmin)}, nil)

		err := h.authorizedCreate(t, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("create with external groups is denied with only teams create", func(t *testing.T) {
		h := newMembershipHarness(t, grantCreate())
		obj := h.teamObject(teamA, "Created", "c@example.com", nil, []string{groupNew})

		err := h.authorizedCreate(t, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("create with members is denied when permissions write names a different team", func(t *testing.T) {
		h := newMembershipHarness(t, grantCreate(), grantPermissions(teamB))
		obj := h.teamObject(teamA, "Created", "c@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionMember)}, nil)

		err := h.authorizedCreate(t, obj)
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("create with members succeeds when permissions write matches the created team", func(t *testing.T) {
		h := newMembershipHarness(t, grantCreate(), grantPermissions(teamA))
		obj := h.teamObject(teamA, "Created", "c@example.com", []iamv0.TeamTeamMember{member(userB, iamv0.TeamTeamPermissionMember)}, []string{groupNew})

		err := h.authorizedCreate(t, obj)
		require.NoError(t, err)
		h.requireTeamCreate(t, teamA, []string{userB}, []string{groupNew})
	})

	t.Run("add member is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)

		err := h.authorizedAddMember(t, teamA, userB, "member")
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("remove member is denied with only teams write", func(t *testing.T) {
		h := newMembershipHarness(t, grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", []seedMember{{uid: userA, permission: teamsvc.PermissionTypeMember}}, nil)

		err := h.authorizedRemoveMember(t, teamA, userA)
		require.Error(t, err)
		h.requireNoWrite(t)
		require.Contains(t, memberUIDs(h.backend.members[teamA]), userA)
	})

	t.Run("add member is allowed with only permissions write on that team", func(t *testing.T) {
		h := newMembershipHarness(t, grantPermissions(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)

		err := h.authorizedAddMember(t, teamA, userB, "admin")
		require.NoError(t, err)
		h.requireTeamWrite(t, teamA, "Title", "a@example.com", []string{userB}, nil, nil)
	})

	t.Run("remove member is allowed with only permissions write on that team", func(t *testing.T) {
		h := newMembershipHarness(t, grantPermissions(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", []seedMember{{uid: userA, permission: teamsvc.PermissionTypeMember}}, nil)

		err := h.authorizedRemoveMember(t, teamA, userA)
		require.NoError(t, err)
		require.NotContains(t, memberUIDs(h.backend.members[teamA]), userA)
	})

	t.Run("add member is denied when permissions write names a different team", func(t *testing.T) {
		h := newMembershipHarness(t, grantPermissions(teamB), grantWrite(teamA))
		h.seedTeam(teamA, "Title", "a@example.com", nil, nil)
		h.seedTeam(teamB, "Other", "b@example.com", nil, nil)

		err := h.authorizedAddMember(t, teamA, userB, "member")
		require.Error(t, err)
		h.requireNoWrite(t)
	})

	t.Run("add member does not write a team other than the one authorized", func(t *testing.T) {
		// The request is authorized for team-a. The stored object returned for
		// that name identifies team-b, which the caller cannot manage.
		h := newMembershipHarness(t, grantWrite(teamA), grantPermissions(teamA))
		h.seedTeam(teamB, "Other", "b@example.com", nil, nil)
		h.backend.alias[teamA] = teamB

		err := h.authorizedAddMember(t, teamA, userB, "member")
		require.Error(t, err)
		h.requireNoWrite(t)
		require.Empty(t, h.backend.members[teamB])
	})
}

type seedMember struct {
	uid        string
	permission teamsvc.PermissionType
}

type membershipHarness struct {
	t       *testing.T
	ctx     context.Context
	ns      string
	client  *mapperAccess
	authz   authorizer.Authorizer
	backend *teamBackend
	groups  *groupState
	store   *team.LegacyStore
}

func newMembershipHarness(t *testing.T, grants ...grant) *membershipHarness {
	t.Helper()
	ns := authlib.OrgNamespaceFormatter(1)
	client := &mapperAccess{grants: map[string]map[string]bool{}}
	for _, g := range grants {
		g.apply(client.grants)
	}
	backend := newTeamBackend()
	groups := &groupState{byUID: map[string][]string{}}
	store := team.NewLegacyStore(backend, client, noop.NewTracerProvider().Tracer("test"), groups)
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserUID:   "caller",
		Namespace: ns,
		OrgID:     1,
	})
	ctx = k8srequest.WithNamespace(ctx, ns)
	return &membershipHarness{
		t:       t,
		ctx:     ctx,
		ns:      ns,
		client:  client,
		authz:   newTeamAuthorizer(client),
		backend: backend,
		groups:  groups,
		store:   store,
	}
}

func (h *membershipHarness) seedTeam(uid, title, email string, members []seedMember, groups []string) {
	h.t.Helper()
	h.backend.teams[uid] = teamsvc.Team{
		ID:      int64(len(h.backend.teams) + 1),
		UID:     uid,
		OrgID:   1,
		Name:    title,
		Email:   email,
		Created: time.Unix(1_700_000_000, 0).UTC(),
		Updated: time.Unix(1_700_000_000, 0).UTC(),
	}
	for _, m := range members {
		h.backend.members[uid] = append(h.backend.members[uid], legacy.TeamMember{
			UID:        "binding-" + uid + "-" + m.uid,
			TeamUID:    uid,
			TeamID:     h.backend.teams[uid].ID,
			UserUID:    m.uid,
			UserID:     h.backend.userID(m.uid),
			Permission: m.permission,
			External:   false,
		})
	}
	if groups != nil {
		h.groups.byUID[uid] = append([]string(nil), groups...)
	}
}

func (h *membershipHarness) teamObject(uid, title, email string, members []iamv0.TeamTeamMember, groups []string) *iamv0.Team {
	return &iamv0.Team{
		ObjectMeta: metav1.ObjectMeta{Name: uid, Namespace: h.ns},
		Spec: iamv0.TeamSpec{
			Title:          title,
			Email:          email,
			Members:        members,
			ExternalGroups: groups,
		},
	}
}

func (h *membershipHarness) authorizedUpdate(t *testing.T, verb, authorizedName string, obj *iamv0.Team) error {
	t.Helper()
	if err := h.authorize(verb, "", authorizedName); err != nil {
		return err
	}
	before := h.backend.writes
	_, _, err := h.store.Update(h.ctx, authorizedName, rest.DefaultUpdatedObjectInfo(obj), nil, nil, false, &metav1.UpdateOptions{})
	if err != nil {
		require.Equal(t, before, h.backend.writes, "membership write landed before the request was refused")
	}
	return err
}

func (h *membershipHarness) authorizedCreate(t *testing.T, obj *iamv0.Team) error {
	t.Helper()
	if err := h.authorize(utils.VerbCreate, "", obj.Name); err != nil {
		return err
	}
	before := h.backend.writes
	_, err := h.store.Create(h.ctx, obj, nil, &metav1.CreateOptions{})
	if err != nil {
		require.Equal(t, before, h.backend.writes, "team create landed before the request was refused")
	}
	return err
}

func (h *membershipHarness) authorizedAddMember(t *testing.T, authorizedName, userUID, permission string) error {
	t.Helper()
	if err := h.authorize("connect", "addmember", authorizedName); err != nil {
		return err
	}
	return h.postMember(t, team.NewTeamAddMemberREST(h.store, noop.NewTracerProvider().Tracer("test")), authorizedName, iamv0.CreateTeamMemberRequestBody{
		Name:       userUID,
		Permission: permission,
	})
}

func (h *membershipHarness) authorizedRemoveMember(t *testing.T, authorizedName, userUID string) error {
	t.Helper()
	if err := h.authorize("connect", "removemember", authorizedName); err != nil {
		return err
	}
	return h.postMember(t, team.NewTeamRemoveMemberREST(h.store, noop.NewTracerProvider().Tracer("test")), authorizedName, iamv0.DeleteTeamMemberRequestBody{
		Name: userUID,
	})
}

func (h *membershipHarness) postMember(t *testing.T, storage rest.Connecter, name string, body any) error {
	t.Helper()
	before := h.backend.writes
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	responder := &recordingResponder{}
	handler, err := storage.Connect(h.ctx, name, nil, responder)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw)).WithContext(h.ctx)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if responder.err != nil {
		require.Equal(t, before, h.backend.writes, "membership write landed before the request was refused")
		return responder.err
	}
	if responder.code >= 400 {
		require.Equal(t, before, h.backend.writes, "membership write landed before the request was refused")
		return fmt.Errorf("member request failed with status %d", responder.code)
	}
	if !responder.called {
		return fmt.Errorf("member request produced no response")
	}
	return nil
}

func (h *membershipHarness) authorize(verb, subresource, name string) error {
	gr := iamv0.TeamResourceInfo.GroupResource()
	decision, reason, err := h.authz.Authorize(h.ctx, authorizer.AttributesRecord{
		ResourceRequest: true,
		Verb:            verb,
		APIGroup:        gr.Group,
		Resource:        gr.Resource,
		Subresource:     subresource,
		Namespace:       h.ns,
		Name:            name,
	})
	if err != nil {
		return err
	}
	if decision != authorizer.DecisionAllow {
		return fmt.Errorf("authorizer denied %s %s: %s", verb, name, reason)
	}
	return nil
}

func (h *membershipHarness) requireNoWrite(t *testing.T) {
	t.Helper()
	require.Zero(t, h.backend.writes)
}

func (h *membershipHarness) requireTeamWrite(t *testing.T, uid, title, email string, added []string, removed []string, groups []string) {
	t.Helper()
	require.NotEmpty(t, h.backend.updates)
	cmd := h.backend.updates[len(h.backend.updates)-1]
	require.Equal(t, uid, cmd.UID)
	require.Equal(t, title, cmd.Name)
	require.Equal(t, email, cmd.Email)
	require.ElementsMatch(t, added, createdUserUIDs(cmd.MemberCreates))
	require.ElementsMatch(t, removed, deletedMemberUIDs(cmd.MemberDeletes))
	require.Equal(t, groups, cmd.DesiredExternalGroups)
}

func (h *membershipHarness) requireTeamCreate(t *testing.T, uid string, added []string, groups []string) {
	t.Helper()
	require.NotEmpty(t, h.backend.creates)
	cmd := h.backend.creates[len(h.backend.creates)-1]
	require.Equal(t, uid, cmd.UID)
	require.ElementsMatch(t, added, createdUserUIDs(cmd.MemberCreates))
	require.Equal(t, groups, cmd.DesiredExternalGroups)
}

func memberUIDs(members []legacy.TeamMember) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.UserUID)
	}
	return out
}

func createdUserUIDs(members []legacy.CreateTeamMemberCommand) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.UserUID)
	}
	return out
}

func deletedMemberUIDs(members []legacy.DeleteTeamMemberCommand) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.UID)
	}
	return out
}

type grant struct {
	action string
	scope  string
}

func (g grant) apply(dst map[string]map[string]bool) {
	if dst[g.action] == nil {
		dst[g.action] = map[string]bool{}
	}
	dst[g.action][g.scope] = true
}

func teamMapping() rbac.Mapping {
	m, ok := rbac.NewMapperRegistry().Get(iamv0.TeamResourceInfo.GroupResource().Group, iamv0.TeamResourceInfo.GroupResource().Resource, "")
	if !ok {
		panic("teams mapping missing from rbac registry")
	}
	return m
}

func grantWrite(teamUID string) grant {
	action, ok := teamMapping().Action(utils.VerbUpdate)
	if !ok {
		panic("teams update action missing")
	}
	return grant{action: action, scope: teamMapping().Scope(teamUID)}
}

func grantCreate() grant {
	action, ok := teamMapping().Action(utils.VerbCreate)
	if !ok {
		panic("teams create action missing")
	}
	return grant{action: action, scope: ""}
}

func grantPermissions(teamUID string) grant {
	action, ok := teamMapping().Action(utils.VerbSetPermissions)
	if !ok {
		panic("teams set_permissions action missing")
	}
	return grant{action: action, scope: teamMapping().Scope(teamUID)}
}

// mapperAccess evaluates the authorizer's Check against the RBAC translation
// used by pkg/services/authz/rbac.Service. Grants are action -> scope, where
// an empty scope satisfies verbs that skip scope (teams create).
type mapperAccess struct {
	grants map[string]map[string]bool
}

func (m *mapperAccess) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	translation, ok := rbac.NewMapperRegistry().Get(req.Group, req.Resource, req.Subresource)
	if !ok {
		return authlib.CheckResponse{Allowed: false}, nil
	}
	action, ok := translation.Action(req.Verb)
	if !ok {
		return authlib.CheckResponse{Allowed: false}, nil
	}
	return authlib.CheckResponse{Allowed: allowMapped(translation, m.grants[action], req, folder)}, nil
}

func (m *mapperAccess) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(string, string) bool { return false }, authlib.NoopZookie{}, nil
}

func (m *mapperAccess) BatchCheck(context.Context, authlib.AuthInfo, authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return authlib.BatchCheckResponse{}, fmt.Errorf("batch check is not used by team membership writes")
}

// allowMapped follows Service.checkPermissionWithMapping for resources that
// do not inherit folder permissions. Teams set folderSupport to false.
func allowMapped(t rbac.Mapping, scopeMap map[string]bool, req authlib.CheckRequest, folder string) bool {
	if scopeMap == nil {
		scopeMap = map[string]bool{}
	}
	folderScoped := folder != "" && t.HasFolderSupport()
	if req.Name == "" && req.Verb != utils.VerbCreate && !folderScoped {
		if t.Scope("") == "*" {
			return scopeMap["*"]
		}
		return len(scopeMap) > 0
	}
	if t.SkipScope(req.Verb) {
		return scopeMap[""]
	}
	if !t.SkipWildcard() && scopeMap["*"] {
		return true
	}
	if req.Name != "" && scopeMap[t.Scope(req.Name)] {
		return true
	}
	return false
}

type recordingResponder struct {
	called bool
	err    error
	code   int
}

func (r *recordingResponder) Object(statusCode int, _ runtime.Object) {
	r.called = true
	r.code = statusCode
}

func (r *recordingResponder) Error(err error) {
	r.called = true
	r.err = err
}

type groupState struct {
	byUID map[string][]string
}

func (g *groupState) Validate([]string) error { return nil }

func (g *groupState) Reconcile(context.Context, *session.SessionTx, int64, int64, []string) error {
	return nil
}

func (g *groupState) ListByTeams(_ context.Context, _ int64, teamUIDs []string) (map[string][]string, error) {
	out := make(map[string][]string, len(teamUIDs))
	for _, uid := range teamUIDs {
		if groups, ok := g.byUID[uid]; ok {
			out[uid] = append([]string(nil), groups...)
		}
	}
	return out, nil
}

func (g *groupState) DeleteAll(context.Context, *session.SessionTx, int64, int64) error { return nil }

type teamBackend struct {
	legacy.LegacyIdentityStore
	teams   map[string]teamsvc.Team
	members map[string][]legacy.TeamMember
	users   map[string]int64
	alias   map[string]string
	creates []legacy.CreateTeamCommand
	updates []legacy.UpdateTeamCommand
	writes  int
	nextID  int64
}

func newTeamBackend() *teamBackend {
	return &teamBackend{
		teams:   map[string]teamsvc.Team{},
		members: map[string][]legacy.TeamMember{},
		users:   map[string]int64{},
		alias:   map[string]string{},
		nextID:  100,
	}
}

func (b *teamBackend) userID(uid string) int64 {
	if id, ok := b.users[uid]; ok {
		return id
	}
	b.nextID++
	b.users[uid] = b.nextID
	return b.nextID
}

func (b *teamBackend) resolveUID(uid string) string {
	if aliased, ok := b.alias[uid]; ok {
		return aliased
	}
	return uid
}

func (b *teamBackend) ListTeams(_ context.Context, _ authlib.NamespaceInfo, query legacy.ListTeamQuery) (*legacy.ListTeamResult, error) {
	uid := b.resolveUID(query.UID)
	found, ok := b.teams[uid]
	if !ok {
		return &legacy.ListTeamResult{}, nil
	}
	return &legacy.ListTeamResult{Teams: []teamsvc.Team{found}}, nil
}

func (b *teamBackend) ListTeamBindings(_ context.Context, _ authlib.NamespaceInfo, query legacy.ListTeamBindingsQuery) (*legacy.ListTeamBindingsResult, error) {
	uid := b.resolveUID(query.TeamUID)
	return &legacy.ListTeamBindingsResult{Bindings: append([]legacy.TeamMember(nil), b.members[uid]...)}, nil
}

func (b *teamBackend) GetUserInternalID(_ context.Context, _ authlib.NamespaceInfo, query legacy.GetUserInternalIDQuery) (*legacy.GetUserInternalIDResult, error) {
	return &legacy.GetUserInternalIDResult{ID: b.userID(query.UID)}, nil
}

func (b *teamBackend) GetTeamInternalID(_ context.Context, _ authlib.NamespaceInfo, query legacy.GetTeamInternalIDQuery) (*legacy.GetTeamInternalIDResult, error) {
	found, ok := b.teams[query.UID]
	if !ok {
		return nil, fmt.Errorf("team %s not found", query.UID)
	}
	return &legacy.GetTeamInternalIDResult{ID: found.ID}, nil
}

func (b *teamBackend) CreateTeam(_ context.Context, ns authlib.NamespaceInfo, cmd legacy.CreateTeamCommand) (*legacy.CreateTeamResult, error) {
	b.writes++
	b.creates = append(b.creates, cmd)
	b.nextID++
	created := teamsvc.Team{
		ID:      b.nextID,
		UID:     cmd.UID,
		OrgID:   ns.OrgID,
		Name:    cmd.Name,
		Email:   cmd.Email,
		Created: time.Unix(1_700_000_000, 0).UTC(),
		Updated: time.Unix(1_700_000_000, 0).UTC(),
	}
	b.teams[cmd.UID] = created
	for _, m := range cmd.MemberCreates {
		b.members[cmd.UID] = append(b.members[cmd.UID], legacy.TeamMember{
			UID:        m.UID,
			TeamUID:    cmd.UID,
			TeamID:     created.ID,
			UserUID:    m.UserUID,
			UserID:     m.UserID,
			Permission: m.Permission,
			External:   m.External,
		})
	}
	if cmd.ExternalGroupReconciler != nil {
		if err := cmd.ExternalGroupReconciler.Reconcile(context.Background(), nil, ns.OrgID, created.ID, cmd.DesiredExternalGroups); err != nil {
			return nil, err
		}
	}
	return &legacy.CreateTeamResult{Team: created}, nil
}

func (b *teamBackend) UpdateTeam(_ context.Context, ns authlib.NamespaceInfo, cmd legacy.UpdateTeamCommand) (*legacy.UpdateTeamResult, error) {
	b.writes++
	b.updates = append(b.updates, cmd)
	current, ok := b.teams[cmd.UID]
	if !ok {
		return nil, fmt.Errorf("team %s not found", cmd.UID)
	}
	current.Name = cmd.Name
	current.Email = cmd.Email
	current.Updated = time.Unix(1_700_000_100, 0).UTC()
	b.teams[cmd.UID] = current

	if len(cmd.MemberDeletes) > 0 {
		drop := map[string]bool{}
		for _, d := range cmd.MemberDeletes {
			drop[d.UID] = true
		}
		kept := make([]legacy.TeamMember, 0, len(b.members[cmd.UID]))
		for _, m := range b.members[cmd.UID] {
			if !drop[m.UID] {
				kept = append(kept, m)
			}
		}
		b.members[cmd.UID] = kept
	}
	for _, up := range cmd.MemberUpdates {
		for i := range b.members[cmd.UID] {
			if b.members[cmd.UID][i].UID == up.UID {
				b.members[cmd.UID][i].Permission = up.Permission
			}
		}
	}
	for _, m := range cmd.MemberCreates {
		b.members[cmd.UID] = append(b.members[cmd.UID], legacy.TeamMember{
			UID:        m.UID,
			TeamUID:    cmd.UID,
			TeamID:     current.ID,
			UserUID:    m.UserUID,
			UserID:     m.UserID,
			Permission: m.Permission,
			External:   m.External,
		})
	}
	if cmd.ExternalGroupReconciler != nil {
		if err := cmd.ExternalGroupReconciler.Reconcile(context.Background(), nil, ns.OrgID, current.ID, cmd.DesiredExternalGroups); err != nil {
			return nil, err
		}
	}
	return &legacy.UpdateTeamResult{Team: current}, nil
}
