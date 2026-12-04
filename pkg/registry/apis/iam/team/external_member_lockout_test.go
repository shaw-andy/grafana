package team

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"

	claims "github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/services/team"
)

const lockoutUserUID = "user-uid-7"

// TestClientExternalFlagIsNotStoredForNonSyncCallers is the spec for the
// membership-lockout bug. A caller who can update a team supplies external=true
// on a new member (add-member, create, or update). That flag is supposed to
// mean team sync created the membership. These tests fail while a non-sync
// identity can make the legacy member row persist with external=true, and pass
// once that flag is forced off for every identity other than the in-process
// service identity team sync runs as. An existing external member stays
// external: the permission API must keep refusing edits to real team-sync rows.
func TestClientExternalFlagIsNotStoredForNonSyncCallers(t *testing.T) {
	t.Run("add member", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ctx      context.Context
			external bool
		}{
			{name: "user", ctx: userCtx(), external: false},
			{name: "service account", ctx: serviceAccountCtx(), external: false},
			{name: "service identity", ctx: serviceCtx(), external: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stored := postAddMember(t, tc.ctx, `{"name":"`+lockoutUserUID+`","permission":"admin","external":true}`)
				require.Equal(t, tc.external, memberByName(t, stored, lockoutUserUID).External)
				assertLegacyCreate(t, tc.ctx, nil, stored, lockoutUserUID, tc.external, team.PermissionTypeAdmin)
			})
		}
	})

	t.Run("create", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ctx      context.Context
			external bool
		}{
			{name: "user", ctx: userCtx(), external: false},
			{name: "service account", ctx: serviceAccountCtx(), external: false},
			{name: "service identity", ctx: serviceCtx(), external: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obj := teamWith(member(lockoutUserUID, "admin", true))
				admitCreate(t, tc.ctx, obj)
				require.Equal(t, tc.external, memberByName(t, obj, lockoutUserUID).External)
				cmd, err := newIDStore().buildCreateCommand(tc.ctx, claims.NamespaceInfo{Value: "default", OrgID: 1}, obj)
				require.NoError(t, err)
				require.Len(t, cmd.MemberCreates, 1)
				require.Equal(t, lockoutUserUID, cmd.MemberCreates[0].UserUID)
				require.Equal(t, tc.external, cmd.MemberCreates[0].External)
				require.Equal(t, team.PermissionTypeAdmin, cmd.MemberCreates[0].Permission)
			})
		}
	})

	t.Run("update adds a member and keeps an existing external member", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ctx      context.Context
			external bool
		}{
			{name: "user", ctx: userCtx(), external: false},
			{name: "service account", ctx: serviceAccountCtx(), external: false},
			{name: "service identity", ctx: serviceCtx(), external: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				old := teamWith(member("idp-user", "member", true))
				obj := teamWith(
					member("idp-user", "member", true),
					member(lockoutUserUID, "admin", true),
				)
				admitUpdate(t, tc.ctx, obj, old)
				require.True(t, memberByName(t, obj, "idp-user").External, "existing team-sync membership stays external")
				require.Equal(t, tc.external, memberByName(t, obj, lockoutUserUID).External)

				current := []legacy.TeamMember{{
					UID:        "binding-idp",
					UserUID:    "idp-user",
					External:   true,
					Permission: team.PermissionTypeMember,
				}}
				store := newIDStore()
				diff, err := diffMembers(current, obj.Spec.Members)
				require.NoError(t, err)
				cmd, err := store.buildUpdateCommand(tc.ctx, claims.NamespaceInfo{Value: "default", OrgID: 1}, obj, diff)
				require.NoError(t, err)
				require.Empty(t, cmd.MemberUpdates, "the existing member's permission is unchanged")
				require.Len(t, cmd.MemberCreates, 1)
				require.Equal(t, lockoutUserUID, cmd.MemberCreates[0].UserUID)
				require.Equal(t, tc.external, cmd.MemberCreates[0].External)
				require.Equal(t, team.PermissionTypeAdmin, cmd.MemberCreates[0].Permission)
			})
		}
	})
}

func TestAddMemberReAddDoesNotLetClientFlipExternal(t *testing.T) {
	// A second add of someone team sync already owns must not clear external,
	// and a second add must not set it when the row was manual.
	stored := teamWith(member(lockoutUserUID, "member", false))
	rw := &recordingTeamStorage{team: stored}
	handler := NewTeamAddMemberREST(rw, tracing.NewNoopTracerService())
	ctx := userCtx()
	h, err := handler.Connect(ctx, stored.Name, nil, &mockResponder{})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/addmember", bytes.NewBufferString(
		`{"name":"`+lockoutUserUID+`","permission":"admin","external":true}`)).WithContext(ctx)
	h.ServeHTTP(httptest.NewRecorder(), req)
	require.False(t, memberByName(t, stored, lockoutUserUID).External)
	require.Equal(t, iamv0alpha1.TeamTeamPermissionAdmin, memberByName(t, stored, lockoutUserUID).Permission)
}

func userCtx() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      claims.TypeUser,
		UserID:    7,
		UserUID:   lockoutUserUID,
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
		Namespace: "stacks-123",
	})
}

func serviceAccountCtx() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      claims.TypeServiceAccount,
		UserID:    9,
		UserUID:   "sa-uid",
		OrgID:     1,
		OrgRole:   identity.RoleAdmin,
		Namespace: "stacks-123",
	})
}

func serviceCtx() context.Context {
	ctx, _ := identity.WithServiceIdentity(context.Background(), 1)
	return ctx
}

func teamWith(members ...iamv0alpha1.TeamTeamMember) *iamv0alpha1.Team {
	return &iamv0alpha1.Team{
		ObjectMeta: metav1.ObjectMeta{Name: "team-uid-1", Namespace: "stacks-123"},
		Spec:       iamv0alpha1.TeamSpec{Title: "locked", Email: "locked@example.com", Members: members},
	}
}

func postAddMember(t *testing.T, ctx context.Context, body string) *iamv0alpha1.Team {
	t.Helper()
	rw := &recordingTeamStorage{team: teamWith()}
	handler := NewTeamAddMemberREST(rw, tracing.NewNoopTracerService())
	responder := &mockResponder{}
	h, err := handler.Connect(ctx, rw.team.Name, nil, responder)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/addmember", bytes.NewBufferString(body)).WithContext(ctx)
	h.ServeHTTP(httptest.NewRecorder(), req)
	require.NoError(t, responder.err)
	require.Equal(t, http.StatusCreated, responder.code)
	updated, ok := rw.updated.(*iamv0alpha1.Team)
	require.True(t, ok)
	return updated
}

func admitCreate(t *testing.T, ctx context.Context, obj *iamv0alpha1.Team) {
	t.Helper()
	require.NoError(t, MutateOnCreateAndUpdate(ctx, obj))
	require.NoError(t, ValidateOnCreate(ctx, &fakeTeamSearchClient{}, obj, legacy.NoopExternalGroupReconciler{}))
}

func admitUpdate(t *testing.T, ctx context.Context, obj, old *iamv0alpha1.Team) {
	t.Helper()
	require.NoError(t, MutateOnCreateAndUpdate(ctx, obj))
	require.NoError(t, ValidateOnUpdate(ctx, &fakeTeamSearchClient{}, obj, old, legacy.NoopExternalGroupReconciler{}))
}

func assertLegacyCreate(t *testing.T, ctx context.Context, current []legacy.TeamMember, obj *iamv0alpha1.Team, uid string, external bool, perm team.PermissionType) {
	t.Helper()
	diff, err := diffMembers(current, obj.Spec.Members)
	require.NoError(t, err)
	cmd, err := newIDStore().buildUpdateCommand(ctx, claims.NamespaceInfo{Value: "default", OrgID: 1}, obj, diff)
	require.NoError(t, err)
	require.Len(t, cmd.MemberCreates, 1)
	require.Equal(t, uid, cmd.MemberCreates[0].UserUID)
	require.Equal(t, external, cmd.MemberCreates[0].External)
	require.Equal(t, perm, cmd.MemberCreates[0].Permission)
}

func memberByName(t *testing.T, obj *iamv0alpha1.Team, name string) iamv0alpha1.TeamTeamMember {
	t.Helper()
	for _, m := range obj.Spec.Members {
		if m.Name == name {
			return m
		}
	}
	require.Failf(t, "missing member", "member %s not on team", name)
	return iamv0alpha1.TeamTeamMember{}
}

func newIDStore() *LegacyStore {
	return NewLegacyStore(idOnlyIdentityStore{}, nil, tracing.NewNoopTracerService(), nil)
}

// idOnlyIdentityStore answers the id lookups buildCreateCommand and
// buildUpdateCommand perform. Every other legacy call is unused here.
type idOnlyIdentityStore struct {
	legacy.LegacyIdentityStore
}

func (idOnlyIdentityStore) GetUserInternalID(context.Context, claims.NamespaceInfo, legacy.GetUserInternalIDQuery) (*legacy.GetUserInternalIDResult, error) {
	return &legacy.GetUserInternalIDResult{ID: 42}, nil
}

func (idOnlyIdentityStore) GetTeamInternalID(context.Context, claims.NamespaceInfo, legacy.GetTeamInternalIDQuery) (*legacy.GetTeamInternalIDResult, error) {
	return &legacy.GetTeamInternalIDResult{ID: 10}, nil
}

// recordingTeamStorage persists the object the add-member handler submits.
// Add-member calls storage.Update directly; admission mutate does not run
// for the connect subresource.
type recordingTeamStorage struct {
	team    *iamv0alpha1.Team
	updated runtime.Object
}

func (s *recordingTeamStorage) New() runtime.Object { return &iamv0alpha1.Team{} }

func (s *recordingTeamStorage) Destroy() {}

func (s *recordingTeamStorage) Get(context.Context, string, *metav1.GetOptions) (runtime.Object, error) {
	return s.team, nil
}

func (s *recordingTeamStorage) Update(ctx context.Context, _ string, objInfo rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, _ rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	obj, err := objInfo.UpdatedObject(ctx, s.team)
	if err != nil {
		return nil, false, err
	}
	s.updated = obj
	if updated, ok := obj.(*iamv0alpha1.Team); ok {
		s.team = updated
	}
	return obj, false, nil
}
