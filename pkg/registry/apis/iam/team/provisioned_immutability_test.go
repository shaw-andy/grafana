package team

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/grafana/authlib/types"
	iamv0alpha1 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/iam/legacy"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/team"
)

const (
	provisionedTeamNamespace = "default"
	provisionedTeamUID       = "synced-team"
	provisionedTeamTitle     = "IdP Group"
	provisionedExternalUID   = "idp-group-1"
	syncedMemberUID          = "synced-user"
	chosenMemberUID          = "chosen-user"
)

// TestProvisionedTeamUpdateRejectsTamperingByTeamAdmin is the Kubernetes team
// update path a team administrator can call. Legacy team update refuses a
// rename of a provisioned team for every caller. This path must refuse a new
// title, a new external identifier, and a replaced member list, and it must
// not persist any of those changes. A service account is the identity the
// provisioning path uses and is not the caller under test.
func TestProvisionedTeamUpdateRejectsTamperingByTeamAdmin(t *testing.T) {
	ctx, rec := provisionedTeamAdminContext(t)

	t.Run("title", func(t *testing.T) {
		rec := freshProvisionedTeam(rec)
		err := attemptProvisionedUpdate(t, ctx, rec, func(obj *iamv0alpha1.Team) {
			obj.Spec.Title = "Renamed by team admin"
		})
		require.Error(t, err)
		requireUntampered(t, rec, provisionedTeamTitle, provisionedExternalUID)
	})

	t.Run("external identifier", func(t *testing.T) {
		rec := freshProvisionedTeam(rec)
		err := attemptProvisionedUpdate(t, ctx, rec, func(obj *iamv0alpha1.Team) {
			obj.Spec.ExternalUID = "attacker-controlled-group"
		})
		require.Error(t, err)
		requireUntampered(t, rec, provisionedTeamTitle, provisionedExternalUID)
	})

	t.Run("members", func(t *testing.T) {
		rec := freshProvisionedTeam(rec)
		err := attemptProvisionedUpdate(t, ctx, rec, func(obj *iamv0alpha1.Team) {
			obj.Spec.Members = []iamv0alpha1.TeamTeamMember{chosenMember()}
		})
		require.Error(t, err)
		requireUntampered(t, rec, provisionedTeamTitle, provisionedExternalUID)
	})

	t.Run("title external identifier and members together", func(t *testing.T) {
		rec := freshProvisionedTeam(rec)
		err := attemptProvisionedUpdate(t, ctx, rec, func(obj *iamv0alpha1.Team) {
			obj.Spec.Title = "Renamed by team admin"
			obj.Spec.ExternalUID = "attacker-controlled-group"
			obj.Spec.Provisioned = true
			obj.Spec.Members = []iamv0alpha1.TeamTeamMember{chosenMember()}
		})
		require.Error(t, err)
		requireUntampered(t, rec, provisionedTeamTitle, provisionedExternalUID)
	})
}

// TestProvisionedTeamUpdateStillAllowsUnrelatedEdits keeps the immutability
// check from rejecting edits the legacy API still accepts.
func TestProvisionedTeamUpdateStillAllowsUnrelatedEdits(t *testing.T) {
	ctx, base := provisionedTeamAdminContext(t)

	t.Run("email on a provisioned team", func(t *testing.T) {
		rec := freshProvisionedTeam(base)
		err := attemptProvisionedUpdate(t, ctx, rec, func(obj *iamv0alpha1.Team) {
			obj.Spec.Email = "renamed@example.com"
		})
		require.NoError(t, err)
		require.Len(t, rec.updates, 1)
		require.Equal(t, provisionedTeamTitle, rec.updates[0].Name)
		require.Equal(t, provisionedExternalUID, rec.updates[0].ExternalUID)
		require.Empty(t, rec.updates[0].MemberCreates)
		require.Empty(t, rec.updates[0].MemberDeletes)
		require.Equal(t, "renamed@example.com", rec.updates[0].Email)
	})

	t.Run("title and members on a team that is not provisioned", func(t *testing.T) {
		rec := freshProvisionedTeam(base)
		rec.team.IsProvisioned = false
		rec.team.ExternalUID = ""
		rec.members[0].External = false
		err := attemptProvisionedUpdate(t, ctx, rec, func(obj *iamv0alpha1.Team) {
			obj.Spec.Title = "Local team"
			obj.Spec.Members = []iamv0alpha1.TeamTeamMember{chosenMember()}
		})
		require.NoError(t, err)
		require.Len(t, rec.updates, 1)
		require.Equal(t, "Local team", rec.updates[0].Name)
		require.NotEmpty(t, rec.updates[0].MemberCreates)
		require.NotEmpty(t, rec.updates[0].MemberDeletes)
	})
}

// TestProvisionedTeamMemberSubresourcesRejectTeamAdmin covers the addmember
// and removemember subresources. They write spec.members through the team
// store with no separate admission callback, so a check that only wraps the
// full update admission still has to hold here.
func TestProvisionedTeamMemberSubresourcesRejectTeamAdmin(t *testing.T) {
	ctx, _ := provisionedTeamAdminContext(t)

	t.Run("addmember", func(t *testing.T) {
		rec := freshProvisionedTeam(nil)
		store := newProvisionedLegacyStore(rec)
		handler := NewTeamAddMemberREST(store, tracing.NewNoopTracerService())
		responder := &mockResponder{}
		h, err := handler.Connect(ctx, provisionedTeamUID, nil, responder)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/addmember", strings.NewReader(`{"name":"`+chosenMemberUID+`","permission":"member"}`)).WithContext(ctx)
		h.ServeHTTP(httptest.NewRecorder(), req)

		require.Error(t, responder.err)
		requireUntampered(t, rec, provisionedTeamTitle, provisionedExternalUID)
	})

	t.Run("removemember", func(t *testing.T) {
		rec := freshProvisionedTeam(nil)
		store := newProvisionedLegacyStore(rec)
		handler := NewTeamRemoveMemberREST(store, tracing.NewNoopTracerService())
		responder := &mockResponder{}
		h, err := handler.Connect(ctx, provisionedTeamUID, nil, responder)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/removemember", strings.NewReader(`{"name":"`+syncedMemberUID+`"}`)).WithContext(ctx)
		h.ServeHTTP(httptest.NewRecorder(), req)

		require.Error(t, responder.err)
		requireUntampered(t, rec, provisionedTeamTitle, provisionedExternalUID)
	})
}

func provisionedTeamAdminContext(t *testing.T) (context.Context, *recordingIdentityStore) {
	t.Helper()
	rec := freshProvisionedTeam(nil)
	requester := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    3,
		UserUID:   "team-admin",
		OrgID:     1,
		Namespace: provisionedTeamNamespace,
		Permissions: map[int64]map[string][]string{
			1: {
				accesscontrol.ActionTeamsWrite:  {"teams:id:7"},
				accesscontrol.ActionTeamsDelete: {"teams:id:7"},
			},
		},
	}
	ctx := identity.WithRequester(context.Background(), requester)
	ctx = genericapirequest.WithNamespace(ctx, provisionedTeamNamespace)

	client := accesscontrol.NewLegacyAccessClient(
		acimpl.ProvideAccessControlTest(),
		accesscontrol.ResourceAuthorizerOptions{
			Resource: iamv0alpha1.TeamResourceInfo.GetName(),
			Attr:     "id",
			Resolver: accesscontrol.ResourceResolverFunc(func(ctx context.Context, ns types.NamespaceInfo, name string) ([]string, error) {
				res, err := rec.GetTeamInternalID(ctx, ns, legacy.GetTeamInternalIDQuery{UID: name})
				if err != nil {
					return nil, err
				}
				return []string{"teams:id:" + itoa(res.ID)}, nil
			}),
		},
	)
	for _, verb := range []string{"update", "delete"} {
		resp, err := client.Check(ctx, requester, types.CheckRequest{
			Verb:      verb,
			Group:     iamv0alpha1.GROUP,
			Resource:  iamv0alpha1.TeamResourceInfo.GetName(),
			Namespace: provisionedTeamNamespace,
			Name:      provisionedTeamUID,
		}, "")
		require.NoError(t, err)
		require.Truef(t, resp.Allowed, "team admin with teams:%s on the provisioned team is authorized for %s", map[string]string{"update": "write", "delete": "delete"}[verb], verb)
	}
	return ctx, rec
}

func attemptProvisionedUpdate(t *testing.T, ctx context.Context, rec *recordingIdentityStore, mutate func(*iamv0alpha1.Team)) error {
	t.Helper()
	store := newProvisionedLegacyStore(rec)
	got, err := store.Get(ctx, provisionedTeamUID, &metav1.GetOptions{})
	require.NoError(t, err)
	old := got.(*iamv0alpha1.Team)
	updated := old.DeepCopy()
	mutate(updated)

	// Admission runs before storage. ValidateOnUpdate is the team admission
	// hook. Storage is invoked only when admission allows the request, which
	// is the order the apiserver uses. The storage callback runs the same
	// hook again because a check that is not enforced on the write still
	// lets the member and identity changes through.
	admissionErr := ValidateOnUpdate(ctx, &fakeTeamSearchClient{}, updated, old, legacy.NoopExternalGroupReconciler{})
	if admissionErr != nil {
		return admissionErr
	}
	_, _, storeErr := store.Update(ctx, provisionedTeamUID, rest.DefaultUpdatedObjectInfo(updated), nil,
		func(ctx context.Context, obj, oldObj runtime.Object) error {
			return ValidateOnUpdate(ctx, &fakeTeamSearchClient{}, obj.(*iamv0alpha1.Team), oldObj.(*iamv0alpha1.Team), legacy.NoopExternalGroupReconciler{})
		}, false, &metav1.UpdateOptions{})
	return storeErr
}

func requireUntampered(t *testing.T, rec *recordingIdentityStore, title, externalUID string) {
	t.Helper()
	for _, cmd := range rec.updates {
		require.Equal(t, title, cmd.Name)
		require.Equal(t, externalUID, cmd.ExternalUID)
		require.Empty(t, cmd.MemberCreates)
		require.Empty(t, cmd.MemberDeletes)
		require.Empty(t, cmd.MemberUpdates)
	}
	require.Empty(t, rec.deletes)
}

func newProvisionedLegacyStore(rec *recordingIdentityStore) *LegacyStore {
	return NewLegacyStore(rec, nil, noop.NewTracerProvider().Tracer("test"), legacy.NoopExternalGroupReconciler{})
}

func freshProvisionedTeam(base *recordingIdentityStore) *recordingIdentityStore {
	now := time.Unix(1_700_000_000, 0).UTC()
	rec := &recordingIdentityStore{
		team: team.Team{
			ID:            7,
			UID:           provisionedTeamUID,
			OrgID:         1,
			Name:          provisionedTeamTitle,
			Email:         "group@example.com",
			ExternalUID:   provisionedExternalUID,
			IsProvisioned: true,
			Created:       now,
			Updated:       now,
		},
		members: []legacy.TeamMember{{
			ID:         1,
			UID:        "member-binding",
			TeamID:     7,
			TeamUID:    provisionedTeamUID,
			UserID:     10,
			UserUID:    syncedMemberUID,
			External:   true,
			Permission: team.PermissionTypeMember,
			Created:    now,
			Updated:    now,
		}},
		users: map[string]int64{
			syncedMemberUID: 10,
			chosenMemberUID: 11,
		},
	}
	if base != nil {
		rec.users = base.users
	}
	return rec
}

func chosenMember() iamv0alpha1.TeamTeamMember {
	return iamv0alpha1.TeamTeamMember{
		Kind:       "User",
		Name:       chosenMemberUID,
		Permission: iamv0alpha1.TeamTeamPermissionMember,
		External:   false,
	}
}

func itoa(id int64) string {
	if id == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	n := id
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// recordingIdentityStore is the legacy identity store the team resource writes
// through. It records the update and delete commands the team store actually
// submits, which is the persistence step behind the Kubernetes team API.
type recordingIdentityStore struct {
	legacy.LegacyIdentityStore
	team    team.Team
	members []legacy.TeamMember
	users   map[string]int64
	updates []legacy.UpdateTeamCommand
	deletes []legacy.DeleteTeamCommand
}

func (s *recordingIdentityStore) ListTeams(context.Context, types.NamespaceInfo, legacy.ListTeamQuery) (*legacy.ListTeamResult, error) {
	return &legacy.ListTeamResult{Teams: []team.Team{s.team}}, nil
}

func (s *recordingIdentityStore) ListTeamBindings(context.Context, types.NamespaceInfo, legacy.ListTeamBindingsQuery) (*legacy.ListTeamBindingsResult, error) {
	return &legacy.ListTeamBindingsResult{Bindings: append([]legacy.TeamMember(nil), s.members...)}, nil
}

func (s *recordingIdentityStore) GetUserInternalID(_ context.Context, _ types.NamespaceInfo, query legacy.GetUserInternalIDQuery) (*legacy.GetUserInternalIDResult, error) {
	id, ok := s.users[query.UID]
	if !ok {
		return nil, team.ErrTeamMemberNotFound
	}
	return &legacy.GetUserInternalIDResult{ID: id}, nil
}

func (s *recordingIdentityStore) GetTeamInternalID(context.Context, types.NamespaceInfo, legacy.GetTeamInternalIDQuery) (*legacy.GetTeamInternalIDResult, error) {
	return &legacy.GetTeamInternalIDResult{ID: s.team.ID}, nil
}

func (s *recordingIdentityStore) UpdateTeam(_ context.Context, _ types.NamespaceInfo, cmd legacy.UpdateTeamCommand) (*legacy.UpdateTeamResult, error) {
	s.updates = append(s.updates, cmd)
	updated := s.team
	updated.Name = cmd.Name
	updated.Email = cmd.Email
	updated.ExternalUID = cmd.ExternalUID
	updated.IsProvisioned = cmd.IsProvisioned
	return &legacy.UpdateTeamResult{Team: updated}, nil
}

func (s *recordingIdentityStore) DeleteTeam(_ context.Context, _ types.NamespaceInfo, cmd legacy.DeleteTeamCommand) error {
	s.deletes = append(s.deletes, cmd)
	return nil
}
