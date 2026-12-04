package resourcepermissions

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"

	claims "github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	teamreg "github.com/grafana/grafana/pkg/registry/apis/iam/team"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/team/teamtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
)

// TestAddMemberExternalFlagDoesNotLockTeamPermissionAPI runs the add-member
// handler, keeps the team object that handler submits for storage, and then
// runs the team permission writer an organization administrator uses while
// the teams redirect is on. setTeamMember is the single-member path
// (SetUserPermission with IsExternal false, which is what the HTTP permission
// handler passes). setTeamMembers with external false is the batch path
// (SetPermissions). Both must still change a membership that a non-sync
// caller just created with external=true. A membership the service identity
// marks external stays locked.
func TestAddMemberExternalFlagDoesNotLockTeamPermissionAPI(t *testing.T) {
	const (
		teamUID = "team-uid-1"
		userUID = "user-uid-7"
		userID  = int64(7)
	)

	cases := []struct {
		name       string
		ctx        context.Context
		wantLocked bool
	}{
		{
			name: "user",
			ctx: identity.WithRequester(context.Background(), &identity.StaticRequester{
				Type:      claims.TypeUser,
				UserID:    userID,
				UserUID:   userUID,
				OrgID:     1,
				OrgRole:   identity.RoleEditor,
				Namespace: "stacks-123",
			}),
		},
		{
			name: "service account",
			ctx: identity.WithRequester(context.Background(), &identity.StaticRequester{
				Type:      claims.TypeServiceAccount,
				UserID:    9,
				UserUID:   "sa-uid",
				OrgID:     1,
				OrgRole:   identity.RoleAdmin,
				Namespace: "stacks-123",
			}),
		},
		{
			name:       "service identity",
			ctx:        serviceIdentityCtx(),
			wantLocked: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := postAddMember(t, tc.ctx, teamUID, userUID)

			t.Run("remove", func(t *testing.T) {
				updated, calls := reconcile(t, stored, userID, userUID, "", false)
				if tc.wantLocked {
					require.ErrorIs(t, updated.err, ErrExternalTeamMember)
					require.Zero(t, calls, "rejection happens before the team update")
					return
				}
				require.NoError(t, updated.err)
				require.Equal(t, 1, calls)
				require.Empty(t, updated.members)
			})

			t.Run("change permission", func(t *testing.T) {
				updated, calls := reconcile(t, stored, userID, userUID, "Member", false)
				if tc.wantLocked {
					require.ErrorIs(t, updated.err, ErrExternalTeamMember)
					require.Zero(t, calls, "rejection happens before the team update")
					return
				}
				require.NoError(t, updated.err)
				require.Equal(t, 1, calls)
				require.Len(t, updated.members, 1)
				require.Equal(t, iamv0.TeamTeamPermissionMember, updated.members[0].Permission)
				require.False(t, updated.members[0].External)
			})

			t.Run("batch permission change", func(t *testing.T) {
				// SetPermissions always calls setTeamMembers with external false.
				updated, calls := reconcileBatch(t, stored, userID, userUID)
				if tc.wantLocked {
					require.ErrorIs(t, updated.err, ErrExternalTeamMember)
					require.Zero(t, calls, "rejection happens before the team update")
					return
				}
				require.NoError(t, updated.err)
				require.Equal(t, 1, calls)
				require.Len(t, updated.members, 1)
				require.Equal(t, iamv0.TeamTeamPermissionMember, updated.members[0].Permission)
				require.False(t, updated.members[0].External)
			})
		})
	}
}

func serviceIdentityCtx() context.Context {
	ctx, _ := identity.WithServiceIdentity(context.Background(), 1)
	return ctx
}

func postAddMember(t *testing.T, ctx context.Context, teamUID, userUID string) *iamv0.Team {
	t.Helper()
	current := &iamv0.Team{
		TypeMeta: metav1.TypeMeta{
			APIVersion: iamv0.TeamResourceInfo.GroupVersion().String(),
			Kind:       iamv0.TeamResourceInfo.TypeMeta().Kind,
		},
		ObjectMeta: metav1.ObjectMeta{Name: teamUID, Namespace: "stacks-123", ResourceVersion: "42"},
		Spec:       iamv0.TeamSpec{Title: "locked"},
	}
	storage := &recordingTeamStorage{team: current}
	handler := teamreg.NewTeamAddMemberREST(storage, tracing.NewNoopTracerService())
	responder := &statusResponder{}
	h, err := handler.Connect(ctx, teamUID, nil, responder)
	require.NoError(t, err)

	body := `{"name":"` + userUID + `","permission":"admin","external":true}`
	req := httptest.NewRequest(http.MethodPost, "/apis/iam.grafana.app/v0alpha1/namespaces/stacks-123/teams/"+teamUID+"/addmember", bytes.NewBufferString(body)).WithContext(ctx)
	h.ServeHTTP(httptest.NewRecorder(), req)
	require.NoError(t, responder.err)
	require.Equal(t, http.StatusCreated, responder.code)

	stored, ok := storage.updated.(*iamv0.Team)
	require.True(t, ok)
	require.Len(t, stored.Spec.Members, 1)
	require.Equal(t, userUID, stored.Spec.Members[0].Name)
	require.Equal(t, iamv0.TeamTeamPermissionAdmin, stored.Spec.Members[0].Permission)
	return stored
}

type reconcileResult struct {
	err     error
	members []iamv0.TeamTeamMember
}

func reconcile(t *testing.T, stored *iamv0.Team, userID int64, userUID, permission string, external bool) (reconcileResult, int) {
	t.Helper()
	client, updates := clientFor(t, stored)
	svc := permissionSvc(userID, userUID)
	_, err := svc.setTeamMember(context.Background(), client, 1, "stacks-123", "10", userID, permission, external)
	return reconcileResult{err: err, members: updates.members}, updates.calls
}

func reconcileBatch(t *testing.T, stored *iamv0.Team, userID int64, userUID string) (reconcileResult, int) {
	t.Helper()
	client, updates := clientFor(t, stored)
	svc := permissionSvc(userID, userUID)
	_, err := svc.setTeamMembers(context.Background(), client, 1, "stacks-123", "10", []accesscontrol.SetResourcePermissionCommand{
		{UserID: userID, Permission: "Member"},
	}, false)
	return reconcileResult{err: err, members: updates.members}, updates.calls
}

func permissionSvc(userID int64, userUID string) *Service {
	users := &usertest.MockService{}
	users.On("GetByID", mock.Anything, &user.GetUserByIDQuery{ID: userID}).Return(&user.User{ID: userID, UID: userUID}, nil)
	return &Service{
		teamService: teamtest.NewFakeServiceWithTeamDTO(&team.TeamDTO{ID: 10, UID: "team-uid-1"}),
		userService: users,
		options:     Options{Resource: "teams"},
	}
}

type updateCapture struct {
	calls   int
	members []iamv0.TeamTeamMember
}

func clientFor(t *testing.T, stored *iamv0.Team) (*fakeDynamicClient, *updateCapture) {
	t.Helper()
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(stored)
	require.NoError(t, err)
	cap := &updateCapture{}
	resource := &fakeResourceInterface{
		getFunc: func(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error) {
			return &unstructured.Unstructured{Object: obj}, nil
		},
		updateFunc: func(_ context.Context, updated *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
			cap.calls++
			var decoded iamv0.Team
			require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(updated.Object, &decoded))
			cap.members = decoded.Spec.Members
			return updated, nil
		},
	}
	return &fakeDynamicClient{resourceInterface: resource}, cap
}

type recordingTeamStorage struct {
	team    *iamv0.Team
	updated runtime.Object
}

func (s *recordingTeamStorage) New() runtime.Object { return &iamv0.Team{} }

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
	return obj, false, nil
}

type statusResponder struct {
	err  error
	code int
}

func (s *statusResponder) Object(statusCode int, _ runtime.Object) {
	s.code = statusCode
}

func (s *statusResponder) Error(err error) {
	s.err = err
}
