package snapshot

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	dashV0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

// TestKubernetesSnapshotDeleteByNameRequiresOwnership exercises the authorizer and
// the storage wrapper the apiserver uses for DELETE of a snapshot by its name
// (the public key). An Editor who holds snapshots:delete, is not the owner, and
// cannot write the linked dashboard must not delete it. kubernetesSnapshots is
// off by default; with the flag off the authorizer denies the request.
func TestKubernetesSnapshotDeleteByNameRequiresOwnership(t *testing.T) {
	const (
		ownerID   int64 = 99
		editorID  int64 = 2
		publicKey       = "victim-public-key"
		deleteKey       = "victim-delete-key"
	)

	dashboard, err := simplejson.NewJson([]byte(`{"uid":"restricted-dash","id":100}`))
	require.NoError(t, err)
	snap := &dashboardsnapshots.DashboardSnapshot{
		ID:        7,
		OrgID:     1,
		UserID:    ownerID,
		Key:       publicKey,
		DeleteKey: deleteKey,
		Dashboard: dashboard,
	}

	t.Run("flag off denies before delete", func(t *testing.T) {
		deleted := deleteSnapshotByName(t, false, editorCaller(editorID), snap)
		require.Empty(t, deleted)
	})

	t.Run("editor cannot delete another users snapshot by name", func(t *testing.T) {
		deleted := deleteSnapshotByName(t, true, editorCaller(editorID), snap)
		require.Empty(t, deleted)
	})

	t.Run("owner can delete by name", func(t *testing.T) {
		deleted := deleteSnapshotByName(t, true, editorCaller(ownerID), snap)
		require.Equal(t, []string{deleteKey}, deleted)
	})
}

func editorCaller(userID int64) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  userID,
		OrgID:   1,
		OrgRole: org.RoleEditor,
		Permissions: map[int64]map[string][]string{
			1: accesscontrol.GroupScopesByActionContext(context.Background(), []accesscontrol.Permission{
				{Action: dashboards.ActionSnapshotsDelete},
			}),
		},
	}
}

// deleteSnapshotByName authorizes DELETE of this snapshot's name, then calls the
// storage wrapper only when the authorizer allows it. Returned keys are the
// delete keys passed to the snapshot service.
func deleteSnapshotByName(t *testing.T, kubernetesSnapshots bool, caller *user.SignedInUser, snap *dashboardsnapshots.DashboardSnapshot) []string {
	t.Helper()
	setKubernetesSnapshotsToggle(t, kubernetesSnapshots)

	var deleted []string
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, mock.MatchedBy(func(q *dashboardsnapshots.GetDashboardSnapshotQuery) bool {
		return q != nil && q.Key == snap.Key
	})).Return(snap, nil).Maybe()
	svc.On("DeleteDashboardSnapshot", mock.Anything, mock.AnythingOfType("*dashboardsnapshots.DeleteDashboardSnapshotCommand")).
		Run(func(args mock.Arguments) {
			deleted = append(deleted, args.Get(1).(*dashboardsnapshots.DeleteDashboardSnapshotCommand).DeleteKey)
		}).Return(nil).Maybe()

	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	authz := NewSnapshotAuthorizer(ac)
	ctx := identity.WithRequester(ctxForOrg(snap.OrgID), caller)

	decision, _, err := authz.Authorize(ctx, &testAttributes{
		isResource: true,
		resource:   dashV0.SnapshotResourceInfo.GetName(),
		verb:       "delete",
		name:       snap.Key,
	})
	require.NoError(t, err)
	if decision != authorizer.DecisionAllow {
		return deleted
	}

	store := &SnapshotLegacyStore{
		ResourceInfo: dashV0.SnapshotResourceInfo,
		Service:      svc,
		Namespacer:   authlib.OrgNamespaceFormatter,
	}
	wrapper := NewStorageWrapper(store, dashV0.SnapshotSharingOptions{})
	_, _, err = wrapper.(rest.GracefulDeleter).Delete(ctx, snap.Key, nil, &metav1.DeleteOptions{})
	require.NoError(t, err)
	return deleted
}
