package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	snapshotVictimOwnerID int64 = 99
	snapshotEditorID      int64 = 2
	snapshotPublicKey           = "victim-public-key"
	snapshotSecretDelete        = "victim-delete-key"
	snapshotDashboardUID        = "restricted-dash"
	snapshotDashboardID   int64 = 100
)

// editorWithDelete is an org Editor who holds the default snapshots:delete grant
// and nothing else. They are not the snapshot owner and cannot write the dashboard.
func editorWithDelete() *user.SignedInUser {
	return signedInWithPermissions(snapshotEditorID, org.RoleEditor, []accesscontrol.Permission{
		{Action: dashboardsnapshots.ActionSnapshotsDelete},
	})
}

func signedInWithPermissions(userID int64, role org.RoleType, permissions []accesscontrol.Permission) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:      userID,
		OrgID:       1,
		OrgRole:     role,
		Permissions: map[int64]map[string][]string{1: accesscontrol.GroupScopesByActionContext(context.Background(), permissions)},
	}
}

func snapshotJSON(t *testing.T, raw string) *simplejson.Json {
	t.Helper()
	model, err := simplejson.NewJson([]byte(raw))
	require.NoError(t, err)
	return model
}

// deleteSnapshotAs exercises DELETE /api/snapshots/:key through the registered route,
// including the snapshots:delete middleware and DeleteDashboardSnapshot.
// deletedKeys are the delete keys the snapshot service was asked to remove.
// externalHits counts requests to the snapshot's external delete URL.
func deleteSnapshotAs(t *testing.T, caller *user.SignedInUser, snap *dashboardsnapshots.DashboardSnapshot, dash dashboards.DashboardService) (status int, deletedKeys []string, externalHits int) {
	t.Helper()

	var keys []string
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, mock.MatchedBy(func(q *dashboardsnapshots.GetDashboardSnapshotQuery) bool {
		return q.Key == snapshotPublicKey
	})).Return(snap, nil).Maybe()
	svc.On("DeleteDashboardSnapshot", mock.Anything, mock.AnythingOfType("*dashboardsnapshots.DeleteDashboardSnapshotCommand")).
		Run(func(args mock.Arguments) {
			keys = append(keys, args.Get(1).(*dashboardsnapshots.DeleteDashboardSnapshotCommand).DeleteKey)
		}).Return(nil).Maybe()

	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(external.Close)
	if snap.External && snap.ExternalDeleteURL == "" {
		snap.ExternalDeleteURL = external.URL + "/api/snapshots-delete/" + snap.DeleteKey
	}

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		cfg := setting.NewCfg()
		cfg.SnapshotEnabled = true
		hs.Cfg = cfg
		hs.dashboardsnapshotsService = svc
		hs.DashboardService = dash
		hs.AccessControl = acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
		hs.AccessControl.RegisterScopeAttributeResolver(dashboards.NewDashboardIDScopeResolver(dash, nil))
		hs.AccessControl.RegisterScopeAttributeResolver(dashboards.NewDashboardUIDScopeResolver(dash, nil))
	})

	res, err := server.Send(webtest.RequestWithSignedInUser(
		server.NewRequest(http.MethodDelete, "/api/snapshots/"+snapshotPublicKey, nil),
		caller,
	))
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	return res.StatusCode, keys, externalHits
}

func victimSnapshot(dashboard *simplejson.Json) *dashboardsnapshots.DashboardSnapshot {
	return &dashboardsnapshots.DashboardSnapshot{
		ID:        7,
		OrgID:     1,
		UserID:    snapshotVictimOwnerID,
		Key:       snapshotPublicKey,
		DeleteKey: snapshotSecretDelete,
		Dashboard: dashboard,
	}
}

func existingDashboard(t *testing.T) *dashboards.FakeDashboardService {
	t.Helper()
	svc := dashboards.NewFakeDashboardService(t)
	svc.On("GetDashboard", mock.Anything, mock.Anything).Return(&dashboards.Dashboard{
		ID:  snapshotDashboardID,
		UID: snapshotDashboardUID,
	}, nil).Maybe()
	return svc
}

func TestEditorCannotDeleteAnotherUsersSnapshot(t *testing.T) {
	t.Run("uid only, dashboard exists", func(t *testing.T) {
		status, deleted, hits := deleteSnapshotAs(t, editorWithDelete(), victimSnapshot(snapshotJSON(t, `{"uid":"`+snapshotDashboardUID+`"}`)), existingDashboard(t))
		requireDenied(t, status, deleted, hits)
	})

	t.Run("numeric id, dashboard exists", func(t *testing.T) {
		status, deleted, hits := deleteSnapshotAs(t, editorWithDelete(), victimSnapshot(snapshotJSON(t, `{"id":100,"uid":"`+snapshotDashboardUID+`"}`)), existingDashboard(t))
		requireDenied(t, status, deleted, hits)
	})

	t.Run("linked dashboard no longer exists", func(t *testing.T) {
		missing := dashboards.NewFakeDashboardService(t)
		missing.On("GetDashboard", mock.Anything, mock.Anything).Return(nil, dashboards.ErrDashboardNotFound).Maybe()
		status, deleted, hits := deleteSnapshotAs(t, editorWithDelete(), victimSnapshot(snapshotJSON(t, `{"id":100,"uid":"`+snapshotDashboardUID+`"}`)), missing)
		requireDenied(t, status, deleted, hits)
	})

	t.Run("snapshot has no dashboard id or uid", func(t *testing.T) {
		snap := victimSnapshot(snapshotJSON(t, `{}`))
		snap.External = true
		status, deleted, hits := deleteSnapshotAs(t, editorWithDelete(), snap, existingDashboard(t))
		requireDenied(t, status, deleted, hits)
	})

	t.Run("owner can delete without dashboard write", func(t *testing.T) {
		owner := signedInWithPermissions(snapshotVictimOwnerID, org.RoleEditor, []accesscontrol.Permission{
			{Action: dashboardsnapshots.ActionSnapshotsDelete},
		})
		status, deleted, hits := deleteSnapshotAs(t, owner, victimSnapshot(snapshotJSON(t, `{"uid":"`+snapshotDashboardUID+`"}`)), existingDashboard(t))
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, []string{snapshotSecretDelete}, deleted)
		require.Zero(t, hits)
	})

	t.Run("dashboard writer can delete", func(t *testing.T) {
		writer := signedInWithPermissions(snapshotEditorID, org.RoleEditor, []accesscontrol.Permission{
			{Action: dashboardsnapshots.ActionSnapshotsDelete},
			{Action: dashboards.ActionDashboardsWrite, Scope: "dashboards:uid:" + snapshotDashboardUID},
		})
		status, deleted, _ := deleteSnapshotAs(t, writer, victimSnapshot(snapshotJSON(t, `{"uid":"`+snapshotDashboardUID+`"}`)), existingDashboard(t))
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, []string{snapshotSecretDelete}, deleted)
	})

	t.Run("caller without snapshots delete is refused", func(t *testing.T) {
		viewer := signedInWithPermissions(snapshotEditorID, org.RoleViewer, nil)
		status, deleted, hits := deleteSnapshotAs(t, viewer, victimSnapshot(snapshotJSON(t, `{}`)), existingDashboard(t))
		requireDenied(t, status, deleted, hits)
	})
}

func requireDenied(t *testing.T, status int, deleted []string, externalHits int) {
	t.Helper()
	if status != http.StatusForbidden || len(deleted) != 0 || externalHits != 0 {
		t.Fatalf("editor deleted a snapshot they cannot write: status=%d deleted=%v externalHits=%d", status, deleted, externalHits)
	}
}
