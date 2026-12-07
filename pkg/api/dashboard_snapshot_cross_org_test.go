package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	snapshot "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
	snapdb "github.com/grafana/grafana/pkg/services/dashboardsnapshots/database"
	snapsvc "github.com/grafana/grafana/pkg/services/dashboardsnapshots/service"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	snapshotOwnerOrgID   int64 = 22
	snapshotCallerOrgID  int64 = 11
	snapshotOwnerUserID  int64 = 2002
	snapshotCallerUserID int64 = 1001
)

// TestIntegrationSnapshotDeleteByKeyOrgBoundary covers GET /api/snapshots-delete/:deleteKey.
// An editor who holds snapshots:delete only in their own organization must not be able to
// delete a snapshot owned by another organization, and the external delete URL stored on
// that snapshot must not be requested. The response has to match an unknown delete key so
// the route does not reveal that the key exists in another organization.
func TestIntegrationSnapshotDeleteByKeyOrgBoundary(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	// The external-delete client honors HTTP_PROXY. Keep the local test server off that proxy.
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	t.Setenv("no_proxy", "127.0.0.1,localhost")

	sqlStore := db.NewTestStore(t)
	svc := newSnapshotService(sqlStore)
	server := newSnapshotAPIServer(t, svc)

	caller := snapshotDeleter(snapshotCallerOrgID, snapshotCallerUserID)

	t.Run("unknown delete key is not found", func(t *testing.T) {
		status, message := getDeleteByKey(t, server, "missing-delete-key", caller)
		require.Equal(t, http.StatusNotFound, status)
		require.Equal(t, "Snapshot not found", message)
	})

	t.Run("editor in another org cannot delete a local snapshot", func(t *testing.T) {
		const (
			viewKey   = "local-victim-view"
			deleteKey = "local-victim-delete"
			title     = "local-victim-dashboard"
		)
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotOwnerUserID, viewKey, deleteKey, title, false, "")
		seedSnapshot(t, svc, snapshotCallerOrgID, snapshotCallerUserID, "local-caller-view", "local-caller-delete", "local-caller-dashboard", false, "")

		unknownStatus, unknownMessage := getDeleteByKey(t, server, "missing-delete-key", caller)
		status, message := getDeleteByKey(t, server, deleteKey, caller)

		require.Equal(t, unknownStatus, status)
		require.Equal(t, unknownMessage, message)
		requireSnapshot(t, svc, viewKey, snapshotOwnerOrgID, title)
		requireSnapshot(t, svc, "local-caller-view", snapshotCallerOrgID, "local-caller-dashboard")
	})

	t.Run("editor in another org cannot delete an external snapshot or call its delete URL", func(t *testing.T) {
		const (
			viewKey   = "external-victim-view"
			deleteKey = "external-victim-delete"
			title     = "external-victim-dashboard"
		)
		remote := newExternalDeleteServer(t)
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotOwnerUserID, viewKey, deleteKey, title, true, remote.urlFor(deleteKey))
		seedSnapshot(t, svc, snapshotCallerOrgID, snapshotCallerUserID, "external-caller-view", "external-caller-delete", "external-caller-dashboard", false, "")

		unknownStatus, unknownMessage := getDeleteByKey(t, server, "missing-delete-key", caller)
		status, message := getDeleteByKey(t, server, deleteKey, caller)

		require.Equal(t, unknownStatus, status)
		require.Equal(t, unknownMessage, message)
		require.Empty(t, remote.requests(), "external delete must not run when the snapshot org does not match the caller")
		requireSnapshot(t, svc, viewKey, snapshotOwnerOrgID, title)
		requireSnapshot(t, svc, "external-caller-view", snapshotCallerOrgID, "external-caller-dashboard")
	})

	t.Run("creator signed into another org cannot delete that snapshot", func(t *testing.T) {
		const (
			viewKey   = "creator-victim-view"
			deleteKey = "creator-victim-delete"
			title     = "creator-victim-dashboard"
		)
		// Same user id as the caller, but the snapshot belongs to the other organization.
		// Org membership is what the view-key delete handler compares; the creator id is not enough.
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotCallerUserID, viewKey, deleteKey, title, false, "")

		unknownStatus, unknownMessage := getDeleteByKey(t, server, "missing-delete-key", caller)
		status, message := getDeleteByKey(t, server, deleteKey, caller)

		require.Equal(t, unknownStatus, status)
		require.Equal(t, unknownMessage, message)
		requireSnapshot(t, svc, viewKey, snapshotOwnerOrgID, title)
	})

	t.Run("editor in the owning org deletes only that snapshot", func(t *testing.T) {
		const (
			viewKey   = "owned-external-view"
			deleteKey = "owned-external-delete"
		)
		remote := newExternalDeleteServer(t)
		seedSnapshot(t, svc, snapshotCallerOrgID, snapshotCallerUserID, viewKey, deleteKey, "owned-external-dashboard", true, remote.urlFor(deleteKey))
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotOwnerUserID, "owned-other-view", "owned-other-delete", "owned-other-dashboard", true, remote.urlFor("owned-other-delete"))

		status, message := getDeleteByKey(t, server, deleteKey, caller)

		require.Equal(t, http.StatusOK, status)
		require.Contains(t, message, "Snapshot deleted")
		require.Equal(t, []string{"/api/snapshots-delete/" + deleteKey}, remote.requests())
		requireSnapshotMissing(t, svc, viewKey)
		requireSnapshot(t, svc, "owned-other-view", snapshotOwnerOrgID, "owned-other-dashboard")
	})

	t.Run("signed-in user without snapshots:delete cannot delete another org snapshot", func(t *testing.T) {
		const (
			viewKey   = "forbidden-victim-view"
			deleteKey = "forbidden-victim-delete"
			title     = "forbidden-victim-dashboard"
		)
		remote := newExternalDeleteServer(t)
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotOwnerUserID, viewKey, deleteKey, title, true, remote.urlFor(deleteKey))
		viewer := &user.SignedInUser{UserID: snapshotCallerUserID, OrgID: snapshotCallerOrgID, OrgRole: org.RoleViewer}

		status, _ := getDeleteByKey(t, server, deleteKey, viewer)

		require.Equal(t, http.StatusForbidden, status)
		require.Empty(t, remote.requests())
		requireSnapshot(t, svc, viewKey, snapshotOwnerOrgID, title)
	})

	t.Run("anonymous caller cannot delete by key when public mode is off", func(t *testing.T) {
		const (
			viewKey   = "anon-victim-view"
			deleteKey = "anon-victim-delete"
			title     = "anon-victim-dashboard"
		)
		remote := newExternalDeleteServer(t)
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotOwnerUserID, viewKey, deleteKey, title, true, remote.urlFor(deleteKey))

		status, _ := getDeleteByKey(t, server, deleteKey, nil)

		require.Equal(t, http.StatusUnauthorized, status)
		require.Empty(t, remote.requests())
		requireSnapshot(t, svc, viewKey, snapshotOwnerOrgID, title)
	})

	t.Run("delete by view key from another org does not delete or call the external URL", func(t *testing.T) {
		const (
			viewKey   = "viewkey-victim-view"
			deleteKey = "viewkey-victim-delete"
			title     = "viewkey-victim-dashboard"
		)
		remote := newExternalDeleteServer(t)
		seedSnapshot(t, svc, snapshotOwnerOrgID, snapshotOwnerUserID, viewKey, deleteKey, title, true, remote.urlFor(deleteKey))

		status, message := deleteByViewKey(t, server, viewKey, caller)

		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, "OrgID mismatch", message)
		require.Empty(t, remote.requests())
		requireSnapshot(t, svc, viewKey, snapshotOwnerOrgID, title)
	})
}

// TestIntegrationSnapshotDeleteByKeyBindsTheAuthorizedRow fails when the handler reads a
// snapshot, decides it may be deleted, and the subsequent DELETE matches only the delete
// key. The read row is retargeted and another organization's snapshot is inserted under
// that key before the DELETE runs, which is the window between the check and the write.
func TestIntegrationSnapshotDeleteByKeyBindsTheAuthorizedRow(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	t.Setenv("no_proxy", "127.0.0.1,localhost")

	const (
		viewKey   = "bound-view"
		deleteKey = "bound-delete"
		title     = "bound-dashboard"
	)

	sqlStore := db.NewTestStore(t)
	inner := newSnapshotService(sqlStore)
	seedSnapshot(t, inner, snapshotCallerOrgID, snapshotCallerUserID, viewKey, deleteKey, title, false, "")

	victimDashboard := dashboardWithTitle(t, "other-org-dashboard")
	racing := &retargetOnDelete{
		Service:          inner,
		sql:              sqlStore,
		deleteKey:        deleteKey,
		callerOrg:        snapshotCallerOrgID,
		victimOrg:        snapshotOwnerOrgID,
		victimDashboard:  victimDashboard,
		authorizedView:   viewKey,
		authorizedDelete: deleteKey + "-authorized",
	}
	server := newSnapshotAPIServer(t, racing)
	caller := snapshotDeleter(snapshotCallerOrgID, snapshotCallerUserID)

	_, _ = getDeleteByKey(t, server, deleteKey, caller)

	require.NoError(t, racing.swapErr)
	require.True(t, racing.swapped, "delete must reach the store so the org predicate can be applied")

	got, err := inner.GetDashboardSnapshot(context.Background(), &dashboardsnapshots.GetDashboardSnapshotQuery{DeleteKey: deleteKey})
	require.NoError(t, err)
	require.Equal(t, snapshotOwnerOrgID, got.OrgID)
	require.Equal(t, "other-org-dashboard", got.Dashboard.Get("title").MustString())
}

// retargetOnDelete moves the snapshot that was just read off its delete key and inserts
// another organization's snapshot under that key before the real DELETE. A DELETE that
// filters only on delete_key removes the other organization's row.
type retargetOnDelete struct {
	dashboardsnapshots.Service
	sql              db.DB
	deleteKey        string
	callerOrg        int64
	victimOrg        int64
	victimDashboard  *common.Unstructured
	authorizedView   string
	authorizedDelete string

	once    sync.Once
	swapped bool
	swapErr error
}

func (r *retargetOnDelete) DeleteDashboardSnapshot(ctx context.Context, cmd *dashboardsnapshots.DeleteDashboardSnapshotCommand) error {
	if cmd != nil && cmd.DeleteKey == r.deleteKey {
		r.once.Do(func() {
			r.swapped = true
			r.swapErr = r.sql.WithDbSession(ctx, func(sess *db.Session) error {
				res, err := sess.Exec(
					"UPDATE dashboard_snapshot SET delete_key = ? WHERE delete_key = ? AND org_id = ?",
					r.authorizedDelete, r.deleteKey, r.callerOrg,
				)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				if n != 1 {
					return errExpectedOneRow
				}
				return nil
			})
			if r.swapErr != nil {
				return
			}
			_, r.swapErr = r.Service.CreateDashboardSnapshot(ctx, &dashboardsnapshots.CreateDashboardSnapshotCommand{
				DashboardCreateCommand: snapshot.DashboardCreateCommand{
					Name:      "other-org-dashboard",
					Dashboard: r.victimDashboard,
					Expires:   24 * 60 * 60,
				},
				Key:       r.authorizedView + "-victim",
				DeleteKey: r.deleteKey,
				OrgID:     r.victimOrg,
				UserID:    snapshotOwnerUserID,
			})
		})
		if r.swapErr != nil {
			return r.swapErr
		}
	}
	return r.Service.DeleteDashboardSnapshot(ctx, cmd)
}

var errExpectedOneRow = errString("expected to retarget one snapshot row")

type errString string

func (e errString) Error() string { return string(e) }

func newSnapshotService(sqlStore db.DB) dashboardsnapshots.Service {
	store := snapdb.NewStore(sqlStore)
	return snapsvc.ProvideService(store, fakes.NewFakeSecretsService(), &dashboards.FakeDashboardService{})
}

func newSnapshotAPIServer(t *testing.T, svc dashboardsnapshots.Service) *webtest.Server {
	t.Helper()
	return SetupAPITestServer(t, func(hs *HTTPServer) {
		cfg := setting.NewCfg()
		cfg.SnapshotEnabled = true
		cfg.SnapshotPublicMode = false
		hs.Cfg = cfg
		hs.dashboardsnapshotsService = svc
	})
}

func seedSnapshot(t *testing.T, svc dashboardsnapshots.Service, orgID, userID int64, viewKey, deleteKey, title string, external bool, externalDeleteURL string) {
	t.Helper()
	_, err := svc.CreateDashboardSnapshot(context.Background(), &dashboardsnapshots.CreateDashboardSnapshotCommand{
		DashboardCreateCommand: snapshot.DashboardCreateCommand{
			Name:      title,
			Dashboard: dashboardWithTitle(t, title),
			External:  external,
			Expires:   24 * 60 * 60,
		},
		Key:               viewKey,
		DeleteKey:         deleteKey,
		OrgID:             orgID,
		UserID:            userID,
		ExternalURL:       "https://snapshots.example/" + viewKey,
		ExternalDeleteURL: externalDeleteURL,
	})
	require.NoError(t, err)
}

func dashboardWithTitle(t *testing.T, title string) *common.Unstructured {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"title": title})
	require.NoError(t, err)
	dash := &common.Unstructured{}
	require.NoError(t, json.Unmarshal(raw, dash))
	return dash
}

func requireSnapshot(t *testing.T, svc dashboardsnapshots.Service, viewKey string, orgID int64, title string) {
	t.Helper()
	got, err := svc.GetDashboardSnapshot(context.Background(), &dashboardsnapshots.GetDashboardSnapshotQuery{Key: viewKey})
	require.NoError(t, err)
	require.Equal(t, orgID, got.OrgID)
	require.Equal(t, title, got.Dashboard.Get("title").MustString())
}

func requireSnapshotMissing(t *testing.T, svc dashboardsnapshots.Service, viewKey string) {
	t.Helper()
	_, err := svc.GetDashboardSnapshot(context.Background(), &dashboardsnapshots.GetDashboardSnapshotQuery{Key: viewKey})
	require.ErrorIs(t, err, dashboardsnapshots.ErrBaseNotFound)
}

func snapshotDeleter(orgID, userID int64) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  userID,
		OrgID:   orgID,
		OrgRole: org.RoleEditor,
		Permissions: map[int64]map[string][]string{
			orgID: accesscontrol.GroupScopesByActionContext(context.Background(), []accesscontrol.Permission{
				{Action: dashboardsnapshots.ActionSnapshotsDelete},
			}),
		},
	}
}

func getDeleteByKey(t *testing.T, server *webtest.Server, deleteKey string, usr *user.SignedInUser) (int, string) {
	t.Helper()
	req := server.NewGetRequest("/api/snapshots-delete/" + deleteKey)
	if usr != nil {
		req = webtest.RequestWithSignedInUser(req, usr)
	} else {
		// The test server reuses one request context. An explicit unsigned context
		// keeps a previous signed-in user from being treated as this caller.
		req = webtest.RequestWithWebContext(req, &contextmodel.ReqContext{})
	}
	return doSnapshotRequest(t, server, req)
}

func deleteByViewKey(t *testing.T, server *webtest.Server, viewKey string, usr *user.SignedInUser) (int, string) {
	t.Helper()
	req := server.NewRequest(http.MethodDelete, "/api/snapshots/"+viewKey, nil)
	if usr != nil {
		req = webtest.RequestWithSignedInUser(req, usr)
	}
	return doSnapshotRequest(t, server, req)
}

func doSnapshotRequest(t *testing.T, server *webtest.Server, req *http.Request) (int, string) {
	t.Helper()
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	payload, err := simplejson.NewJson(body)
	require.NoError(t, err)
	return res.StatusCode, payload.Get("message").MustString()
}

type externalDeleteServer struct {
	server *httptest.Server
	mu     sync.Mutex
	hits   []string
}

func newExternalDeleteServer(t *testing.T) *externalDeleteServer {
	t.Helper()
	remote := &externalDeleteServer{}
	remote.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote.mu.Lock()
		remote.hits = append(remote.hits, r.URL.EscapedPath())
		remote.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(remote.server.Close)
	return remote
}

func (e *externalDeleteServer) urlFor(deleteKey string) string {
	return e.server.URL + "/api/snapshots-delete/" + deleteKey
}

func (e *externalDeleteServer) requests() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.hits))
	copy(out, e.hits)
	return out
}
