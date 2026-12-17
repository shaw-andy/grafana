package snapshot

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/klog/v2"

	authlib "github.com/grafana/authlib/types"
	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	commonv0 "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
	"github.com/grafana/grafana/pkg/services/user"
)

// oversizedFieldBytes is far larger than a snapshot create or delete reply,
// which is a handful of short strings. Fully decoding or buffering a body of
// this size shows up as an allocation on the same order as the body.
const oversizedFieldBytes = 16 << 20

// TestExternalSnapshotResponseSizeIsBounded checks that publishing or deleting
// an external snapshot cannot pin an arbitrarily large snapshot-host reply in
// memory. The fixture is valid JSON so a decoder that accepts it keeps the
// payload, and it is sent without a Content-Length so a header check alone
// does not see the size.
func TestExternalSnapshotResponseSizeIsBounded(t *testing.T) {
	quietKlog(t)
	body := hugeSnapshotResponse(oversizedFieldBytes)
	// A full read allocates at least the oversized field. Stay under half the
	// on-wire body so a small cap still passes and buffering the fixture does not.
	maxAlloc := uint64(len(body) / 2)

	t.Run("legacy create response", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusOK, body)
		cmd := sampleSnapshotCommand()
		opts := dashv0.SnapshotSharingOptions{ExternalSnapshotURL: srv.URL}

		warmLegacyCreate(t, cmd)

		var sink any
		var err error
		delta := allocDuring(func() {
			var resp *dashv0.DashboardCreateResponse
			resp, err = createExternalSnapshotLegacy(cmd, opts)
			sink = resp
		})
		runtime.KeepAlive(sink)
		require.Error(t, err)
		require.Less(t, delta, maxAlloc, "legacy external create retained %d bytes from a %d byte snapshot-host response", delta, len(body))
	})

	t.Run("kubernetes create response", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusOK, body)
		cmd := sampleSnapshotCommand()
		opts := dashv0.SnapshotSharingOptions{
			ExternalSnapshotURL:   srv.URL,
			ExternalSnapshotToken: "placeholder-token",
		}

		warmK8sCreate(t, cmd)

		var sink any
		var err error
		delta := allocDuring(func() {
			var resp *dashv0.DashboardCreateResponse
			resp, err = createExternalSnapshot(cmd, opts)
			sink = resp
		})
		runtime.KeepAlive(sink)
		require.Error(t, err)
		require.Less(t, delta, maxAlloc, "kubernetes external create retained %d bytes from a %d byte snapshot-host response", delta, len(body))
	})

	t.Run("kubernetes delete error response", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusInternalServerError, body)
		var err error
		delta := allocDuring(func() {
			err = deleteExternalSnapshot(srv.URL+"/apis/dashboard.grafana.app/v0alpha1/namespaces/default/snapshots/delete/del-key", "placeholder-token")
		})
		require.Error(t, err)
		require.Less(t, delta, maxAlloc, "kubernetes external delete retained %d bytes from a %d byte error response", delta, len(body))
	})

	t.Run("legacy delete error response", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusInternalServerError, body)
		var err error
		delta := allocDuring(func() {
			err = deleteExternalSnapshotLegacy(srv.URL + "/api/snapshots-delete/del-key")
		})
		require.Error(t, err)
		require.Less(t, delta, maxAlloc, "legacy external delete retained %d bytes from a %d byte error response", delta, len(body))
	})

	t.Run("create route legacy push", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, false)
		assertCreateRouteBoundsResponse(t, body, maxAlloc)
	})

	t.Run("create route kubernetes push", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, true)
		assertCreateRouteBoundsResponse(t, body, maxAlloc)
	})

	t.Run("storage delete kubernetes push", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, true)
		assertStorageDeleteBoundsResponse(t, body, maxAlloc)
	})

	t.Run("storage delete legacy push", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, false)
		assertStorageDeleteBoundsResponse(t, body, maxAlloc)
	})
}

// TestExternalSnapshotSmallResponseStillAccepted pins the other side of the
// bound: an ordinary snapshot-host reply is still decoded and returned.
func TestExternalSnapshotSmallResponseStillAccepted(t *testing.T) {
	quietKlog(t)
	body := []byte(`{"key":"k","deleteKey":"d","url":"https://snapshots.example/s","deleteUrl":"https://snapshots.example/d"}`)

	t.Run("legacy create", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusOK, body)
		resp, err := createExternalSnapshotLegacy(sampleSnapshotCommand(), dashv0.SnapshotSharingOptions{ExternalSnapshotURL: srv.URL})
		require.NoError(t, err)
		require.Equal(t, "k", resp.Key)
		require.Equal(t, "d", resp.DeleteKey)
		require.Equal(t, "https://snapshots.example/s", resp.URL)
	})

	t.Run("kubernetes create", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusOK, body)
		resp, err := createExternalSnapshot(sampleSnapshotCommand(), dashv0.SnapshotSharingOptions{ExternalSnapshotURL: srv.URL})
		require.NoError(t, err)
		require.Equal(t, "k", resp.Key)
		require.Equal(t, "d", resp.DeleteKey)
	})

	t.Run("kubernetes delete success does not require a body", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusOK, nil)
		require.NoError(t, deleteExternalSnapshot(srv.URL+"/delete/del-key", ""))
	})

	t.Run("legacy delete success does not require a body", func(t *testing.T) {
		srv := newSnapshotHost(t, http.StatusOK, nil)
		require.NoError(t, deleteExternalSnapshotLegacy(srv.URL+"/api/snapshots-delete/del-key"))
	})
}

func assertCreateRouteBoundsResponse(t *testing.T, body []byte, maxAlloc uint64) {
	t.Helper()
	const orgID int64 = 1
	namespace := authlib.OrgNamespaceFormatter(orgID)
	testUser := &user.SignedInUser{UserID: 1, OrgID: orgID}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	options := dashv0.SnapshotSharingOptions{
		SnapshotsEnabled:      true,
		ExternalEnabled:       true,
		ExternalSnapshotURL:   srv.URL,
		ExternalSnapshotToken: "placeholder-token",
	}
	dashboardService := dashboards.NewFakeDashboardService(t)
	dashboardService.On("GetDashboard", mock.Anything, &dashboards.GetDashboardQuery{
		UID:   "dash-1",
		OrgID: orgID,
	}).Return(&dashboards.Dashboard{UID: "dash-1", OrgID: orgID}, nil)

	mockStorage := grafanarest.NewMockStorage(t)
	mockStorage.On("Create", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(&dashv0.Snapshot{}, nil).Maybe()

	routes := GetRoutes(
		options,
		acmock.New().WithPermissions([]accesscontrol.Permission{{Action: dashboards.ActionSnapshotsCreate}}),
		nil,
		func() rest.Storage { return mockStorage },
		dashboardService,
	)
	require.NotEmpty(t, routes.Namespace)

	reqBody := []byte(`{"dashboard":{"uid":"dash-1","title":"test"},"name":"external snapshot","external":true}`)
	req := httptest.NewRequest(http.MethodPost, "/snapshots/create", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(identity.WithRequester(req.Context(), testUser))
	req = mux.SetURLVars(req, map[string]string{"namespace": namespace})

	recorder := httptest.NewRecorder()
	handler := routes.Namespace[0].Handler
	delta := allocDuring(func() {
		handler(recorder, req)
	})

	require.Equal(t, int32(1), hits.Load(), "create route did not call the snapshot host")
	require.GreaterOrEqual(t, recorder.Code, 400)
	require.Less(t, delta, maxAlloc, "create route retained %d bytes from a %d byte snapshot-host response", delta, len(body))
}

func assertStorageDeleteBoundsResponse(t *testing.T, body []byte, maxAlloc uint64) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	external := true
	deleteKey := "del-key"
	snap := &dashv0.Snapshot{
		ObjectMeta: metav1.ObjectMeta{Name: "snap-1"},
		Spec: dashv0.SnapshotSpec{
			External:  &external,
			DeleteKey: &deleteKey,
		},
	}
	mockStorage := grafanarest.NewMockStorage(t)
	mockStorage.On("Get", mock.Anything, "snap-1", mock.Anything).Return(snap, nil).Maybe()
	mockStorage.On("Delete", mock.Anything, "snap-1", mock.Anything, mock.Anything).
		Return(&dashv0.Snapshot{}, true, nil).Maybe()

	wrapped := NewStorageWrapper(mockStorage, dashv0.SnapshotSharingOptions{
		ExternalSnapshotURL:   srv.URL,
		ExternalSnapshotToken: "placeholder-token",
	})
	deleter, ok := wrapped.(rest.GracefulDeleter)
	require.True(t, ok)

	var err error
	delta := allocDuring(func() {
		_, _, err = deleter.Delete(context.Background(), "snap-1", nil, &metav1.DeleteOptions{})
	})
	require.Equal(t, int32(1), hits.Load(), "storage delete did not call the snapshot host")
	require.Error(t, err)
	require.Less(t, delta, maxAlloc, "storage delete retained %d bytes from a %d byte error response", delta, len(body))
}

func sampleSnapshotCommand() *dashboardsnapshots.CreateDashboardSnapshotCommand {
	cmd := &dashboardsnapshots.CreateDashboardSnapshotCommand{}
	cmd.Name = "external snapshot"
	cmd.Expires = 60
	cmd.Dashboard = &commonv0.Unstructured{Object: map[string]any{"uid": "dash-1", "title": "test"}}
	return cmd
}

func warmLegacyCreate(t *testing.T, cmd *dashboardsnapshots.CreateDashboardSnapshotCommand) {
	t.Helper()
	srv := newSnapshotHost(t, http.StatusOK, []byte(`{"key":"k","deleteKey":"d","url":"https://snapshots.example/s","deleteUrl":"https://snapshots.example/d"}`))
	_, err := createExternalSnapshotLegacy(cmd, dashv0.SnapshotSharingOptions{ExternalSnapshotURL: srv.URL})
	require.NoError(t, err)
}

func warmK8sCreate(t *testing.T, cmd *dashboardsnapshots.CreateDashboardSnapshotCommand) {
	t.Helper()
	srv := newSnapshotHost(t, http.StatusOK, []byte(`{"key":"k","deleteKey":"d","url":"https://snapshots.example/s","deleteUrl":"https://snapshots.example/d"}`))
	_, err := createExternalSnapshot(cmd, dashv0.SnapshotSharingOptions{ExternalSnapshotURL: srv.URL})
	require.NoError(t, err)
}

func newSnapshotHost(t *testing.T, status int, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if len(body) > 0 {
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hugeSnapshotResponse(fieldBytes int) []byte {
	var b bytes.Buffer
	b.Grow(fieldBytes + 96)
	b.WriteString(`{"key":"`)
	b.Write(bytes.Repeat([]byte("k"), fieldBytes))
	b.WriteString(`","deleteKey":"del","url":"https://snapshots.example/s","deleteUrl":"https://snapshots.example/d"}`)
	return b.Bytes()
}

func allocDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// quietKlog keeps the delete path from writing the snapshot-host body to the
// test log. The allocation still happens inside the client before klog formats it.
func quietKlog(t *testing.T) {
	t.Helper()
	state := klog.CaptureState()
	t.Cleanup(state.Restore)
	fs := flag.NewFlagSet("klog", flag.ContinueOnError)
	klog.InitFlags(fs)
	require.NoError(t, fs.Set("logtostderr", "false"))
	require.NoError(t, fs.Set("alsologtostderr", "false"))
	require.NoError(t, fs.Set("stderrthreshold", "FATAL"))
	klog.SetOutput(io.Discard)
}
