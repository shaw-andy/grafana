package snapshot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"

	authlib "github.com/grafana/authlib/types"
	dashV0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
)

const (
	// Markers stand in for panel data a sharer published. They are not credentials.
	expiredPanelMarker = "expired-snapshot-panel-payload"
	livePanelMarker    = "live-snapshot-panel-payload"
)

// statusResponder records the status the connect handler reports to the apiserver.
type statusResponder struct {
	code int
	obj  runtime.Object
	err  error
}

func (r *statusResponder) Object(code int, obj runtime.Object) {
	r.code = code
	r.obj = obj
}

func (r *statusResponder) Error(err error) {
	r.err = err
}

// fixedSnapshotGetter always returns the same object. A second lookup cannot
// launder an expired snapshot into a different document.
type fixedSnapshotGetter struct {
	obj runtime.Object
	err error
}

func (g fixedSnapshotGetter) Get(context.Context, string, *metav1.GetOptions) (runtime.Object, error) {
	return g.obj, g.err
}

func dashboardJSON(t *testing.T, marker string) *simplejson.Json {
	t.Helper()
	dash, err := simplejson.NewJson([]byte(`{"title":"shared","panels":[{"snapshotData":"` + marker + `"}]}`))
	require.NoError(t, err)
	return dash
}

func snapshotWithExpiry(t *testing.T, key string, expires time.Time, marker string) *dashboardsnapshots.DashboardSnapshot {
	t.Helper()
	now := time.Now()
	return &dashboardsnapshots.DashboardSnapshot{
		Name:      key,
		Key:       key,
		DeleteKey: key + "-delete",
		OrgID:     1,
		Expires:   expires,
		Created:   now,
		Updated:   now,
		Dashboard: dashboardJSON(t, marker),
	}
}

func legacyStore(t *testing.T, svc dashboardsnapshots.Service) *SnapshotLegacyStore {
	t.Helper()
	return &SnapshotLegacyStore{
		ResourceInfo: dashV0.SnapshotResourceInfo,
		Service:      svc,
		Namespacer:   authlib.OrgNamespaceFormatter,
	}
}

func listCtx() context.Context {
	ctx := identity.WithRequester(ctxForOrg(1), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		OrgID:     1,
		Namespace: "default",
		OrgRole:   identity.RoleAdmin,
	})
	return ctx
}

func assertNotFound(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Truef(t, apierrors.IsNotFound(err), "expected NotFound, got %v", err)
}

func payloadOf(t *testing.T, responder *statusResponder, rec *httptest.ResponseRecorder) string {
	t.Helper()
	body := rec.Body.String()
	if responder.obj != nil {
		encoded, err := json.Marshal(responder.obj)
		require.NoError(t, err)
		body += string(encoded)
	}
	if responder.err != nil {
		body += responder.err.Error()
	}
	return body
}

// assertDashboardHidden fails when the subresource writes the published panel
// data. NotFound is required so the response does not reveal that the key existed.
func assertDashboardHidden(t *testing.T, connectErr error, handler http.Handler, responder *statusResponder, marker string) {
	t.Helper()
	if connectErr != nil {
		assertNotFound(t, connectErr)
		require.Nil(t, handler)
		return
	}
	require.NotNil(t, handler)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := payloadOf(t, responder, rec)
	require.NotContains(t, body, marker)
	if responder.err != nil {
		assertNotFound(t, responder.err)
		return
	}
	require.Equalf(t, http.StatusNotFound, responder.code, "body %s", body)
}

func assertDashboardServed(t *testing.T, connectErr error, handler http.Handler, responder *statusResponder, marker string) {
	t.Helper()
	require.NoError(t, connectErr)
	require.NotNil(t, handler)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.NoError(t, responder.err)
	require.Equal(t, http.StatusOK, responder.code)
	require.Contains(t, payloadOf(t, responder, rec), marker)
}

func connectDashboard(t *testing.T, getter rest.Getter, name string) (http.Handler, error, *statusResponder) {
	t.Helper()
	storage, err := NewDashboardREST(getter)
	require.NoError(t, err)
	responder := &statusResponder{}
	handler, err := storage.(rest.Connecter).Connect(ctxForOrg(1), name, nil, responder)
	return handler, err, responder
}

func TestExpiredSnapshotGetReturnsNotFound(t *testing.T) {
	const key = "public-view-key"
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, &dashboardsnapshots.GetDashboardSnapshotQuery{Key: key}).
		Return(snapshotWithExpiry(t, key, time.Now().Add(-time.Minute), expiredPanelMarker), nil)
	store := legacyStore(t, svc)

	obj, err := store.Get(ctxForOrg(1), key, &metav1.GetOptions{})
	assertNotFound(t, err)
	if obj != nil {
		encoded, marshalErr := json.Marshal(obj)
		require.NoError(t, marshalErr)
		require.NotContains(t, string(encoded), expiredPanelMarker)
	}
}

func TestUnexpiredSnapshotGetStillReturnsDashboard(t *testing.T) {
	const key = "public-view-key"
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, &dashboardsnapshots.GetDashboardSnapshotQuery{Key: key}).
		Return(snapshotWithExpiry(t, key, time.Now().Add(time.Hour), livePanelMarker), nil)
	store := legacyStore(t, svc)

	obj, err := store.Get(ctxForOrg(1), key, &metav1.GetOptions{})
	require.NoError(t, err)
	encoded, marshalErr := json.Marshal(obj)
	require.NoError(t, marshalErr)
	require.Contains(t, string(encoded), livePanelMarker)
}

func TestExpiredSnapshotDashboardSubresourceOmitsPanelData(t *testing.T) {
	const key = "public-view-key"
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, &dashboardsnapshots.GetDashboardSnapshotQuery{Key: key}).
		Return(snapshotWithExpiry(t, key, time.Now().Add(-time.Minute), expiredPanelMarker), nil)

	handler, err, responder := connectDashboard(t, legacyStore(t, svc), key)
	assertDashboardHidden(t, err, handler, responder, expiredPanelMarker)
}

func TestUnexpiredSnapshotDashboardSubresourceStillServesPanelData(t *testing.T) {
	const key = "public-view-key"
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, &dashboardsnapshots.GetDashboardSnapshotQuery{Key: key}).
		Return(snapshotWithExpiry(t, key, time.Now().Add(time.Hour), livePanelMarker), nil)

	handler, err, responder := connectDashboard(t, legacyStore(t, svc), key)
	assertDashboardServed(t, err, handler, responder, livePanelMarker)
}

func TestExpiredSnapshotDashboardSubresourceHidesObjectFromAnyGetter(t *testing.T) {
	const key = "public-view-key"
	expires := time.Now().Add(-time.Minute).UnixMilli()
	expired := &dashV0.Snapshot{
		ObjectMeta: metav1.ObjectMeta{Name: key, Namespace: "default"},
		Spec: dashV0.SnapshotSpec{
			Expires:   &expires,
			Dashboard: map[string]any{"panels": []any{map[string]any{"snapshotData": expiredPanelMarker}}},
		},
	}

	handler, err, responder := connectDashboard(t, fixedSnapshotGetter{obj: expired}, key)
	assertDashboardHidden(t, err, handler, responder, expiredPanelMarker)
}

func TestSnapshotWithoutExpiryDashboardSubresourceStillServesPanelData(t *testing.T) {
	const key = "public-view-key"
	// A nil expiry is how a snapshot that does not expire is represented after conversion.
	never := &dashV0.Snapshot{
		ObjectMeta: metav1.ObjectMeta{Name: key, Namespace: "default"},
		Spec: dashV0.SnapshotSpec{
			Dashboard: map[string]any{"panels": []any{map[string]any{"snapshotData": livePanelMarker}}},
		},
	}

	handler, err, responder := connectDashboard(t, fixedSnapshotGetter{obj: never}, key)
	assertDashboardServed(t, err, handler, responder, livePanelMarker)
}

func TestExpiredSnapshotListOmitsExpiredDocuments(t *testing.T) {
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("SearchDashboardSnapshots", mock.Anything, mock.Anything).
		Return(dashboardsnapshots.DashboardSnapshotsList{
			{
				Key:     "expired-key",
				Name:    "expired",
				OrgID:   1,
				Expires: time.Now().Add(-time.Hour),
				Created: time.Now(),
				Updated: time.Now(),
			},
			{
				Key:     "live-key",
				Name:    "live",
				OrgID:   1,
				Expires: time.Now().Add(time.Hour),
				Created: time.Now(),
				Updated: time.Now(),
			},
		}, nil)
	store := legacyStore(t, svc)

	obj, err := store.List(listCtx(), &internalversion.ListOptions{})
	require.NoError(t, err)
	list, ok := obj.(*dashV0.SnapshotList)
	require.True(t, ok)
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		names = append(names, item.Name)
		encoded, marshalErr := json.Marshal(item)
		require.NoError(t, marshalErr)
		require.NotContains(t, string(encoded), "expired-key")
	}
	require.NotContains(t, names, "expired-key")
	require.Contains(t, names, "live-key")
}

func TestExpiredSnapshotDeleteKeyListOmitsDashboard(t *testing.T) {
	const deleteKey = "owner-delete-key"
	svc := dashboardsnapshots.NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, &dashboardsnapshots.GetDashboardSnapshotQuery{DeleteKey: deleteKey}).
		Return(&dashboardsnapshots.DashboardSnapshot{
			Key:       "expired-key",
			DeleteKey: deleteKey,
			OrgID:     1,
			Expires:   time.Now().Add(-time.Hour),
			Created:   time.Now(),
			Updated:   time.Now(),
			Dashboard: dashboardJSON(t, expiredPanelMarker),
		}, nil)
	store := legacyStore(t, svc)

	obj, err := store.List(ctxForOrg(1), &internalversion.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("spec.deleteKey", deleteKey),
	})
	if err != nil {
		assertNotFound(t, err)
		return
	}
	list, ok := obj.(*dashV0.SnapshotList)
	require.True(t, ok)
	encoded, marshalErr := json.Marshal(list)
	require.NoError(t, marshalErr)
	require.NotContains(t, string(encoded), expiredPanelMarker)
	require.Empty(t, list.Items)
}
