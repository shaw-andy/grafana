package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/kube-openapi/pkg/common"

	authlib "github.com/grafana/authlib/types"
	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/user"
)

// dashboardCanary is a marker placed in the dashboard document. A redirect target
// must not receive it.
const dashboardCanary = "redirect-ssrf-canary"

// placeholderExternalSnapshotToken stands in for the configured external snapshot
// token. Tests only check whether a redirect target is shown this placeholder.
const placeholderExternalSnapshotToken = "placeholder-external-snapshot-token"

// redirectCapture records requests that arrive at a listener standing in for an
// address chosen by the configured snapshot server.
type redirectCapture struct {
	mu     sync.Mutex
	hits   int
	bodies [][]byte
	auths  []string
}

func (c *redirectCapture) record(r *http.Request, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits++
	c.bodies = append(c.bodies, append([]byte(nil), body...))
	c.auths = append(c.auths, r.Header.Get("Authorization"))
}

func (c *redirectCapture) snapshot() (hits int, bodies [][]byte, auths []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	bodies = append([][]byte(nil), c.bodies...)
	auths = append([]string(nil), c.auths...)
	return c.hits, bodies, auths
}

// listenCapture serves on addr (host:port, port 0 allowed) and records every request.
// The returned URL is the address the snapshot server can name in Location.
func listenCapture(t *testing.T, addr string) (string, *redirectCapture) {
	t.Helper()
	capture := &redirectCapture{}
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capture.record(r, body)
		w.Header().Set("Content-Type", "application/json")
		// A successful snapshot document, so a client that follows the redirect
		// treats this listener as the snapshot server.
		_, _ = w.Write([]byte(`{"key":"other-key","deleteKey":"other-delete","url":"http://other.example/snap","deleteUrl":"http://other.example/delete"}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String(), capture
}

func redirectingServer(t *testing.T, status int, location string) (*httptest.Server, *redirectCapture) {
	t.Helper()
	seen := &redirectCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen.record(r, body)
		http.Redirect(w, r, location, status)
	}))
	t.Cleanup(srv.Close)
	return srv, seen
}

func assertRedirectTargetIsolated(t *testing.T, capture *redirectCapture) {
	t.Helper()
	hits, bodies, auths := capture.snapshot()
	assert.Zero(t, hits, "configured snapshot server redirected Grafana to another address and that address was contacted")
	for _, body := range bodies {
		assert.NotContains(t, string(body), dashboardCanary, "dashboard document was sent to the redirect target")
	}
	for _, auth := range auths {
		assert.NotContains(t, auth, placeholderExternalSnapshotToken, "external snapshot token was presented to the redirect target")
	}
}

type createOKStorage struct{}

func (createOKStorage) New() runtime.Object { return &dashv0.Snapshot{} }
func (createOKStorage) Destroy()            {}
func (createOKStorage) Create(context.Context, runtime.Object, rest.ValidateObjectFunc, *metav1.CreateOptions) (runtime.Object, error) {
	return &dashv0.Snapshot{}, nil
}

func publishExternalSnapshot(t *testing.T, externalURL string) {
	t.Helper()
	const orgID int64 = 1
	namespace := authlib.OrgNamespaceFormatter(orgID)
	testUser := &user.SignedInUser{UserID: 1, OrgID: orgID}

	dashboardService := dashboards.NewFakeDashboardService(t)
	dashboardService.On("GetDashboard", mock.Anything, &dashboards.GetDashboardQuery{
		UID:   "dash-1",
		OrgID: orgID,
	}).Return(&dashboards.Dashboard{UID: "dash-1", OrgID: orgID}, nil)

	routes := GetRoutes(
		dashv0.SnapshotSharingOptions{
			SnapshotsEnabled:      true,
			ExternalEnabled:       true,
			ExternalSnapshotURL:   externalURL,
			ExternalSnapshotToken: placeholderExternalSnapshotToken,
		},
		acmock.New().WithPermissions([]accesscontrol.Permission{{Action: dashboards.ActionSnapshotsCreate}}),
		map[string]common.OpenAPIDefinition{},
		func() rest.Storage { return createOKStorage{} },
		dashboardService,
	)

	body, err := json.Marshal(map[string]any{
		"dashboard": map[string]any{"uid": "dash-1", "title": dashboardCanary},
		"name":      "external snapshot",
		"expires":   3600,
		"external":  true,
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/snapshots/create", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(identity.WithRequester(req.Context(), testUser))
	req = mux.SetURLVars(req, map[string]string{"namespace": namespace})

	recorder := httptest.NewRecorder()
	routes.Namespace[0].Handler(recorder, req)
}

type deleteInnerStorage struct {
	obj runtime.Object
}

func (s *deleteInnerStorage) New() runtime.Object { return &dashv0.Snapshot{} }
func (s *deleteInnerStorage) Destroy()            {}
func (s *deleteInnerStorage) Get(context.Context, string, *metav1.GetOptions) (runtime.Object, error) {
	return s.obj, nil
}
func (s *deleteInnerStorage) Delete(context.Context, string, rest.ValidateObjectFunc, *metav1.DeleteOptions) (runtime.Object, bool, error) {
	return s.obj, true, nil
}

func deleteExternalViaWrapper(t *testing.T, externalURL string) {
	t.Helper()
	external := true
	deleteKey := "delete-key"
	snap := &dashv0.Snapshot{
		Spec: dashv0.SnapshotSpec{
			External:  &external,
			DeleteKey: &deleteKey,
		},
	}
	wrapped := NewStorageWrapper(&deleteInnerStorage{obj: snap}, dashv0.SnapshotSharingOptions{
		ExternalSnapshotURL:   externalURL,
		ExternalSnapshotToken: placeholderExternalSnapshotToken,
	})
	deleter, ok := wrapped.(rest.GracefulDeleter)
	require.True(t, ok)
	_, _, _ = deleter.Delete(context.Background(), "snap-1", nil, &metav1.DeleteOptions{})
}

func TestExternalSnapshotPublishDoesNotFollowRedirectToAnotherHost(t *testing.T) {
	t.Run("kubernetes API push", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, true)
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				otherURL, capture := listenCapture(t, "127.0.0.2:0")
				snapshotSrv, configured := redirectingServer(t, status, otherURL+"/from-snapshot-server")
				publishExternalSnapshot(t, snapshotSrv.URL)
				configuredHits, _, _ := configured.snapshot()
				require.NotZero(t, configuredHits, "publish never contacted the configured snapshot server")
				assertRedirectTargetIsolated(t, capture)
			})
		}
	})

	t.Run("legacy snapshots API", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, false)
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				otherURL, capture := listenCapture(t, "127.0.0.2:0")
				snapshotSrv, configured := redirectingServer(t, status, otherURL+"/from-snapshot-server")
				publishExternalSnapshot(t, snapshotSrv.URL)
				configuredHits, _, _ := configured.snapshot()
				require.NotZero(t, configuredHits, "publish never contacted the configured snapshot server")
				assertRedirectTargetIsolated(t, capture)
			})
		}
	})
}

func TestExternalSnapshotDeleteDoesNotFollowRedirectToAnotherHost(t *testing.T) {
	t.Run("kubernetes API delete", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, true)
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				otherURL, capture := listenCapture(t, "127.0.0.2:0")
				snapshotSrv, configured := redirectingServer(t, status, otherURL+"/from-snapshot-server")
				deleteExternalViaWrapper(t, snapshotSrv.URL)
				configuredHits, _, _ := configured.snapshot()
				require.NotZero(t, configuredHits, "delete never contacted the configured snapshot server")
				assertRedirectTargetIsolated(t, capture)
			})
		}
	})

	t.Run("legacy snapshots-delete", func(t *testing.T) {
		setExternalSnapshotsK8SAPIPushToggle(t, false)
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				otherURL, capture := listenCapture(t, "127.0.0.2:0")
				snapshotSrv, configured := redirectingServer(t, status, otherURL+"/from-snapshot-server")
				deleteExternalViaWrapper(t, snapshotSrv.URL)
				configuredHits, _, _ := configured.snapshot()
				require.NotZero(t, configuredHits, "delete never contacted the configured snapshot server")
				assertRedirectTargetIsolated(t, capture)
			})
		}
	})
}

func TestExternalSnapshotPublishDoesNotDeliverDashboardOrTokenOnSameHostRedirect(t *testing.T) {
	// Same hostname as the configured snapshot URL, different port. The default
	// client still replays a 307 body and still sends Authorization to that
	// hostname. Neither may show up on the other port.
	setExternalSnapshotsK8SAPIPushToggle(t, true)
	otherURL, capture := listenCapture(t, "127.0.0.1:0")
	snapshotSrv, configured := redirectingServer(t, http.StatusTemporaryRedirect, otherURL+"/from-snapshot-server")
	publishExternalSnapshot(t, snapshotSrv.URL)
	configuredHits, _, _ := configured.snapshot()
	require.NotZero(t, configuredHits, "publish never contacted the configured snapshot server")

	_, bodies, auths := capture.snapshot()
	joined := ""
	for _, body := range bodies {
		joined += string(body)
	}
	assert.NotContains(t, joined, dashboardCanary, "dashboard document was sent to another port chosen by the snapshot server")
	for _, auth := range auths {
		assert.NotContains(t, auth, placeholderExternalSnapshotToken, "external snapshot token was presented to another port chosen by the snapshot server")
	}
}
