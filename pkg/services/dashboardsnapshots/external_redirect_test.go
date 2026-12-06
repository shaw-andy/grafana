package dashboardsnapshots

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	snapshot "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// snapshotBodyMarker is embedded in the dashboard publish body so a test can
// see whether that body was sent. snapshotTokenPlaceholder is not a secret.
const (
	snapshotBodyMarker       = "snapshot-body-marker"
	snapshotTokenPlaceholder = "placeholder-external-snapshot-token"
)

// seenRequest is the part of an outbound snapshot request these tests assert on.
// The Authorization value is not stored, only whether it was the placeholder.
type seenRequest struct {
	Method             string
	Host               string
	Path               string
	HasMarker          bool
	HasPlaceholderAuth bool
}

type requestLog struct {
	mu   sync.Mutex
	seen []seenRequest
}

func (l *requestLog) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, seenRequest{
		Method:             r.Method,
		Host:               r.Host,
		Path:               r.URL.RequestURI(),
		HasMarker:          strings.Contains(string(body), snapshotBodyMarker),
		HasPlaceholderAuth: r.Header.Get("Authorization") == "Bearer "+snapshotTokenPlaceholder,
	})
}

func (l *requestLog) all() []seenRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]seenRequest, len(l.seen))
	copy(out, l.seen)
	return out
}

func writeSnapshotResult(w http.ResponseWriter, key string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"key":       key,
		"deleteKey": "delete-key",
		"url":       "https://snapshots.example/snapshot/" + key,
		"deleteUrl": "https://snapshots.example/api/snapshots-delete/delete-key",
	})
}

// The Location header is chosen by the configured snapshot host. A check has to
// look at the URL the client is about to request: the header text can mention
// the configured host while the request is addressed somewhere else.
func locationMentioningConfiguredHost(t *testing.T, configuredHost, other *url.URL) string {
	t.Helper()
	loc := other.String() + "/internal-metadata?allowed=" + configuredHost.Host
	parsed, err := url.Parse(loc)
	require.NoError(t, err)
	require.Equal(t, other.Host, parsed.Host)
	require.Contains(t, loc, configuredHost.Host)
	require.NotEqual(t, configuredHost.Host, parsed.Host)
	return loc
}

func publishExternalSnapshot(t *testing.T, snapshotURL string) *httptest.ResponseRecorder {
	t.Helper()
	svc := NewMockService(t)
	cfg := snapshot.SnapshotSharingOptions{
		SnapshotsEnabled:      true,
		ExternalEnabled:       true,
		ExternalSnapshotURL:   snapshotURL,
		ExternalSnapshotToken: snapshotTokenPlaceholder,
	}
	testUser := createTestUser()
	cmd := CreateDashboardSnapshotCommand{
		DashboardCreateCommand: snapshot.DashboardCreateCommand{
			Dashboard: createTestDashboard(t),
			Name:      snapshotBodyMarker,
			External:  true,
		},
	}
	svc.On("ValidateDashboardExists", mock.Anything, int64(1), "test-dashboard-uid").Return(nil)
	svc.On("CreateDashboardSnapshot", mock.Anything, mock.Anything).
		Return(&DashboardSnapshot{Key: "saved", DeleteKey: "saved-delete"}, nil).Maybe()

	req, err := http.NewRequest(http.MethodPost, "/api/snapshots", nil)
	require.NoError(t, err)
	req = req.WithContext(identity.WithRequester(req.Context(), testUser))
	ctx, recorder := createReqContext(t, req, testUser)
	CreateDashboardSnapshot(ctx, cfg, cmd, svc)
	return recorder
}

func deleteStoredExternalSnapshot(t *testing.T, deleteURL string) error {
	t.Helper()
	svc := NewMockService(t)
	svc.On("GetDashboardSnapshot", mock.Anything, mock.Anything).
		Return(&DashboardSnapshot{
			External:          true,
			ExternalDeleteURL: deleteURL,
			DeleteKey:         "abc",
		}, nil)
	svc.On("DeleteDashboardSnapshot", mock.Anything, mock.Anything).Return(nil).Maybe()
	return DeleteWithKey(context.Background(), "abc", svc)
}

func TestExternalSnapshotRedirectPublishRefusesOtherHost(t *testing.T) {
	statuses := []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect}
	for _, status := range statuses {
		t.Run(http.StatusText(status), func(t *testing.T) {
			internalLog := &requestLog{}
			internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				internalLog.record(r)
				writeSnapshotResult(w, "internal-redirect-target")
			}))
			t.Cleanup(internal.Close)

			snapshotLog := &requestLog{}
			snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				snapshotLog.record(r)
				http.Redirect(w, r, internal.URL+"/internal-metadata", status)
			}))
			t.Cleanup(snapshotSrv.Close)

			recorder := publishExternalSnapshot(t, snapshotSrv.URL)

			require.NotEmpty(t, snapshotLog.all())
			require.True(t, snapshotLog.all()[0].HasMarker, "publish body was not sent to the configured snapshot host")
			require.True(t, snapshotLog.all()[0].HasPlaceholderAuth, "placeholder token was not sent to the configured snapshot host")
			require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
			require.NotEqual(t, http.StatusOK, recorder.Code)
		})
	}

	t.Run("localhost alias of another port", func(t *testing.T) {
		internalLog := &requestLog{}
		internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			internalLog.record(r)
			writeSnapshotResult(w, "internal-redirect-target")
		}))
		t.Cleanup(internal.Close)
		other, err := url.Parse(internal.URL)
		require.NoError(t, err)
		_, otherPort, err := net.SplitHostPort(other.Host)
		require.NoError(t, err)

		snapshotLog := &requestLog{}
		snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			snapshotLog.record(r)
			http.Redirect(w, r, "http://localhost:"+otherPort+"/internal-metadata", http.StatusFound)
		}))
		t.Cleanup(snapshotSrv.Close)

		recorder := publishExternalSnapshot(t, snapshotSrv.URL)
		require.NotEmpty(t, snapshotLog.all())
		require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
		require.NotEqual(t, http.StatusOK, recorder.Code)
	})
}

func TestExternalSnapshotRedirectPublishAllowsSameHost(t *testing.T) {
	snapshotLog := &requestLog{}
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshotLog.record(r)
		if strings.HasSuffix(r.URL.Path, "/done") {
			writeSnapshotResult(w, "published-on-configured-host")
			return
		}
		http.Redirect(w, r, r.URL.Path+"/done", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(snapshotSrv.Close)

	recorder := publishExternalSnapshot(t, snapshotSrv.URL)
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Len(t, snapshotLog.all(), 2)
	require.True(t, snapshotLog.all()[0].HasMarker)
	require.True(t, snapshotLog.all()[0].HasPlaceholderAuth)
	for _, seen := range snapshotLog.all() {
		require.Equal(t, snapshotLog.all()[0].Host, seen.Host)
	}

	var response map[string]any
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
	require.Equal(t, "https://snapshots.example/snapshot/published-on-configured-host", response["url"])
}

func TestExternalSnapshotRedirectPublishRefusesLaterHop(t *testing.T) {
	internalLog := &requestLog{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalLog.record(r)
		writeSnapshotResult(w, "internal-redirect-target")
	}))
	t.Cleanup(internal.Close)

	snapshotLog := &requestLog{}
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshotLog.record(r)
		if strings.HasSuffix(r.URL.Path, "/hop") {
			http.Redirect(w, r, internal.URL+"/internal-metadata", http.StatusTemporaryRedirect)
			return
		}
		http.Redirect(w, r, r.URL.Path+"/hop", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(snapshotSrv.Close)

	recorder := publishExternalSnapshot(t, snapshotSrv.URL)
	require.Len(t, snapshotLog.all(), 2, "the same-host hop should be followed, and only that hop")
	require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
	require.NotEqual(t, http.StatusOK, recorder.Code)
}

func TestExternalSnapshotRedirectPublishRefusesLocationThatMentionsConfiguredHost(t *testing.T) {
	internalLog := &requestLog{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalLog.record(r)
		writeSnapshotResult(w, "internal-redirect-target")
	}))
	t.Cleanup(internal.Close)
	other, err := url.Parse(internal.URL)
	require.NoError(t, err)

	snapshotLog := &requestLog{}
	var loc string
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshotLog.record(r)
		http.Redirect(w, r, loc, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(snapshotSrv.Close)
	snapshotURL, err := url.Parse(snapshotSrv.URL)
	require.NoError(t, err)
	loc = locationMentioningConfiguredHost(t, snapshotURL, other)

	recorder := publishExternalSnapshot(t, snapshotSrv.URL)
	require.NotEmpty(t, snapshotLog.all())
	require.True(t, snapshotLog.all()[0].HasMarker)
	require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
	require.NotEqual(t, http.StatusOK, recorder.Code)
}

func TestExternalSnapshotRedirectPublishRefusesUserinfoHost(t *testing.T) {
	internalLog := &requestLog{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalLog.record(r)
		writeSnapshotResult(w, "internal-redirect-target")
	}))
	t.Cleanup(internal.Close)
	other, err := url.Parse(internal.URL)
	require.NoError(t, err)

	var loc string
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loc, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(snapshotSrv.Close)
	configured, err := url.Parse(snapshotSrv.URL)
	require.NoError(t, err)
	raw := &url.URL{
		Scheme: other.Scheme,
		User:   url.User(configured.Host),
		Host:   other.Host,
		Path:   "/internal-metadata",
	}
	parsed, err := url.Parse(raw.String())
	require.NoError(t, err)
	require.Equal(t, other.Host, parsed.Host)
	loc = raw.String()

	recorder := publishExternalSnapshot(t, snapshotSrv.URL)
	require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
	require.NotEqual(t, http.StatusOK, recorder.Code)
}

func TestExternalSnapshotRedirectPublishRefusesProtocolRelativeLocation(t *testing.T) {
	internalLog := &requestLog{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalLog.record(r)
		writeSnapshotResult(w, "internal-redirect-target")
	}))
	t.Cleanup(internal.Close)
	other, err := url.Parse(internal.URL)
	require.NoError(t, err)

	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "//"+other.Host+"/internal-metadata", http.StatusFound)
	}))
	t.Cleanup(snapshotSrv.Close)

	recorder := publishExternalSnapshot(t, snapshotSrv.URL)
	require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
	require.NotEqual(t, http.StatusOK, recorder.Code)
}

func TestExternalSnapshotRedirectDeleteRefusesOtherHost(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			internalLog := &requestLog{}
			internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				internalLog.record(r)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(internal.Close)

			snapshotLog := &requestLog{}
			snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				snapshotLog.record(r)
				http.Redirect(w, r, internal.URL+"/internal-metadata", status)
			}))
			t.Cleanup(snapshotSrv.Close)

			err := deleteStoredExternalSnapshot(t, snapshotSrv.URL+"/api/snapshots-delete/abc")
			require.NotEmpty(t, snapshotLog.all())
			require.Equal(t, http.MethodGet, snapshotLog.all()[0].Method)
			require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
			require.Error(t, err)
		})
	}
}

func TestExternalSnapshotRedirectDeleteAllowsSameHost(t *testing.T) {
	snapshotLog := &requestLog{}
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshotLog.record(r)
		if strings.HasSuffix(r.URL.Path, "/done") {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, r.URL.Path+"/done", http.StatusFound)
	}))
	t.Cleanup(snapshotSrv.Close)

	err := deleteStoredExternalSnapshot(t, snapshotSrv.URL+"/api/snapshots-delete/abc")
	require.NoError(t, err)
	require.Len(t, snapshotLog.all(), 2)
	for _, seen := range snapshotLog.all() {
		require.Equal(t, snapshotLog.all()[0].Host, seen.Host)
	}
}

func TestExternalSnapshotRedirectDeleteRefusesLaterHop(t *testing.T) {
	internalLog := &requestLog{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalLog.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(internal.Close)

	snapshotLog := &requestLog{}
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snapshotLog.record(r)
		if strings.HasSuffix(r.URL.Path, "/hop") {
			http.Redirect(w, r, internal.URL+"/internal-metadata", http.StatusFound)
			return
		}
		http.Redirect(w, r, r.URL.Path+"/hop", http.StatusFound)
	}))
	t.Cleanup(snapshotSrv.Close)

	err := deleteStoredExternalSnapshot(t, snapshotSrv.URL+"/api/snapshots-delete/abc")
	require.Len(t, snapshotLog.all(), 2)
	require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
	require.Error(t, err)
}

func TestExternalSnapshotRedirectDeleteRefusesLocationThatMentionsConfiguredHost(t *testing.T) {
	internalLog := &requestLog{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalLog.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(internal.Close)
	other, err := url.Parse(internal.URL)
	require.NoError(t, err)

	var loc string
	snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loc, http.StatusFound)
	}))
	t.Cleanup(snapshotSrv.Close)
	snapshotURL, err := url.Parse(snapshotSrv.URL)
	require.NoError(t, err)
	loc = locationMentioningConfiguredHost(t, snapshotURL, other)

	err = deleteStoredExternalSnapshot(t, snapshotSrv.URL+"/api/snapshots-delete/abc")
	require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
	require.Error(t, err)
}
