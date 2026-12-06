package snapshot

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
)

// snapshotBodyMarker is embedded in the publish body so a test can see whether
// that body was sent. snapshotTokenPlaceholder is not a secret.
const (
	snapshotBodyMarker       = "snapshot-body-marker"
	snapshotTokenPlaceholder = "placeholder-external-snapshot-token"
)

type seenRequest struct {
	Method             string
	Host               string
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
	_ = json.NewEncoder(w).Encode(map[string]string{
		"key":       key,
		"deleteKey": "delete-key",
		"url":       "https://snapshots.example/snapshot/" + key,
		"deleteUrl": "https://snapshots.example/api/snapshots-delete/delete-key",
	})
}

func externalSnapshotCommand() *dashboardsnapshots.CreateDashboardSnapshotCommand {
	return &dashboardsnapshots.CreateDashboardSnapshotCommand{
		DashboardCreateCommand: dashv0.DashboardCreateCommand{
			Name: snapshotBodyMarker,
			Dashboard: &common.Unstructured{Object: map[string]any{
				"uid":   "dash",
				"title": snapshotBodyMarker,
			}},
		},
	}
}

// locationMentioningConfiguredHost is a redirect whose text contains the
// configured host but whose parsed host is a different socket. A host check
// has to use the request URL, not a substring of the Location header.
func locationMentioningConfiguredHost(t *testing.T, configured, other *url.URL) string {
	t.Helper()
	loc := other.String() + "/internal-metadata?allowed=" + configured.Host
	parsed, err := url.Parse(loc)
	require.NoError(t, err)
	require.Equal(t, other.Host, parsed.Host)
	require.Contains(t, loc, configured.Host)
	require.NotEqual(t, configured.Host, parsed.Host)
	return loc
}

type externalCall struct {
	name       string
	wantAuth   bool
	wantMarker bool
	// call issues the snapshot request against base. On success, key is the
	// snapshot key returned by the configured host; delete calls leave key empty.
	call func(base string) (key string, err error)
	// deleteURL, when non-empty, is passed to call instead of the server root.
	// Publish calls use the server root and ignore this.
	deletePath string
}

func externalCalls() []externalCall {
	options := func(base string) dashv0.SnapshotSharingOptions {
		return dashv0.SnapshotSharingOptions{
			ExternalSnapshotURL:   base,
			ExternalSnapshotToken: snapshotTokenPlaceholder,
		}
	}
	return []externalCall{
		{
			name:       "k8s create",
			wantAuth:   true,
			wantMarker: true,
			call: func(base string) (string, error) {
				resp, err := createExternalSnapshot(externalSnapshotCommand(), options(base))
				if resp == nil {
					return "", err
				}
				return resp.Key, err
			},
		},
		{
			name:       "legacy create",
			wantAuth:   false,
			wantMarker: true,
			call: func(base string) (string, error) {
				resp, err := createExternalSnapshotLegacy(externalSnapshotCommand(), options(base))
				if resp == nil {
					return "", err
				}
				return resp.Key, err
			},
		},
		{
			name:       "k8s delete",
			wantAuth:   true,
			deletePath: "/apis/dashboard.grafana.app/v0alpha1/namespaces/default/snapshots/delete/abc",
			call: func(deleteURL string) (string, error) {
				return "", deleteExternalSnapshot(deleteURL, snapshotTokenPlaceholder)
			},
		},
		{
			name:       "legacy delete",
			deletePath: "/api/snapshots-delete/abc",
			call: func(deleteURL string) (string, error) {
				return "", deleteExternalSnapshotLegacy(deleteURL)
			},
		},
	}
}

func TestExternalSnapshotAPIRedirectRefusesOtherHost(t *testing.T) {
	for _, call := range externalCalls() {
		t.Run(call.name, func(t *testing.T) {
			for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
				t.Run(http.StatusText(status), func(t *testing.T) {
					internalLog := &requestLog{}
					internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						internalLog.record(r)
						if call.deletePath != "" {
							w.WriteHeader(http.StatusOK)
							return
						}
						writeSnapshotResult(w, "internal-redirect-target")
					}))
					t.Cleanup(internal.Close)

					snapshotLog := &requestLog{}
					snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						snapshotLog.record(r)
						http.Redirect(w, r, internal.URL+"/internal-metadata", status)
					}))
					t.Cleanup(snapshotSrv.Close)

					target := snapshotSrv.URL
					if call.deletePath != "" {
						target += call.deletePath
					}
					key, err := call.call(target)
					seen := snapshotLog.all()
					require.NotEmpty(t, seen)
					require.Equal(t, call.wantAuth, seen[0].HasPlaceholderAuth)
					require.Equal(t, call.wantMarker, seen[0].HasMarker)
					require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
					require.Error(t, err)
					require.NotEqual(t, "internal-redirect-target", key)
				})
			}
		})
	}
}

func TestExternalSnapshotAPIRedirectAllowsSameHost(t *testing.T) {
	for _, call := range externalCalls() {
		t.Run(call.name, func(t *testing.T) {
			snapshotLog := &requestLog{}
			snapshotSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				snapshotLog.record(r)
				if strings.HasSuffix(r.URL.Path, "/done") {
					if call.deletePath != "" {
						w.WriteHeader(http.StatusOK)
						return
					}
					writeSnapshotResult(w, "published-on-configured-host")
					return
				}
				http.Redirect(w, r, r.URL.Path+"/done", http.StatusTemporaryRedirect)
			}))
			t.Cleanup(snapshotSrv.Close)

			target := snapshotSrv.URL
			if call.deletePath != "" {
				target += call.deletePath
			}
			key, err := call.call(target)
			require.NoError(t, err)
			if call.deletePath == "" {
				require.Equal(t, "published-on-configured-host", key)
			}
			seen := snapshotLog.all()
			require.Len(t, seen, 2)
			require.Equal(t, call.wantAuth, seen[0].HasPlaceholderAuth)
			require.Equal(t, call.wantMarker, seen[0].HasMarker)
			require.Equal(t, seen[0].Host, seen[1].Host)
		})
	}
}

func TestExternalSnapshotAPIRedirectRefusesLaterHop(t *testing.T) {
	for _, call := range externalCalls() {
		t.Run(call.name, func(t *testing.T) {
			internalLog := &requestLog{}
			internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				internalLog.record(r)
				if call.deletePath != "" {
					w.WriteHeader(http.StatusOK)
					return
				}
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

			target := snapshotSrv.URL
			if call.deletePath != "" {
				target += call.deletePath
			}
			_, err := call.call(target)
			require.Len(t, snapshotLog.all(), 2)
			require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
			require.Error(t, err)
		})
	}
}

func TestExternalSnapshotAPIRedirectRefusesLocationThatMentionsConfiguredHost(t *testing.T) {
	for _, call := range externalCalls() {
		t.Run(call.name, func(t *testing.T) {
			internalLog := &requestLog{}
			internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				internalLog.record(r)
				if call.deletePath != "" {
					w.WriteHeader(http.StatusOK)
					return
				}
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
			loc = locationMentioningConfiguredHost(t, configured, other)

			target := snapshotSrv.URL
			if call.deletePath != "" {
				target += call.deletePath
			}
			_, err = call.call(target)
			require.Empty(t, internalLog.all(), "redirect target received %+v", internalLog.all())
			require.Error(t, err)
		})
	}
}
