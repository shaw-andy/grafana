package playlist

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/grafana/grafana-plugin-sdk-go/backend/gtime"

	"github.com/grafana/grafana/apps/playlist/pkg/apis/manifestdata"
	playlistv0alpha1 "github.com/grafana/grafana/apps/playlist/pkg/apis/playlist/v0alpha1"
	playlistv1 "github.com/grafana/grafana/apps/playlist/pkg/apis/playlist/v1"
	playlistapp "github.com/grafana/grafana/apps/playlist/pkg/app"
)

// Admission runs mutation and then validation before the object is stored.
// A non-positive interval must not be what remains after that, on either
// playlist API version. Legacy /api/playlists create and update submit the
// same objects through this admission chain.
func TestPlaylistIntervalAdmission(t *testing.T) {
	playlistApp := newPlaylistApp(t)
	nonPositive := []string{"0s", "0ms", "0.0s", "-1s", "-1ms", "-1"}

	t.Run("v1", func(t *testing.T) {
		kind := playlistv1.PlaylistKind()
		for _, interval := range nonPositive {
			t.Run(interval, func(t *testing.T) {
				for _, action := range []resource.AdmissionAction{resource.AdmissionActionCreate, resource.AdmissionActionUpdate} {
					obj := &playlistv1.Playlist{
						TypeMeta:   metav1.TypeMeta{APIVersion: kind.Group() + "/" + kind.Version(), Kind: kind.Kind()},
						ObjectMeta: metav1.ObjectMeta{Name: "spin"},
						Spec: playlistv1.PlaylistSpec{
							Title:    "spin",
							Interval: interval,
							Items: []playlistv1.PlaylistItem{{
								Type:  playlistv1.PlaylistPlaylistItemTypeDashboardByUid,
								Value: "dash",
							}},
						},
					}
					previous := &playlistv1.Playlist{
						TypeMeta:   obj.TypeMeta,
						ObjectMeta: obj.ObjectMeta,
						Spec: playlistv1.PlaylistSpec{
							Title:    "spin",
							Interval: "5m",
							Items:    obj.Spec.Items,
						},
					}
					assertIntervalNotAdmittedNonPositive(t, playlistApp, kind, action, obj, previous)
				}
			})
		}

		t.Run("positive interval stays stored", func(t *testing.T) {
			obj := &playlistv1.Playlist{
				TypeMeta:   metav1.TypeMeta{APIVersion: kind.Group() + "/" + kind.Version(), Kind: kind.Kind()},
				ObjectMeta: metav1.ObjectMeta{Name: "steady"},
				Spec: playlistv1.PlaylistSpec{
					Title:    "steady",
					Interval: "5m",
					Items: []playlistv1.PlaylistItem{{
						Type:  playlistv1.PlaylistPlaylistItemTypeDashboardByUid,
						Value: "dash",
					}},
				},
			}
			admitted, rejected := admitPlaylist(t, playlistApp, kind, resource.AdmissionActionCreate, obj, nil)
			require.False(t, rejected)
			require.Greater(t, mustPositiveDuration(t, intervalFrom(t, admitted)), time.Duration(0))
		})
	})

	t.Run("v0alpha1", func(t *testing.T) {
		kind := playlistv0alpha1.PlaylistKind()
		for _, interval := range nonPositive {
			t.Run(interval, func(t *testing.T) {
				obj := &playlistv0alpha1.Playlist{
					TypeMeta:   metav1.TypeMeta{APIVersion: kind.Group() + "/" + kind.Version(), Kind: kind.Kind()},
					ObjectMeta: metav1.ObjectMeta{Name: "spin"},
					Spec: playlistv0alpha1.PlaylistSpec{
						Title:    "spin",
						Interval: interval,
						Items: []playlistv0alpha1.PlaylistItem{{
							Type:  playlistv0alpha1.PlaylistPlaylistItemTypeDashboardByUid,
							Value: "dash",
						}},
					},
				}
				assertIntervalNotAdmittedNonPositive(t, playlistApp, kind, resource.AdmissionActionCreate, obj, nil)
				assertIntervalNotAdmittedNonPositive(t, playlistApp, kind, resource.AdmissionActionUpdate, obj, nil)
			})
		}
	})
}

func newPlaylistApp(t *testing.T) app.App {
	t.Helper()
	manifest := manifestdata.LocalManifest().ManifestData
	require.NotNil(t, manifest)
	playlistApp, err := playlistapp.New(app.Config{
		KubeConfig:     rest.Config{},
		ManifestData:   *manifest,
		SpecificConfig: &playlistapp.PlaylistConfig{},
	})
	require.NoError(t, err)
	return playlistApp
}

func assertIntervalNotAdmittedNonPositive(t *testing.T, playlistApp app.App, kind resource.Kind, action resource.AdmissionAction, obj resource.Object, previous resource.Object) {
	t.Helper()
	admitted, rejected := admitPlaylist(t, playlistApp, kind, action, obj, previous)
	if rejected {
		return
	}
	duration, err := gtime.ParseDuration(intervalFrom(t, admitted))
	require.NoError(t, err)
	require.Greater(t, duration, time.Duration(0))
}

func admitPlaylist(t *testing.T, playlistApp app.App, kind resource.Kind, action resource.AdmissionAction, obj resource.Object, previous resource.Object) (resource.Object, bool) {
	t.Helper()
	req := &app.AdmissionRequest{
		Action:    action,
		Kind:      kind.Kind(),
		Group:     kind.Group(),
		Version:   kind.Version(),
		Object:    obj,
		OldObject: previous,
	}

	// Mutate then validate, matching the apiserver order. The object that
	// remains is the one storage would persist when both steps allow it.
	resp, err := playlistApp.Mutate(context.Background(), req)
	if err != nil && !errors.Is(err, app.ErrNotImplemented) {
		return nil, true
	}
	if resp != nil && resp.UpdatedObject != nil {
		req.Object = resp.UpdatedObject
	}

	err = playlistApp.Validate(context.Background(), req)
	if errors.Is(err, app.ErrNotImplemented) {
		t.Fatalf("playlist admission was not invoked: %v", err)
	}
	if err != nil {
		return nil, true
	}
	return req.Object, false
}

func intervalFrom(t *testing.T, obj resource.Object) string {
	t.Helper()
	switch playlist := obj.(type) {
	case *playlistv1.Playlist:
		return playlist.Spec.Interval
	case *playlistv0alpha1.Playlist:
		return playlist.Spec.Interval
	default:
		t.Fatalf("admitted object type %T is not a playlist", obj)
		return ""
	}
}

func mustPositiveDuration(t *testing.T, interval string) time.Duration {
	t.Helper()
	duration, err := gtime.ParseDuration(interval)
	require.NoError(t, err)
	return duration
}
