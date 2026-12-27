package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"

	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/grafana/grafana/apps/playlist/pkg/apis/manifestdata"
	playlistv0alpha1 "github.com/grafana/grafana/apps/playlist/pkg/apis/playlist/v0alpha1"
	playlistv1 "github.com/grafana/grafana/apps/playlist/pkg/apis/playlist/v1"
)

func TestPlaylistValidateItemCount(t *testing.T) {
	manifest := manifestdata.LocalManifest()
	playlistApp, err := New(app.Config{
		KubeConfig:   rest.Config{Host: "https://127.0.0.1:6443"},
		ManifestData: *manifest.ManifestData,
	})
	require.NoError(t, err)

	for _, version := range []string{playlistv1.APIVersion, playlistv0alpha1.APIVersion} {
		for _, action := range []resource.AdmissionAction{resource.AdmissionActionCreate, resource.AdmissionActionUpdate} {
			t.Run(version+"/"+string(action), func(t *testing.T) {
				err := playlistApp.Validate(context.Background(), playlistRequest(action, version, MaxPlaylistItems))
				require.NoError(t, err)

				err = playlistApp.Validate(context.Background(), playlistRequest(action, version, MaxPlaylistItems+1))
				require.ErrorContains(t, err, "maximum is 100")
			})
		}
	}

	t.Run("delete", func(t *testing.T) {
		req := &app.AdmissionRequest{
			Action:    resource.AdmissionActionDelete,
			Group:     playlistv1.APIGroup,
			Version:   playlistv1.APIVersion,
			Kind:      playlistv1.PlaylistKind().Kind(),
			OldObject: playlistRequest(resource.AdmissionActionCreate, playlistv1.APIVersion, MaxPlaylistItems+1).Object,
		}
		require.NoError(t, playlistApp.Validate(context.Background(), req))
	})
}

func playlistRequest(action resource.AdmissionAction, version string, items int) *app.AdmissionRequest {
	if version == playlistv0alpha1.APIVersion {
		playlist := playlistv0alpha1.NewPlaylist()
		playlist.SetName("wall")
		playlist.Spec.Items = make([]playlistv0alpha1.PlaylistItem, items)
		for i := range playlist.Spec.Items {
			playlist.Spec.Items[i] = playlistv0alpha1.PlaylistItem{Type: playlistv0alpha1.PlaylistPlaylistItemTypeDashboardByUid, Value: "dash"}
		}
		return &app.AdmissionRequest{
			Action:  action,
			Group:   playlistv0alpha1.APIGroup,
			Version: playlistv0alpha1.APIVersion,
			Kind:    playlistv0alpha1.PlaylistKind().Kind(),
			Object:  playlist,
		}
	}

	playlist := playlistv1.NewPlaylist()
	playlist.SetName("wall")
	playlist.Spec.Items = make([]playlistv1.PlaylistItem, items)
	for i := range playlist.Spec.Items {
		playlist.Spec.Items[i] = playlistv1.PlaylistItem{Type: playlistv1.PlaylistPlaylistItemTypeDashboardByUid, Value: "dash"}
	}
	return &app.AdmissionRequest{
		Action:  action,
		Group:   playlistv1.APIGroup,
		Version: playlistv1.APIVersion,
		Kind:    playlistv1.PlaylistKind().Kind(),
		Object:  playlist,
	}
}
