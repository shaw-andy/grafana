package resource

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

func TestNewEventRejectsFolderAnnotationThatIsNotAGrafanaName(t *testing.T) {
	s := &server{
		log: log.NewNopLogger(),
		access: &fakeAccessClient{
			allow: func(string, string) bool { return true },
		},
	}
	user := &identity.StaticRequester{
		Type:    authlib.TypeUser,
		UserID:  7,
		UserUID: "editor",
		OrgRole: identity.RoleEditor,
	}
	key := &resourcepb.ResourceKey{
		Group:     "preferences.grafana.app",
		Resource:  "preferences",
		Namespace: "default",
		Name:      "user-prefs",
	}
	body := []byte(`{
		"apiVersion": "preferences.grafana.app/v1",
		"kind": "Preferences",
		"metadata": {
			"name": "user-prefs",
			"namespace": "default",
			"uid": "user-prefs",
			"annotations": {"grafana.app/folder": "x' || (SELECT marker FROM sqli_probe) || '"}
		},
		"spec": {}
	}`)

	event, errRes := s.newEvent(context.Background(), user, key, 0, body, nil)
	require.Nil(t, event)
	require.NotNil(t, errRes)
	require.NotZero(t, errRes.Code)
}

func TestNewEventAllowsEmptyAndValidFolderAnnotation(t *testing.T) {
	s := &server{
		log: log.NewNopLogger(),
		access: &fakeAccessClient{
			allow: func(string, string) bool { return true },
		},
	}
	user := &identity.StaticRequester{
		Type:    authlib.TypeUser,
		UserID:  7,
		UserUID: "editor",
		OrgRole: identity.RoleEditor,
	}

	for _, folder := range []string{"", "folder-a"} {
		t.Run(folder, func(t *testing.T) {
			body := []byte(`{
				"apiVersion": "preferences.grafana.app/v1",
				"kind": "Preferences",
				"metadata": {
					"name": "user-prefs",
					"namespace": "default",
					"uid": "user-prefs"
				},
				"spec": {}
			}`)
			if folder != "" {
				body = []byte(`{
					"apiVersion": "preferences.grafana.app/v1",
					"kind": "Preferences",
					"metadata": {
						"name": "user-prefs",
						"namespace": "default",
						"uid": "user-prefs",
						"annotations": {"grafana.app/folder": "` + folder + `"}
					},
					"spec": {}
				}`)
			}
			key := &resourcepb.ResourceKey{
				Group:     "preferences.grafana.app",
				Resource:  "preferences",
				Namespace: "default",
				Name:      "user-prefs",
			}
			event, errRes := s.newEvent(context.Background(), user, key, 0, body, nil)
			require.Nil(t, errRes)
			require.NotNil(t, event)
			require.Equal(t, folder, event.Object.GetFolder())
			if folder != "" {
				require.Equal(t, folder, event.Object.GetAnnotation(utils.AnnoKeyFolder))
			}
		})
	}
}
