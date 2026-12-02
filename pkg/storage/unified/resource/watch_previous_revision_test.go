package resource

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// These tests describe the watch behavior required when a previous-revision
// read fails. They fail while the watch loop treats that failure as a fatal
// resource-version mismatch and closes the stream.
//
// A viewer who can read the resource in its current folder must keep receiving
// events for that collection. The previous object is attached only after a
// successful read of that revision. A denied or missing read must not be
// delivered and must not end the stream, including when a client resumes from
// the last resource version it actually received.

const (
	previousRevisionHiddenFolder  = "folder-hidden"
	previousRevisionVisibleFolder = "folder-visible"
	previousRevisionHiddenTitle   = "hidden-title"
	previousRevisionVisibleTitle  = "visible-title"
)

func TestWatchSurvivesUnreadablePreviousRevision(t *testing.T) {
	t.Run("move into a readable folder keeps the watch open", func(t *testing.T) {
		srv, users := newPreviousRevisionServer(t)
		editorCtx := authlib.WithAuthInfo(t.Context(), users.editor)
		key := playlistKey("moved-playlist")

		created := mustCreatePlaylist(t, srv, editorCtx, key, previousRevisionHiddenFolder, previousRevisionHiddenTitle)
		mustViewerBeDeniedPrevious(t, srv, users.viewer, key, created.ResourceVersion)

		watch := startCollectionWatch(t, srv, users.viewer, created.ResourceVersion)
		moved := mustUpdatePlaylist(t, srv, editorCtx, key, created.ResourceVersion, previousRevisionVisibleFolder, previousRevisionVisibleTitle)
		expectVisibleEvent(t, watch, resourcepb.WatchEvent_MODIFIED, moved.ResourceVersion, previousRevisionVisibleTitle)

		// A later write in the folder the viewer can read must still arrive, and
		// its previous object is that visible revision, so it is safe to attach.
		again := mustUpdatePlaylist(t, srv, editorCtx, key, moved.ResourceVersion, previousRevisionVisibleFolder, "visible-again")
		next := expectVisibleEvent(t, watch, resourcepb.WatchEvent_MODIFIED, again.ResourceVersion, "visible-again")
		require.NotNil(t, next.Previous)
		require.Equal(t, moved.ResourceVersion, next.Previous.Version)
		require.Contains(t, string(next.Previous.Value), previousRevisionVisibleTitle)
		require.NotContains(t, string(next.Previous.Value), previousRevisionHiddenTitle)
		stopCollectionWatch(t, watch)
	})

	t.Run("resume from the last delivered version replays the move and stays open", func(t *testing.T) {
		srv, users := newPreviousRevisionServer(t)
		editorCtx := authlib.WithAuthInfo(t.Context(), users.editor)
		key := playlistKey("resumed-playlist")

		created := mustCreatePlaylist(t, srv, editorCtx, key, previousRevisionHiddenFolder, previousRevisionHiddenTitle)
		moved := mustUpdatePlaylist(t, srv, editorCtx, key, created.ResourceVersion, previousRevisionVisibleFolder, previousRevisionVisibleTitle)

		// The broadcaster replays recent events to a new subscriber. A client
		// whose last delivered version is the create resumes there and sees the
		// move again.
		watch := startCollectionWatch(t, srv, users.viewer, created.ResourceVersion)
		expectVisibleEvent(t, watch, resourcepb.WatchEvent_MODIFIED, moved.ResourceVersion, previousRevisionVisibleTitle)
		stopCollectionWatch(t, watch)
	})

	t.Run("delete whose previous revision is gone keeps the watch open", func(t *testing.T) {
		srv, users := newPreviousRevisionServer(t)
		editorCtx := authlib.WithAuthInfo(t.Context(), users.editor)
		key := playlistKey("deleted-playlist")

		created := mustCreatePlaylist(t, srv, editorCtx, key, previousRevisionVisibleFolder, previousRevisionVisibleTitle)
		deleted, err := srv.Delete(editorCtx, &resourcepb.DeleteRequest{
			Key:             key,
			ResourceVersion: created.ResourceVersion,
		})
		require.NoError(t, err)
		require.Nil(t, deleted.Error)
		require.Greater(t, deleted.ResourceVersion, created.ResourceVersion)

		// Drop the revision the delete event points at. The live tombstone stays,
		// so the watch can still authorize the current folder, but the previous
		// read is the same NotFound the storage backends return for a missing row.
		removeRevision(t, srv, key, created.ResourceVersion)
		viewerCtx := authlib.WithAuthInfo(t.Context(), users.viewer)
		missing, err := srv.Read(viewerCtx, &resourcepb.ReadRequest{Key: key, ResourceVersion: created.ResourceVersion})
		require.NoError(t, err)
		require.NotNil(t, missing.Error)
		require.Equal(t, int32(http.StatusNotFound), missing.Error.Code)
		require.Zero(t, missing.ResourceVersion)

		watch := startCollectionWatch(t, srv, users.viewer, created.ResourceVersion)
		deletedEvent := expectVisibleEvent(t, watch, resourcepb.WatchEvent_DELETED, deleted.ResourceVersion, "")
		require.Empty(t, deletedEvent.Resource.Value)

		other := playlistKey("after-delete")
		createdOther := mustCreatePlaylist(t, srv, editorCtx, other, previousRevisionVisibleFolder, "after-delete")
		expectVisibleEvent(t, watch, resourcepb.WatchEvent_ADDED, createdOther.ResourceVersion, "after-delete")
		stopCollectionWatch(t, watch)
	})

	t.Run("update inside a readable folder still includes the previous object", func(t *testing.T) {
		srv, users := newPreviousRevisionServer(t)
		editorCtx := authlib.WithAuthInfo(t.Context(), users.editor)
		key := playlistKey("readable-playlist")

		created := mustCreatePlaylist(t, srv, editorCtx, key, previousRevisionVisibleFolder, previousRevisionVisibleTitle)
		watch := startCollectionWatch(t, srv, users.viewer, created.ResourceVersion)
		updated := mustUpdatePlaylist(t, srv, editorCtx, key, created.ResourceVersion, previousRevisionVisibleFolder, "visible-edited")

		event := expectVisibleEvent(t, watch, resourcepb.WatchEvent_MODIFIED, updated.ResourceVersion, "visible-edited")
		require.NotNil(t, event.Previous)
		require.Equal(t, created.ResourceVersion, event.Previous.Version)
		require.Contains(t, string(event.Previous.Value), previousRevisionVisibleTitle)
		stopCollectionWatch(t, watch)
	})
}

func newPreviousRevisionServer(t *testing.T) (*server, previousRevisionUsers) {
	t.Helper()
	users := previousRevisionUsers{
		editor: &identity.StaticRequester{
			Type:      authlib.TypeUser,
			Login:     "editor",
			UserID:    1,
			UserUID:   "editor",
			OrgRole:   identity.RoleEditor,
			Namespace: watchTestNamespace,
		},
		viewer: &identity.StaticRequester{
			Type:      authlib.TypeUser,
			Login:     "viewer",
			UserID:    2,
			UserUID:   "viewer",
			OrgRole:   identity.RoleViewer,
			Namespace: watchTestNamespace,
		},
	}
	srv := newWatchTestServer(t, watchTestServerOpts{
		AccessClient: &folderReaderAccess{viewerUID: users.viewer.GetUID(), folder: previousRevisionVisibleFolder},
	})
	return srv, users
}

type previousRevisionUsers struct {
	editor *identity.StaticRequester
	viewer *identity.StaticRequester
}

// folderReaderAccess lets every identity except the viewer read and write.
// The viewer can get resources only in one folder. Compile uses that same
// check, so a watch accepts an event only when its current folder is visible.
type folderReaderAccess struct {
	viewerUID string
	folder    string
}

func (c *folderReaderAccess) Check(_ context.Context, user authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	if user != nil && user.GetUID() == c.viewerUID {
		if req.Verb == utils.VerbGet && folder == c.folder {
			return allow()
		}
		return deny()
	}
	return allow()
}

func (c *folderReaderAccess) Compile(_ context.Context, user authlib.AuthInfo, req authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(name, folder string) bool {
		resp, err := c.Check(context.Background(), user, authlib.CheckRequest{
			Verb:      utils.VerbGet,
			Group:     req.Group,
			Resource:  req.Resource,
			Namespace: req.Namespace,
			Name:      name,
		}, folder)
		if err != nil {
			return false
		}
		return resp.Allowed
	}, authlib.NoopZookie{}, nil
}

func (c *folderReaderAccess) BatchCheck(_ context.Context, user authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		res, err := c.Check(context.Background(), user, authlib.CheckRequest{
			Verb: item.Verb, Group: item.Group, Resource: item.Resource, Name: item.Name,
		}, item.Folder)
		results[item.CorrelationID] = authlib.BatchCheckResult{Allowed: res.Allowed, Error: err}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

func playlistKey(name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{
		Group:     watchTestGroup,
		Resource:  watchTestResource,
		Namespace: watchTestNamespace,
		Name:      name,
	}
}

func playlistValue(t *testing.T, name, folder, title string) []byte {
	t.Helper()
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": watchTestGroup + "/v0alpha1",
		"kind":       "Playlist",
		"metadata": map[string]any{
			"name":      name,
			"uid":       "uid-" + name,
			"namespace": watchTestNamespace,
			"annotations": map[string]any{
				utils.AnnoKeyFolder: folder,
			},
		},
		"spec": map[string]any{
			"title":    title,
			"interval": "5m",
			"items":    []any{},
		},
	}}
	raw, err := obj.MarshalJSON()
	require.NoError(t, err)
	return raw
}

func mustCreatePlaylist(t *testing.T, srv *server, ctx context.Context, key *resourcepb.ResourceKey, folder, title string) *resourcepb.CreateResponse {
	t.Helper()
	created, err := srv.Create(ctx, &resourcepb.CreateRequest{Key: key, Value: playlistValue(t, key.Name, folder, title)})
	require.NoError(t, err)
	require.Nil(t, created.Error)
	require.Greater(t, created.ResourceVersion, int64(0))
	return created
}

func mustUpdatePlaylist(t *testing.T, srv *server, ctx context.Context, key *resourcepb.ResourceKey, rv int64, folder, title string) *resourcepb.UpdateResponse {
	t.Helper()
	updated, err := srv.Update(ctx, &resourcepb.UpdateRequest{
		Key:             key,
		ResourceVersion: rv,
		Value:           playlistValue(t, key.Name, folder, title),
	})
	require.NoError(t, err)
	require.Nil(t, updated.Error)
	require.Greater(t, updated.ResourceVersion, rv)
	return updated
}

func mustViewerBeDeniedPrevious(t *testing.T, srv *server, viewer *identity.StaticRequester, key *resourcepb.ResourceKey, rv int64) {
	t.Helper()
	rsp, err := srv.Read(authlib.WithAuthInfo(t.Context(), viewer), &resourcepb.ReadRequest{Key: key, ResourceVersion: rv})
	require.NoError(t, err)
	require.NotNil(t, rsp.Error)
	require.Equal(t, int32(http.StatusForbidden), rsp.Error.Code)
	require.Zero(t, rsp.ResourceVersion)
}

func removeRevision(t *testing.T, srv *server, key *resourcepb.ResourceKey, rv int64) {
	t.Helper()
	backend, ok := srv.backend.(*kvStorageBackend)
	require.True(t, ok)
	var stale []DataKey
	for dataKey, err := range backend.dataStore.Keys(t.Context(), ListRequestKey{
		Group:     key.Group,
		Resource:  key.Resource,
		Namespace: key.Namespace,
		Name:      key.Name,
	}, SortOrderAsc) {
		require.NoError(t, err)
		if dataKey.ResourceVersion == rv {
			stale = append(stale, dataKey)
		}
	}
	require.NotEmpty(t, stale)
	require.NoError(t, backend.dataStore.BatchDelete(t.Context(), stale))
}

type collectionWatch struct {
	stream *mockWatchServer
	done   chan error
	cancel context.CancelFunc
}

func startCollectionWatch(t *testing.T, srv *server, viewer *identity.StaticRequester, since int64) *collectionWatch {
	t.Helper()
	ctx, cancel := context.WithCancel(authlib.WithAuthInfo(t.Context(), viewer))
	watch := &collectionWatch{
		stream: newMockWatchServer(ctx),
		done:   make(chan error, 1),
		cancel: cancel,
	}
	go func() {
		watch.done <- srv.Watch(&resourcepb.WatchRequest{
			Since: since,
			Options: &resourcepb.ListOptions{Key: &resourcepb.ResourceKey{
				Group:     watchTestGroup,
				Resource:  watchTestResource,
				Namespace: watchTestNamespace,
			}},
		}, watch.stream)
	}()
	t.Cleanup(cancel)
	return watch
}

func stopCollectionWatch(t *testing.T, watch *collectionWatch) {
	t.Helper()
	select {
	case err := <-watch.done:
		t.Fatalf("watch ended before it was canceled: %v", err)
	default:
	}
	watch.cancel()
	select {
	case err := <-watch.done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the watch to stop")
	}
}

func expectVisibleEvent(t *testing.T, watch *collectionWatch, eventType resourcepb.WatchEvent_Type, rv int64, title string) *resourcepb.WatchEvent {
	t.Helper()
	select {
	case err := <-watch.done:
		t.Fatalf("watch ended instead of delivering %s at version %d: %v", eventType, rv, err)
	case event := <-watch.stream.events:
		require.Equal(t, eventType, event.Type)
		require.NotNil(t, event.Resource)
		require.Equal(t, rv, event.Resource.Version)
		if title != "" {
			require.Contains(t, string(event.Resource.Value), title)
		}
		require.NotContains(t, string(event.Resource.Value), previousRevisionHiddenTitle)
		if event.Previous != nil {
			require.NotContains(t, string(event.Previous.Value), previousRevisionHiddenTitle)
		}
		// The previous object is omitted unless that revision was read successfully.
		// Callers that need the previous object assert it themselves.
		if eventType == resourcepb.WatchEvent_MODIFIED && title == previousRevisionVisibleTitle {
			require.Nil(t, event.Previous)
		}
		if eventType == resourcepb.WatchEvent_DELETED {
			require.Nil(t, event.Previous)
		}
		return event
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s at version %d", eventType, rv)
	}
	return nil
}
