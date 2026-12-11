package resource

import (
	"context"
	"iter"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search/vector"
)

// These tests are the spec for authorizing vector and hybrid hits against the
// dashboard's current folder in the resource store. They fail while a hit is
// allowed because the caller can read the folder stored on the embedding row.

const (
	staleFolderReadable = "folder-shared"
	staleFolderPrivate  = "folder-private"
	staleMovedUID       = "dash-moved"
	staleStaysUID       = "dash-stays"
	staleSecretSnippet  = "private panel snippet"
	staleSecretTitle    = "Moved dashboard title"
	stalePublicTitle    = "Shared dashboard"
)

func dashboardSearchKey() *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{
		Namespace: "ns",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
}

// currentFolderStore is the resource store. ReadResource.Folder is the
// dashboard's current folder. The embedding row's folder is a different value.
type currentFolderStore struct {
	UnimplementedStorageBackend
	folders map[string]string
}

func (s currentFolderStore) ReadResource(_ context.Context, req *resourcepb.ReadRequest) *BackendReadResponse {
	name := ""
	if req != nil && req.Key != nil {
		name = req.Key.Name
	}
	folder, ok := s.folders[name]
	if !ok {
		return &BackendReadResponse{
			Key: req.GetKey(),
			Error: &resourcepb.ErrorResult{
				Code:    http.StatusNotFound,
				Message: "not found",
			},
		}
	}
	return &BackendReadResponse{Key: req.GetKey(), Folder: folder}
}

func (s currentFolderStore) BatchReadResource(_ context.Context, reqs []*resourcepb.ReadRequest) (iter.Seq[*BackendReadResponse], error) {
	return func(yield func(*BackendReadResponse) bool) {
		for _, req := range reqs {
			if !yield(s.ReadResource(context.Background(), req)) {
				return
			}
		}
	}, nil
}

// folderPermissionAccess allows a check only when the folder on that check is
// one the caller can read. It does not look up the resource's parent. That is
// the folder-permission phase: the folder field is the object of the check.
type folderPermissionAccess struct {
	readable map[string]bool
	// allowed records folder values for checks that were allowed, keyed by name.
	allowed map[string][]string
}

func newFolderPermissionAccess(readable ...string) *folderPermissionAccess {
	set := make(map[string]bool, len(readable))
	for _, folder := range readable {
		set[folder] = true
	}
	return &folderPermissionAccess{readable: set, allowed: map[string][]string{}}
}

func (f *folderPermissionAccess) allow(name, folder string) bool {
	ok := f.readable[folder]
	if ok {
		f.allowed[name] = append(f.allowed[name], folder)
	}
	return ok
}

func (f *folderPermissionAccess) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: f.allow(req.Name, folder)}, nil
}

func (f *folderPermissionAccess) BatchCheck(_ context.Context, _ authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		results[item.CorrelationID] = authlib.BatchCheckResult{Allowed: f.allow(item.Name, item.Folder)}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

func (f *folderPermissionAccess) Compile(_ context.Context, _ authlib.AuthInfo, _ authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return func(name, folder string) bool { return f.allow(name, folder) }, nil, nil
}

func movedDashboardScenario() (currentFolderStore, *fakeVectorBackend, *folderPermissionAccess) {
	store := currentFolderStore{folders: map[string]string{
		staleMovedUID: staleFolderPrivate,
		staleStaysUID: staleFolderReadable,
	}}
	backend := &fakeVectorBackend{
		results: []vector.VectorSearchResult{
			{
				UID:         staleMovedUID,
				Title:       staleSecretTitle,
				Subresource: "panel/1",
				Content:     staleSecretSnippet,
				Score:       0.05,
				Folder:      staleFolderReadable,
			},
			{
				UID:         staleStaysUID,
				Title:       stalePublicTitle,
				Subresource: "panel/1",
				Content:     "shared panel text",
				Score:       0.20,
				Folder:      staleFolderReadable,
			},
		},
	}
	// The caller can read the folder the embedding still names, and cannot
	// read the folder the moved dashboard lives in now. No direct grant.
	access := newFolderPermissionAccess(staleFolderReadable)
	return store, backend, access
}

func newDashboardSearchServer(store currentFolderStore, backend *fakeVectorBackend, access authlib.AccessClient) *searchServer {
	s := newTestSearchServer(newTestEmbedder(&fakeTextEmbedder{dim: 4}), backend, access)
	s.storage = store
	s.collectionAllowlist = vector.NewCollectionAllowlist(
		[]string{"dashboard.grafana.app/dashboards"},
		[]string{"dashboard.grafana.app/dashboards"},
	)
	return s
}

func assertReturnedNamesAuthorizedForCurrentFolder(t *testing.T, access *folderPermissionAccess, store currentFolderStore, names []string) {
	t.Helper()
	for _, name := range names {
		current := store.folders[name]
		folders := access.allowed[name]
		require.NotEmpty(t, folders, "returned hit %s was not authorized", name)
		for _, folder := range folders {
			require.Equal(t, current, folder, "hit %s was authorized for folder %s; its current folder is %s", name, folder, current)
		}
	}
}

func TestVectorSearch_StaleIndexedFolderDoesNotAuthorizeMovedDashboard(t *testing.T) {
	store, backend, access := movedDashboardScenario()
	s := newDashboardSearchServer(store, backend, access)
	ctx := authedCtx()
	user, ok := authlib.AuthInfoFrom(ctx)
	require.True(t, ok)

	// A direct read uses the folder from the resource store. The caller cannot
	// read the moved dashboard that way.
	movedKey := dashboardSearchKey()
	movedKey.Name = staleMovedUID
	read := store.ReadResource(ctx, &resourcepb.ReadRequest{Key: movedKey})
	denied := (&server{access: access}).authorizeRead(ctx, user, movedKey, read)
	require.NotNil(t, denied)
	require.Equal(t, int32(http.StatusForbidden), denied.Code)

	resp, err := s.VectorSearch(ctx, &resourcepb.VectorSearchRequest{
		Key: dashboardSearchKey(), Query: "private panel", Limit: 10,
	})
	require.NoError(t, err)
	require.Nil(t, resp.Error)

	var names []string
	for _, hit := range resp.Results {
		names = append(names, hit.Name)
		require.NotEqual(t, staleMovedUID, hit.Name)
		require.NotEqual(t, staleSecretTitle, hit.Title)
		require.NotContains(t, hit.Content, staleSecretSnippet)
	}
	require.Equal(t, []string{staleStaysUID}, names)
	assertReturnedNamesAuthorizedForCurrentFolder(t, access, store, names)
}

func TestHybridSearch_StaleIndexedFolderDoesNotAuthorizeMovedDashboard(t *testing.T) {
	store, backend, access := movedDashboardScenario()
	// Lexical search returns nothing, as it would after the bleve index has
	// the dashboard in the private folder. The semantic leg still has the
	// embedding row in the old folder.
	s, _, _ := newHybridTestServer(lexFieldValueResponse(), backend, access)
	s.storage = store
	s.collectionAllowlist = vector.NewCollectionAllowlist(
		[]string{"dashboard.grafana.app/dashboards"},
		[]string{"dashboard.grafana.app/dashboards"},
	)

	resp, err := s.HybridSearch(authedCtx(), &resourcepb.HybridSearchRequest{
		Key: dashboardSearchKey(), Query: "private panel", Limit: 10, SkipRerank: true,
	})
	require.NoError(t, err)

	var names []string
	for _, hit := range resp.Results {
		names = append(names, hit.Key.Name)
		require.NotEqual(t, staleMovedUID, hit.Key.Name)
		require.NotEqual(t, staleSecretTitle, hit.Title)
		for _, chunk := range hit.Chunks {
			require.NotContains(t, chunk.Content, staleSecretSnippet)
		}
	}
	require.Equal(t, []string{staleStaysUID}, names)
	assertReturnedNamesAuthorizedForCurrentFolder(t, access, store, names)
}

func TestHybridSearch_ExternalLegs_StaleIndexedFolderDoesNotAuthorize(t *testing.T) {
	store, backend, access := movedDashboardScenario()
	backend.collection = &vector.Collection{
		Group:        "ext.example.com",
		Resource:     "records",
		PartitionKey: "records_external",
		IsExternal:   true,
	}
	lexical := &fakeLexicalSearcher{hits: []vector.LexicalHit{
		{
			UID:         staleMovedUID,
			Title:       staleSecretTitle,
			Folder:      staleFolderReadable,
			Subresource: "chunk/1",
			Content:     staleSecretSnippet,
		},
		{
			UID:         staleStaysUID,
			Title:       stalePublicTitle,
			Folder:      staleFolderReadable,
			Subresource: "chunk/1",
			Content:     "shared panel text",
		},
	}}
	key := &resourcepb.ResourceKey{Namespace: "ns", Group: "ext.example.com", Resource: "records"}
	s, _, _ := newHybridTestServer(lexFieldValueResponse(), backend, access)
	s.storage = store
	s.externalLexical = lexical
	s.collectionAllowlist = vector.NewCollectionAllowlist(nil, []string{"ext.example.com/records"})

	resp, err := s.HybridSearch(authedCtx(), &resourcepb.HybridSearchRequest{
		Key: key, Query: "private panel", Limit: 10, SkipRerank: true,
	})
	require.NoError(t, err)

	var names []string
	for _, hit := range resp.Results {
		names = append(names, hit.Key.Name)
		require.NotEqual(t, staleMovedUID, hit.Key.Name)
		require.NotEqual(t, staleSecretTitle, hit.Title)
		for _, chunk := range hit.Chunks {
			require.NotContains(t, chunk.Content, staleSecretSnippet)
		}
	}
	require.ElementsMatch(t, []string{staleStaysUID}, names)
	assertReturnedNamesAuthorizedForCurrentFolder(t, access, store, names)
}
