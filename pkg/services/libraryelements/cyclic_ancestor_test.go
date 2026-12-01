package libraryelements

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/user"
)

// GET /library-elements enables the folder-tree cache and resolves each panel
// through LibraryPanelUIDScopeResolver. The resolver appends one scope per
// ancestor. A parent cycle must not keep that append going.
func TestLibraryPanelListScopeResolutionTerminatesOnParentCycle(t *testing.T) {
	const orgID int64 = 1
	folderSvc := foldertest.NewFakeService()
	folderSvc.AddFolder(&folder.Folder{UID: "folder-a", Title: "A", ParentUID: "folder-b", OrgID: orgID})
	folderSvc.AddFolder(&folder.Folder{UID: "folder-b", Title: "B", ParentUID: "folder-a", OrgID: orgID})

	svc := &LibraryElementService{
		folderService: folderSvc,
		treeCache:     newFolderTreeCache(folderSvc, false),
		log:           log.NewNopLogger(),
	}
	_, resolver := LibraryPanelUIDScopeResolver(svc, folderSvc)

	usr := &user.SignedInUser{UserID: 1, OrgID: orgID, UserUID: "editor"}
	ctx := withCache(identity.WithRequester(context.Background(), usr))
	ctx = withPanelFolders(ctx, []model.LibraryElementDTO{{UID: "panel-1", FolderUID: "folder-a"}})

	// Same tree the list endpoint caches before resolving panel scopes.
	tree, err := svc.treeCache.get(ctx, usr)
	require.NoError(t, err)
	ancestors := ancestorScopes(t, tree, "folder-a")
	want := append(append([]string{}, ancestors...),
		folder.ScopeFoldersProvider.GetResourceScopeUID("folder-a"),
		ScopeLibraryPanelsProvider.GetResourceScopeUID("panel-1"),
	)

	// The resolver is safe to call only once Ancestors itself stops. Confirm it
	// returns that same bounded scope list.
	resolved, err := resolver.Resolve(ctx, orgID, ScopeLibraryPanelsProvider.GetResourceScopeUID("panel-1"))
	require.NoError(t, err)
	require.Equal(t, want, resolved)
}

// ancestorScopes is the body of getInheritedScopesFromTree, stopped if the
// walk repeats. getInheritedScopesFromTree has no limit of its own.
func ancestorScopes(t *testing.T, tree *folder.FolderTree, folderUID string) []string {
	t.Helper()
	done := make(chan []string, 1)
	go func() {
		const limit = 8
		result := make([]string, 0)
		for ancestor := range tree.Ancestors(folderUID) {
			result = append(result, folder.ScopeFoldersProvider.GetResourceScopeUID(ancestor.UID))
			if len(result) > limit {
				break
			}
		}
		done <- result
	}()
	select {
	case result := <-done:
		if len(result) > 2 {
			t.Fatalf("ancestor walk yielded %d scopes, want at most the two folders in the cycle: %v", len(result), result)
		}
		requireUniqueStrings(t, result)
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("ancestor walk did not finish")
		return nil
	}
}

func requireUniqueStrings(t *testing.T, values []string) {
	t.Helper()
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			t.Fatalf("value %q repeated: %v", value, values)
		}
		seen[value] = struct{}{}
	}
}
