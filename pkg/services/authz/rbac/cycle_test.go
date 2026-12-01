package rbac

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authz/rbac/store"
)

// Parent links left by two root folders moved under each other. ListFolders
// returns those links, and newFolderTree stores them as parent indexes.
func mutualCycleFolders() []store.Folder {
	return []store.Folder{
		{UID: "folder-a", ParentUID: strPtr("folder-b")},
		{UID: "folder-b", ParentUID: strPtr("folder-a")},
	}
}

func selfCycleFolders() []store.Folder {
	return []store.Folder{{UID: "folder-a", ParentUID: strPtr("folder-a")}}
}

func threeCycleFolders() []store.Folder {
	return []store.Folder{
		{UID: "folder-a", ParentUID: strPtr("folder-b")},
		{UID: "folder-b", ParentUID: strPtr("folder-c")},
		{UID: "folder-c", ParentUID: strPtr("folder-a")},
	}
}

func acyclicFolders() []store.Folder {
	return []store.Folder{
		{UID: "root"},
		{UID: "child", ParentUID: strPtr("root")},
	}
}

func strPtr(v string) *string { return &v }

type staticFolderStore struct {
	folders []store.Folder
}

func (s staticFolderStore) ListFolders(context.Context, types.NamespaceInfo) ([]store.Folder, error) {
	return s.folders, nil
}

func cycleService(folders []store.Folder) *Service {
	return NewService(
		nil,
		staticFolderStore{folders: folders},
		nil,
		nil,
		nil,
		nil,
		nil,
		log.New("authz-cycle-test"),
		tracing.InitializeTracerForTest(),
		prometheus.NewRegistry(),
		nil,
		Settings{},
	)
}

func countYields(limit int, seq func(yield func(folderNode) bool)) int {
	n := 0
	seq(func(folderNode) bool {
		n++
		return n <= limit
	})
	return n
}

func TestFolderTreeWalksStopOnCycle(t *testing.T) {
	cases := []struct {
		name    string
		folders []store.Folder
		start   string
		bound   int
	}{
		{name: "mutual parents", folders: mutualCycleFolders(), start: "folder-a", bound: 2},
		{name: "folder parent is itself", folders: selfCycleFolders(), start: "folder-a", bound: 1},
		{name: "three folder cycle", folders: threeCycleFolders(), start: "folder-a", bound: 3},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := newFolderTree(tc.folders)
			// Stop after bound+1 so a missing visited set fails the assertion
			// instead of hanging the test process.
			ancestors := countYields(tc.bound, tree.Ancestors(tc.start))
			children := countYields(tc.bound, tree.Children(tc.start))
			require.LessOrEqualf(t, ancestors, tc.bound, "Ancestors yielded %d folders from %s", ancestors, tc.start)
			require.LessOrEqualf(t, children, tc.bound, "Children yielded %d folders from %s", children, tc.start)
		})
	}
}

func TestAcyclicFolderTreeWalks(t *testing.T) {
	tree := newFolderTree(acyclicFolders())
	require.Equal(t, 1, countYields(5, tree.Ancestors("child")))
	require.Equal(t, 0, countYields(5, tree.Children("child")))
	require.Equal(t, 1, countYields(5, tree.Children("root")))
}

func TestPermissionAndListWalksReportCycle(t *testing.T) {
	ns := types.NamespaceInfo{Value: "default", OrgID: 1}
	ctx := context.Background()

	t.Run("inherited permission check", func(t *testing.T) {
		svc := cycleService(mutualCycleFolders())
		err := callWithin(t, time.Second, func() error {
			_, err := svc.checkInheritedPermissions(ctx, map[string]bool{
				"folders:uid:unrelated": true,
			}, &checkRequest{ParentFolder: "folder-a"}, func(bool) (*folderTree, error) {
				tree, err := svc.buildFolderTree(ctx, ns)
				if err != nil {
					return nil, err
				}
				return &tree, nil
			})
			return err
		})
		requireCycleErr(t, err)
	})

	t.Run("inherited permission check allows an acyclic ancestor", func(t *testing.T) {
		svc := cycleService(acyclicFolders())
		var allowed bool
		err := callWithin(t, time.Second, func() error {
			var err error
			allowed, err = svc.checkInheritedPermissions(ctx, map[string]bool{
				"folders:uid:root": true,
			}, &checkRequest{ParentFolder: "child"}, func(bool) (*folderTree, error) {
				tree, err := svc.buildFolderTree(ctx, ns)
				if err != nil {
					return nil, err
				}
				return &tree, nil
			})
			return err
		})
		require.NoError(t, err)
		require.True(t, allowed)
	})

	t.Run("dashboard list expands descendants", func(t *testing.T) {
		svc := cycleService(mutualCycleFolders())
		err := callWithin(t, time.Second, func() error {
			_, err := svc.listPermission(ctx, map[string]bool{"folders:uid:folder-a": true}, &listRequest{
				Namespace: ns,
				Group:     "dashboard.grafana.app",
				Resource:  "dashboards",
				Action:    "dashboards:read",
				Options:   &ListRequestOptions{},
			})
			return err
		})
		requireCycleErr(t, err)
	})

	t.Run("folder list expands descendants", func(t *testing.T) {
		svc := cycleService(threeCycleFolders())
		err := callWithin(t, time.Second, func() error {
			_, err := svc.listPermission(ctx, map[string]bool{"folders:uid:folder-b": true}, &listRequest{
				Namespace: ns,
				Group:     "folder.grafana.app",
				Resource:  "folders",
				Action:    "folders:read",
				Options:   &ListRequestOptions{},
			})
			return err
		})
		requireCycleErr(t, err)
	})

	t.Run("dashboard list of an acyclic tree succeeds", func(t *testing.T) {
		svc := cycleService(acyclicFolders())
		err := callWithin(t, time.Second, func() error {
			res, err := svc.listPermission(ctx, map[string]bool{"folders:uid:root": true}, &listRequest{
				Namespace: ns,
				Group:     "dashboard.grafana.app",
				Resource:  "dashboards",
				Action:    "dashboards:read",
				Options:   &ListRequestOptions{},
			})
			if err != nil {
				return err
			}
			require.Contains(t, res.Folders, "child")
			return nil
		})
		require.NoError(t, err)
	})

	t.Run("direct list helpers stay bounded", func(t *testing.T) {
		tree := newFolderTree(mutualCycleFolders())
		var folders, items int
		err := callWithin(t, time.Second, func() error {
			folderList := buildFolderList(map[string]bool{"folders:uid:folder-a": true}, tree)
			itemList := buildItemList(map[string]bool{"folders:uid:folder-a": true}, tree, "dashboards:uid:", false)
			folders = len(folderList.Items)
			items = len(itemList.Folders)
			return nil
		})
		require.NoError(t, err)
		require.LessOrEqual(t, folders, 2)
		require.LessOrEqual(t, items, 2)
	})
}

func callWithin(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		errCh <- fn()
	}()
	select {
	case err := <-errCh:
		return err
	case <-time.After(d):
		t.Fatalf("call did not return within %s", d)
		return nil
	}
}

func requireCycleErr(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	msg := strings.ToLower(err.Error())
	require.Truef(t, strings.Contains(msg, "cycl") || strings.Contains(msg, "circular"), "error %q does not report a folder cycle", err)
}
