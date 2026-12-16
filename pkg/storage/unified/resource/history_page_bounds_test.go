package resource

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// History and trash lists must bound the key scan by the requested page.
// A page may look one entry past the limit so the caller can tell that
// another page exists. It must not read the rest of the history set.
const historyPageLookahead = int64(1)

func TestKVHistoryListPageDoesNotScanTheWholeSet(t *testing.T) {
	ns := NamespacedResource{Namespace: "default", Group: "apps", Resource: "resources"}
	const (
		versions = 25
		pageSize = int64(1)
		name     = "hist-item"
	)

	backend, counter := setupBoundedListBackend(t)
	ctx := t.Context()
	writeHistoryVersions(t, backend, ctx, ns, name, versions)

	before := counter.listed()
	items := 0
	_, err := backend.ListHistory(ctx, historyListRequest(ns, name, resourcepb.ListRequest_HISTORY, pageSize), func(iter ListIterator) error {
		for iter.Next() {
			require.NoError(t, iter.Error())
			items++
			if int64(items) > pageSize+historyPageLookahead {
				return nil
			}
		}
		return iter.Error()
	})
	require.NoError(t, err)
	scanned := counter.listed() - before

	// The stored history is larger than one page, so a bounded scan cannot
	// have visited every version.
	require.Greater(t, scanned, 0)
	require.LessOrEqual(t, scanned, int(pageSize+historyPageLookahead),
		"history list visited %d keys for a %d-item page; the scan must stop once the page is filled", scanned, pageSize)
}

func TestKVTrashListPageDoesNotScanTheWholeSet(t *testing.T) {
	ns := NamespacedResource{Namespace: "default", Group: "apps", Resource: "resources"}
	const (
		deletedNames = 3
		liveNames    = 30
		pageSize     = int64(1)
		// create + delete, or create + update
		keysPerName = 2
	)

	backend, counter := setupBoundedListBackend(t)
	ctx := t.Context()

	// Deleted names sort first, so a scan that stops once the page is filled
	// never reaches the live resources that follow them.
	for i := range deletedNames {
		name := fmt.Sprintf("a-del-%02d", i)
		rv, obj := addTestObject(t, backend, ctx, ns, name, "v1")
		deleteTestObject(t, backend, ctx, obj, rv, ns, name)
	}
	for i := range liveNames {
		name := fmt.Sprintf("z-live-%02d", i)
		rv, obj := addTestObject(t, backend, ctx, ns, name, "v1")
		updateTestObject(t, backend, ctx, obj, rv, ns, name, "v2")
	}

	before := counter.listed()
	_, err := backend.ListHistory(ctx, historyListRequest(ns, "", resourcepb.ListRequest_TRASH, pageSize), func(iter ListIterator) error {
		seen := 0
		for iter.Next() {
			require.NoError(t, iter.Error())
			seen++
			if int64(seen) > pageSize+historyPageLookahead {
				return nil
			}
		}
		return iter.Error()
	})
	require.NoError(t, err)
	scanned := counter.listed() - before

	// Each trash candidate is one name, and that name may have several revisions.
	// One extra candidate is enough to know the page continues.
	maxKeys := int((pageSize + historyPageLookahead) * keysPerName)
	require.Greater(t, scanned, 0)
	require.LessOrEqual(t, scanned, maxKeys,
		"trash list visited %d keys for a %d-item page; live resources past the page must not be read", scanned, pageSize)
}

func TestKVHistoryListMaximumPageSizeDoesNotPanic(t *testing.T) {
	ns := NamespacedResource{Namespace: "default", Group: "apps", Resource: "resources"}
	backend, _ := setupBoundedListBackend(t)
	ctx := t.Context()

	for _, source := range []resourcepb.ListRequest_Source{
		resourcepb.ListRequest_HISTORY,
		resourcepb.ListRequest_TRASH,
	} {
		t.Run(source.String(), func(t *testing.T) {
			name := ""
			if source == resourcepb.ListRequest_HISTORY {
				name = "empty-hist"
			}
			req := historyListRequest(ns, name, source, math.MaxInt64)
			require.NotPanics(t, func() {
				_, err := backend.ListHistory(ctx, req, func(iter ListIterator) error {
					for iter.Next() {
						if err := iter.Error(); err != nil {
							return err
						}
					}
					return iter.Error()
				})
				// A rejection of the oversized page is acceptable. A panic is not,
				// including when the history set is empty.
				_ = err
			})
		})
	}
}

func TestResourceServerHistoryListHonorsPageBounds(t *testing.T) {
	ns := NamespacedResource{Namespace: "default", Group: "apps", Resource: "resources"}
	const (
		versions = 25
		pageSize = int64(1)
		name     = "srv-hist"
	)

	backend, counter := setupBoundedListBackend(t)
	srv := newBoundedListServer(t, backend)
	ctx := authlib.WithAuthInfo(t.Context(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "u7",
		Namespace: ns.Namespace,
		OrgRole:   identity.RoleViewer,
		Login:     "viewer",
	})
	writeHistoryVersions(t, backend, ctx, ns, name, versions)

	t.Run("small page does not read every version", func(t *testing.T) {
		before := counter.listed()
		rsp, err := srv.List(ctx, historyListRequest(ns, name, resourcepb.ListRequest_HISTORY, pageSize))
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.LessOrEqual(t, len(rsp.Items), int(pageSize))
		scanned := counter.listed() - before
		require.LessOrEqual(t, scanned, int(pageSize+historyPageLookahead),
			"server history list visited %d keys for a %d-item page", scanned, pageSize)
	})

	t.Run("maximum page size does not panic", func(t *testing.T) {
		require.NotPanics(t, func() {
			rsp, err := srv.List(ctx, historyListRequest(ns, name, resourcepb.ListRequest_HISTORY, math.MaxInt64))
			if err != nil || rsp.GetError() != nil {
				return
			}
			require.LessOrEqual(t, len(rsp.Items), versions)
		})
		require.NotPanics(t, func() {
			_, err := srv.List(ctx, historyListRequest(ns, "", resourcepb.ListRequest_TRASH, math.MaxInt64))
			_ = err
		})
	})
}

func setupBoundedListBackend(t *testing.T) (*kvStorageBackend, *countingKV) {
	t.Helper()
	counter := &countingKV{KV: setupBadgerKV(t)}
	backend := setupTestStorageBackend(t, withKV(counter), func(opts *KVBackendOptions) {
		// Keep every written revision. A pruner would hide an unbounded scan
		// by shrinking the fixture before the list runs.
		opts.DisableStorageServices = true
	})
	return backend, counter
}

func newBoundedListServer(t *testing.T, backend *kvStorageBackend) *server {
	t.Helper()
	srv, err := NewResourceServer(ResourceServerOptions{
		Backend:      backend,
		AccessClient: &fakeAccessClient{},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = srv.Stop(stopCtx)
	})
	return srv
}

func historyListRequest(ns NamespacedResource, name string, source resourcepb.ListRequest_Source, limit int64) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		Limit:  limit,
		Source: source,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: ns.Namespace,
				Group:     ns.Group,
				Resource:  ns.Resource,
				Name:      name,
			},
		},
	}
}

func writeHistoryVersions(t *testing.T, backend *kvStorageBackend, ctx context.Context, ns NamespacedResource, name string, versions int) {
	t.Helper()
	rv, obj := addTestObject(t, backend, ctx, ns, name, "v1")
	for i := 1; i < versions; i++ {
		rv = updateTestObject(t, backend, ctx, obj, rv, ns, name, fmt.Sprintf("v%d", i+1))
	}
}
