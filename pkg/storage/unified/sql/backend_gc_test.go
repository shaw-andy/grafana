package sql

import (
	"context"
	"testing"
	"time"

	"github.com/grafana/dskit/services"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	test "github.com/grafana/grafana/pkg/storage/unified/testing"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	sqldb "github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/storage/unified/sql/dbutil"
	"github.com/grafana/grafana/pkg/storage/unified/sql/sqltemplate"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestIntegrationGarbageCollectionBatch(t *testing.T) {
	gcConfig := GarbageCollectionConfig{
		Enabled:          true,
		Interval:         time.Minute,
		BatchSize:        100,
		DashboardsMaxAge: 24 * time.Hour,
	}
	t.Run("can garbage collect a deleted resource", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)

		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		listResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_STORE,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
				},
			},
		})
		require.NoError(t, err)
		require.Equal(t, 0, len(listResp.Items))

		cutoffTimestamp := time.Now().Add(time.Hour).UnixMicro() // Everything eligible for deletion
		rowsDeleted, err := b.garbageCollectBatch(ctx, "group", "resource", cutoffTimestamp, 100)
		require.NoError(t, err)
		require.Equal(t, int64(2), rowsDeleted)

		historyResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_HISTORY,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, historyResp.Error)
		require.Len(t, historyResp.Items, 0)
	})

	t.Run("dry run reports candidates without deleting history", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		dryRunConfig := gcConfig
		dryRunConfig.DryRun = true
		storageBackend, sqlDB := newTestBackend(t, dryRunConfig)
		b := storageBackend.(*backend)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		historyRows := func() int {
			var n int
			row := sqlDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM resource_history")
			require.NoError(t, row.Scan(&n))
			return n
		}
		require.Equal(t, 2, historyRows())

		cutoffTimestamp := time.Now().Add(time.Hour).UnixMicro() // everything eligible for deletion
		candidates, err := b.garbageCollectBatch(ctx, "group", "resource", cutoffTimestamp, 100)
		require.NoError(t, err)
		require.Equal(t, int64(1), candidates)
		require.Equal(t, 2, historyRows())

		// The loop must not spin on candidates it never deletes.
		results := b.runGarbageCollection(ctx, cutoffTimestamp)
		require.Equal(t, int64(1), results["group/resource"])
		require.Equal(t, 2, historyRows())
	})

	t.Run("will only garbage collect eligible resources before cutoff", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		rv2, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		rv3, err := test.WriteEvent(ctx, storageBackend, "resource2", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource2", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv3))
		require.NoError(t, err)

		cutoffTimestamp := rv2 + 1
		rowsDeleted, err := b.garbageCollectBatch(ctx, "group", "resource", cutoffTimestamp, 100)
		require.NoError(t, err)
		require.Equal(t, int64(2), rowsDeleted)

		historyResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_HISTORY,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
					Name:      "resource1",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, historyResp.Error)
		require.Len(t, historyResp.Items, 0)

		historyResp, err = server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
					Name:      "resource2",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, historyResp.Error)
		require.Len(t, historyResp.Items, 1)
	})

	t.Run("will not delete rows for other eligible resources", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		rv2, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED, test.WithResource("other-resource"))
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv2), test.WithResource("other-resource"))
		require.NoError(t, err)

		cutoffTimestamp := time.Now().Add(time.Hour).UnixMicro() // everything eligible for deletion
		rowsDeleted, err := b.garbageCollectBatch(ctx, "group", "resource", cutoffTimestamp, 100)
		require.NoError(t, err)
		require.Equal(t, int64(2), rowsDeleted)

		historyResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_HISTORY,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
					Name:      "resource1",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, historyResp.Error)
		require.Len(t, historyResp.Items, 0)

		trashResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "other-resource",
					Name:      "resource1",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, trashResp.Error)
		require.Len(t, trashResp.Items, 1)
	})

	t.Run("will limit candidate batch size", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		rv2, err := test.WriteEvent(ctx, storageBackend, "resource2", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource2", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv2))
		require.NoError(t, err)

		trashResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, trashResp.Error)
		require.Len(t, trashResp.Items, 2)

		cutoffTimestamp := time.Now().Add(time.Hour).UnixMicro() // everything eligible for deletion
		rowsDeleted, err := b.garbageCollectBatch(ctx, "group", "resource", cutoffTimestamp, 1)
		require.NoError(t, err)
		require.Equal(t, int64(2), rowsDeleted)

		trashResp, err = server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, trashResp.Error)
		require.Len(t, trashResp.Items, 1)
	})

	t.Run("will not delete rows when resource is deleted then recreated with same name", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)

		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED, test.WithNamespace("namespace"))
		require.NoError(t, err)

		cutoffTimestamp := time.Now().Add(time.Hour).UnixMicro() // everything eligible for deletion
		rowsDeleted, err := b.garbageCollectBatch(ctx, "group", "resource", cutoffTimestamp, 100)
		require.NoError(t, err)
		require.Equal(t, int64(0), rowsDeleted)

		historyResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_HISTORY,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
					Name:      "resource1",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, historyResp.Error)
		require.Len(t, historyResp.Items, 1)
	})

	// deleteRestoreDeleteEvents writes create, delete, restore, delete for resource1
	// and returns the resource versions of the two deletes.
	deleteRestoreDeleteEvents := func(t *testing.T, ctx context.Context, storageBackend resource.StorageBackend) (int64, int64) {
		t.Helper()
		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		firstDelete, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)
		rv3, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED, test.WithNamespace("namespace"))
		require.NoError(t, err)
		secondDelete, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv3))
		require.NoError(t, err)
		return firstDelete, secondDelete
	}

	trashFor := func(t *testing.T, ctx context.Context, server resource.ResourceServer) *resourcepb.ListResponse {
		t.Helper()
		resp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "group",
					Resource:  "resource",
					Name:      "resource1",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, resp.Error)
		return resp
	}

	t.Run("will not delete rows when only an earlier delete is before cutoff", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)
		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		firstDelete, secondDelete := deleteRestoreDeleteEvents(t, ctx, storageBackend)

		rowsDeleted, err := b.garbageCollectBatch(ctx, "group", "resource", firstDelete+1, 100)
		require.NoError(t, err)
		require.Zero(t, rowsDeleted)

		trashResp := trashFor(t, ctx, server)
		require.Len(t, trashResp.Items, 1)
		require.Equal(t, secondDelete, trashResp.Items[0].ResourceVersion)

		// Once the newest delete is also past the cutoff, the whole history goes.
		rowsDeleted, err = b.garbageCollectBatch(ctx, "group", "resource", secondDelete+1, 100)
		require.NoError(t, err)
		require.Equal(t, int64(4), rowsDeleted)
		require.Empty(t, trashFor(t, ctx, server).Items)
	})

	t.Run("will only delete rows up to the candidate delete", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(30*time.Second))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)
		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		firstDelete, secondDelete := deleteRestoreDeleteEvents(t, ctx, storageBackend)

		// A candidate selected before the restore and second delete were written.
		var rowsDeleted int64
		err = b.db.WithTx(ctx, ReadCommitted, func(ctx context.Context, tx sqldb.Tx) error {
			res, err := dbutil.Exec(ctx, tx, sqlResourceHistoryGCDeleteByNames, &sqlGarbageCollectDeleteByNamesRequest{
				SQLTemplate: sqltemplate.New(b.dialect),
				Group:       "group",
				Resource:    "resource",
				Candidates:  []gcCandidateName{{Namespace: "namespace", Name: "resource1", ResourceVersion: firstDelete}},
			})
			if err != nil {
				return err
			}
			rowsDeleted, err = res.RowsAffected()
			return err
		})
		require.NoError(t, err)
		require.Equal(t, int64(2), rowsDeleted)

		trashResp := trashFor(t, ctx, server)
		require.Len(t, trashResp.Items, 1)
		require.Equal(t, secondDelete, trashResp.Items[0].ResourceVersion)
	})
}

func TestIntegrationGarbageCollectionLoop(t *testing.T) {
	gcConfig := GarbageCollectionConfig{
		Enabled:          true,
		Interval:         time.Minute,
		BatchSize:        100,
		DashboardsMaxAge: 24 * time.Hour,
	}
	t.Run("can delete eligble resources", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(2*time.Minute))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		_, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv1))
		require.NoError(t, err)

		cutoffTimestamp := time.Now().Add(time.Hour).UnixMicro() // everything eligible for deletion
		results := b.runGarbageCollection(ctx, cutoffTimestamp)
		require.NoError(t, err)
		require.Equal(t, int64(2), results["group/resource"])
	})

	t.Run("will respect dashboard retention settings", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(2*time.Minute))

		storageBackend, _ := newTestBackend(t, gcConfig)
		b := storageBackend.(*backend)

		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		rv1, err := test.WriteEvent(ctx, storageBackend, "dashboard1", resourcepb.WatchEvent_ADDED,
			test.WithGroup("dashboard.grafana.app"),
			test.WithResource("dashboards"))
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "dashboard1", resourcepb.WatchEvent_DELETED,
			test.WithNamespaceAndRV("namespace", rv1),
			test.WithGroup("dashboard.grafana.app"),
			test.WithResource("dashboards"))
		require.NoError(t, err)

		rv2, err := test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
		_, err = test.WriteEvent(ctx, storageBackend, "resource1", resourcepb.WatchEvent_DELETED, test.WithNamespaceAndRV("namespace", rv2))
		require.NoError(t, err)

		cutoffTimestamp := time.Now().Add(1 * time.Hour).UnixMicro() // everything eligible for deletion (except dashboards)
		results := b.runGarbageCollection(ctx, cutoffTimestamp)
		require.Equal(t, int64(2), results["group/resource"])
		require.Zero(t, results["dashboard.grafana.app/dashboards"])

		trashResp, err := server.List(ctx, &resourcepb.ListRequest{
			Source: resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{
				Key: &resourcepb.ResourceKey{
					Namespace: "namespace",
					Group:     "dashboard.grafana.app",
					Resource:  "dashboards",
				},
			},
		})
		require.NoError(t, err)
		require.Nil(t, trashResp.Error)
		require.Len(t, trashResp.Items, 1)
	})

	// Retention is the shipped default: seven days, one year for dashboards.
	// A name is collectable only when its newest history row is a delete older
	// than that cutoff. An earlier delete left behind by delete-then-restore
	// must not pull a later deletion in with it.
	t.Run("keeps a deletion still inside retention when an older delete marker is expired", func(t *testing.T) {
		testutil.SkipIntegrationTestInShortMode(t)
		t.Cleanup(db.CleanupTestDB)

		ctx := testutil.NewTestContext(t, time.Now().Add(2*time.Minute))

		retention := GarbageCollectionConfig{
			Enabled:          true,
			Interval:         time.Minute,
			BatchSize:        100,
			MaxAge:           7 * 24 * time.Hour,
			DashboardsMaxAge: 365 * 24 * time.Hour,
		}
		storageBackend, sqlDB := newTestBackend(t, retention)
		b := storageBackend.(*backend)
		server, err := resource.NewResourceServer(resource.ResourceServerOptions{
			Backend: storageBackend,
		})
		require.NoError(t, err)

		const namespace = "org"
		pastRetention := retention.MaxAge + time.Hour
		pastDashboardRetention := retention.DashboardsMaxAge + time.Hour

		folder := gcHistoryObject{name: "kept-folder", group: "folder.grafana.app", resource: "folders"}
		playlist := gcHistoryObject{name: "kept-playlist", group: "playlist.grafana.app", resource: "playlists"}
		dashboard := gcHistoryObject{name: "kept-dashboard", group: "dashboard.grafana.app", resource: "dashboards"}
		expiredFolder := gcHistoryObject{name: "expired-folder", group: folder.group, resource: folder.resource}
		recentFolder := gcHistoryObject{name: "recent-folder", group: folder.group, resource: folder.resource}

		// Delete, restore, delete again. The first delete is then aged past
		// retention; the second delete stays current.
		folderDelete := deleteRestoreDelete(t, ctx, server, namespace, folder, "folder-still-recoverable", pastRetention, sqlDB)
		playlistDelete := deleteRestoreDelete(t, ctx, server, namespace, playlist, "playlist-still-recoverable", pastRetention, sqlDB)
		dashboardDelete := deleteRestoreDelete(t, ctx, server, namespace, dashboard, "dashboard-still-recoverable", pastDashboardRetention, sqlDB)

		expiredRV := createAndDelete(t, ctx, server, namespace, expiredFolder, "expired-folder-body")
		ageHistoryRV(t, ctx, sqlDB, expiredRV, pastRetention)
		recentRV := createAndDelete(t, ctx, server, namespace, recentFolder, "recent-folder-body")

		// The history pruner keeps the newest versions, including a delete that
		// has not yet been pushed out by later edits. These objects have fewer
		// versions than that limit, so the expired marker is still present.
		for _, obj := range []gcHistoryObject{folder, playlist, dashboard, expiredFolder, recentFolder} {
			pruneHistory(t, ctx, b, namespace, obj.group, obj.resource, obj.name)
		}
		require.Equal(t, 2, deleteMarkerCount(t, ctx, sqlDB, namespace, folder))
		require.Equal(t, 2, deleteMarkerCount(t, ctx, sqlDB, namespace, playlist))
		require.Equal(t, 2, deleteMarkerCount(t, ctx, sqlDB, namespace, dashboard))

		// Same cutoff the background loop passes in: now minus the default max age.
		// Dashboards substitute their own longer retention inside the loop.
		_ = b.runGarbageCollection(ctx, time.Now().Add(-b.garbageCollection.MaxAge).UnixMicro())

		// A deletion whose only delete marker is past retention is collected.
		expiredTrash := listTrash(t, ctx, server, namespace, expiredFolder)
		require.Empty(t, expiredTrash.Items)
		// A deletion that has never left the retention window is left alone.
		assertTrashStillHas(t, ctx, server, namespace, recentFolder, recentRV, "recent-folder-body")

		assertTrashStillHas(t, ctx, server, namespace, dashboard, dashboardDelete, "dashboard-still-recoverable")
		assertTrashStillHas(t, ctx, server, namespace, playlist, playlistDelete, "playlist-still-recoverable")
		assertTrashStillHas(t, ctx, server, namespace, folder, folderDelete, "folder-still-recoverable")
	})
}

// gcHistoryObject is one stored name exercised by history garbage collection.
type gcHistoryObject struct {
	name     string
	group    string
	resource string
}

func deleteRestoreDelete(t *testing.T, ctx context.Context, server resource.ResourceServer, namespace string, obj gcHistoryObject, token string, age time.Duration, sqlDB sqldb.DB) int64 {
	t.Helper()
	first := createAndDelete(t, ctx, server, namespace, obj, token+"-first")
	restoredRV := restore(t, ctx, server, namespace, obj, token)
	deleted, err := server.Delete(ctx, &resourcepb.DeleteRequest{
		Key: &resourcepb.ResourceKey{
			Namespace: namespace,
			Group:     obj.group,
			Resource:  obj.resource,
			Name:      obj.name,
		},
		ResourceVersion: restoredRV,
	})
	require.NoError(t, err)
	require.Nil(t, deleted.Error)
	require.Greater(t, deleted.ResourceVersion, restoredRV)
	ageHistoryRV(t, ctx, sqlDB, first, age)
	return deleted.ResourceVersion
}

func createAndDelete(t *testing.T, ctx context.Context, server resource.ResourceServer, namespace string, obj gcHistoryObject, token string) int64 {
	t.Helper()
	key := &resourcepb.ResourceKey{
		Namespace: namespace,
		Group:     obj.group,
		Resource:  obj.resource,
		Name:      obj.name,
	}
	created, err := server.Create(ctx, &resourcepb.CreateRequest{
		Key:   key,
		Value: objectBody(obj.group, obj.resource, namespace, obj.name, token),
	})
	require.NoError(t, err)
	require.Nil(t, created.Error)
	require.Greater(t, created.ResourceVersion, int64(0))

	deleted, err := server.Delete(ctx, &resourcepb.DeleteRequest{
		Key:             key,
		ResourceVersion: created.ResourceVersion,
	})
	require.NoError(t, err)
	require.Nil(t, deleted.Error)
	require.Greater(t, deleted.ResourceVersion, created.ResourceVersion)
	return deleted.ResourceVersion
}

func restore(t *testing.T, ctx context.Context, server resource.ResourceServer, namespace string, obj gcHistoryObject, token string) int64 {
	t.Helper()
	created, err := server.Create(ctx, &resourcepb.CreateRequest{
		Key: &resourcepb.ResourceKey{
			Namespace: namespace,
			Group:     obj.group,
			Resource:  obj.resource,
			Name:      obj.name,
		},
		Value: objectBody(obj.group, obj.resource, namespace, obj.name, token),
	})
	require.NoError(t, err)
	require.Nil(t, created.Error)
	return created.ResourceVersion
}

func objectBody(group, resourceName, namespace, name, token string) []byte {
	return []byte(`{"apiVersion":"` + group + `/v1","kind":"Object","metadata":{"name":"` + name + `","namespace":"` + namespace + `"},"spec":{"title":"` + token + `"}}`)
}

func ageHistoryRV(t *testing.T, ctx context.Context, sqlDB sqldb.DB, rv int64, age time.Duration) {
	t.Helper()
	aged := time.Now().Add(-age).UnixMicro()
	res, err := sqlDB.ExecContext(ctx,
		`UPDATE resource_history SET resource_version = ? WHERE resource_version = ?`,
		aged, rv)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), n)
}

func pruneHistory(t *testing.T, ctx context.Context, b *backend, namespace, group, resourceName, name string) {
	t.Helper()
	err := b.db.WithTx(ctx, ReadCommitted, func(ctx context.Context, tx sqldb.Tx) error {
		_, err := dbutil.Exec(ctx, tx, sqlResourceHistoryPrune, &sqlPruneHistoryRequest{
			SQLTemplate: sqltemplate.New(b.dialect),
			// versions_to_keep defaults to 20, and that is the pruner limit for
			// dashboards. Other kinds use the same default history limit.
			HistoryLimit: int64(resource.LookupPrunerHistoryLimit(group, resourceName, 20)),
			Key: &resourcepb.ResourceKey{
				Namespace: namespace,
				Group:     group,
				Resource:  resourceName,
				Name:      name,
			},
		})
		return err
	})
	require.NoError(t, err)
}

func deleteMarkerCount(t *testing.T, ctx context.Context, sqlDB sqldb.DB, namespace string, obj gcHistoryObject) int {
	t.Helper()
	var n int
	row := sqlDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM resource_history WHERE namespace = ? AND "group" = ? AND resource = ? AND name = ? AND action = ?`,
		namespace, obj.group, obj.resource, obj.name, int(resourcepb.WatchEvent_DELETED))
	require.NoError(t, row.Scan(&n))
	return n
}

func listTrash(t *testing.T, ctx context.Context, server resource.ResourceServer, namespace string, obj gcHistoryObject) *resourcepb.ListResponse {
	t.Helper()
	resp, err := server.List(ctx, &resourcepb.ListRequest{
		Source: resourcepb.ListRequest_TRASH,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: namespace,
				Group:     obj.group,
				Resource:  obj.resource,
				Name:      obj.name,
			},
		},
	})
	require.NoError(t, err)
	require.Nil(t, resp.Error)
	return resp
}

func assertTrashStillHas(t *testing.T, ctx context.Context, server resource.ResourceServer, namespace string, obj gcHistoryObject, deleteRV int64, token string) {
	t.Helper()
	resp := listTrash(t, ctx, server, namespace, obj)
	require.Len(t, resp.Items, 1)
	require.Equal(t, deleteRV, resp.Items[0].ResourceVersion)
	require.Contains(t, string(resp.Items[0].Value), token)
}

func newTestBackend(t *testing.T, gcConfig GarbageCollectionConfig) (resource.StorageBackend, sqldb.DB) {
	dbstore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	eDB, err := dbimpl.ProvideResourceDB(dbstore, setting.NewCfg(), nil)
	require.NoError(t, err)
	require.NotNil(t, eDB)

	backend, err := NewBackend(BackendOptions{
		DBProvider:           eDB,
		IsHA:                 false,
		DisablePruner:        db.IsTestDbSQLite(),
		LastImportTimeMaxAge: 24 * time.Hour,
		GarbageCollection:    gcConfig,
	})
	require.NoError(t, err)
	require.NotNil(t, backend)
	ctx := testutil.NewTestContext(t, time.Now().Add(1*time.Minute))
	svc, ok := backend.(services.Service)
	require.True(t, ok)
	require.NoError(t, services.StartAndAwaitRunning(ctx, svc))

	sqlDB, err := eDB.Init(testutil.NewTestContext(t, time.Now().Add(1*time.Minute)))
	require.NoError(t, err)

	return backend, sqlDB
}
