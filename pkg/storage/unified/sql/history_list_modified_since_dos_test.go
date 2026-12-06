package sql

import (
	"context"
	gosql "database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/dskit/services"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/migrations"
	"github.com/grafana/grafana/pkg/util/xorm"

	// Register the pure-Go sqlite3 driver Grafana ships.
	_ "github.com/grafana/grafana/pkg/util/sqlite"
)

// maxHistoryBodiesPerStatement is the most full object bodies one
// modified-since statement may sort or return. Search index updates and the
// embedding reconciler both consume ListModifiedSince, so a single statement
// has to stay bounded while the caller still observes every name's latest body.
const maxHistoryBodiesPerStatement = 16

const (
	historyDosNames    = 40
	historyDosVersions = 4
	historyBodyBytes   = 2048
)

func TestListModifiedSinceBoundsHistoryBodies(t *testing.T) {
	ctx := context.Background()
	backend, counter := newHistoryScanBackend(t)

	ns := "org-1"
	group := "dashboard.grafana.app"
	res := "dashboards"
	latest := writeDashboardHistory(t, ctx, backend, ns, group, res, historyDosNames, historyDosVersions)

	counter.Reset()
	_, seq := backend.ListModifiedSince(ctx, resource.NamespacedResource{
		Namespace: ns,
		Group:     group,
		Resource:  res,
	}, 0, nil)
	got := collectModified(t, seq)

	requireLatestBodies(t, got, latest)
	requireBoundedHistoryScan(t, counter)
}

func TestListModifiedSinceBoundsCrossNamespaceHistoryBodies(t *testing.T) {
	ctx := context.Background()
	backend, counter := newHistoryScanBackend(t)

	group := "dashboard.grafana.app"
	res := "dashboards"
	latestA := writeDashboardHistory(t, ctx, backend, "org-a", group, res, historyDosNames/2, historyDosVersions)
	latestB := writeDashboardHistory(t, ctx, backend, "org-b", group, res, historyDosNames/2, historyDosVersions)
	latest := make(map[string][]byte, len(latestA)+len(latestB))
	for k, v := range latestA {
		latest[k] = v
	}
	for k, v := range latestB {
		latest[k] = v
	}

	counter.Reset()
	// Empty namespace is the cross-namespace scan the embedding reconciler uses.
	_, seq := backend.ListModifiedSince(ctx, resource.NamespacedResource{
		Group:    group,
		Resource: res,
	}, 0, nil)
	got := collectModified(t, seq)

	requireLatestBodies(t, got, latest)
	requireBoundedHistoryScan(t, counter)
}

func TestSearchIndexUpdateBoundsHistoryBodies(t *testing.T) {
	ctx := context.Background()
	store, counter := newHistoryScanBackend(t)

	ns := "org-1"
	group := "dashboard.grafana.app"
	res := "dashboards"

	// Seed one dashboard and open the index the way a dashboard search does,
	// so the next search is an incremental update rather than the first build.
	seed := historyBody("seed", 1)
	rv, err := writeDashboardVersion(ctx, store, ns, group, res, "seed", seed, 0, resourcepb.WatchEvent_ADDED)
	require.NoError(t, err)
	require.Positive(t, rv)

	searcher := newHistoryScanSearcher(t, store, group, res)
	_, err = searcher.Search(ctx, dashboardSearch(ns, group, res))
	require.NoError(t, err)

	latest := writeDashboardHistory(t, ctx, store, ns, group, res, historyDosNames, historyDosVersions)

	counter.Reset()
	_, err = searcher.Search(ctx, dashboardSearch(ns, group, res))
	require.NoError(t, err)

	require.Positive(t, counter.Statements(), "dashboard search did not read resource history while updating the index")
	requireBoundedHistoryScan(t, counter)

	// The incremental update has to surface every name, not stop after one page
	// and leave the rest of the delta unindexed. Read the same cursor the
	// updater uses (everything after the seed) through storage to check the
	// bodies that were eligible for that update are still fully visible once
	// the paged reads are consumed.
	_, seq := store.ListModifiedSince(ctx, resource.NamespacedResource{
		Namespace: ns,
		Group:     group,
		Resource:  res,
	}, rv, nil)
	got := collectModified(t, seq)
	requireLatestBodies(t, got, latest)
	requireBoundedHistoryScan(t, counter)
}

func requireBoundedHistoryScan(t *testing.T, counter *historyScanCounter) {
	t.Helper()
	require.LessOrEqual(t, counter.MaxRows(), maxHistoryBodiesPerStatement,
		"one modified-since statement scanned %d history bodies (limit %d); the query must page or otherwise bound the rows whose full value is sorted and returned",
		counter.MaxRows(), maxHistoryBodiesPerStatement)
	require.LessOrEqual(t, counter.MaxValueBytes(), maxHistoryBodiesPerStatement*historyBodyBytes,
		"one modified-since statement transferred %d bytes of object bodies", counter.MaxValueBytes())
}

func requireLatestBodies(t *testing.T, got map[string][]byte, latest map[string][]byte) {
	t.Helper()
	require.Len(t, got, len(latest))
	for key, want := range latest {
		gotBody, ok := got[key]
		require.Truef(t, ok, "missing latest body for %s", key)
		require.Equal(t, want, gotBody, "latest body for %s was not the one returned")
	}
}

func collectModified(t *testing.T, seq func(yield func(*resource.ModifiedResource, error) bool)) map[string][]byte {
	t.Helper()
	got := make(map[string][]byte)
	for item, err := range seq {
		require.NoError(t, err)
		require.NotNil(t, item)
		key := item.Key.Namespace + "/" + item.Key.Name
		_, dup := got[key]
		require.Falsef(t, dup, "duplicate name %s", key)
		got[key] = append([]byte(nil), item.Value...)
	}
	return got
}

func writeDashboardHistory(t *testing.T, ctx context.Context, store resource.StorageBackend, ns, group, res string, names, versions int) map[string][]byte {
	t.Helper()
	latest := make(map[string][]byte, names)
	for i := 0; i < names; i++ {
		name := fmt.Sprintf("dash-%02d", i)
		var rv int64
		var err error
		for v := 1; v <= versions; v++ {
			action := resourcepb.WatchEvent_MODIFIED
			if v == 1 {
				action = resourcepb.WatchEvent_ADDED
			}
			body := historyBody(name, v)
			rv, err = writeDashboardVersion(ctx, store, ns, group, res, name, body, rv, action)
			require.NoError(t, err)
			latest[ns+"/"+name] = body
		}
	}
	return latest
}

func writeDashboardVersion(ctx context.Context, store resource.StorageBackend, ns, group, res, name string, body []byte, prev int64, action resourcepb.WatchEvent_Type) (int64, error) {
	obj := &unstructured.Unstructured{Object: map[string]any{}}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return 0, err
	}
	meta.SetFolder("general")
	event := resource.WriteEvent{
		Type:  action,
		Value: body,
		GUID:  uuid.NewString(),
		Key: &resourcepb.ResourceKey{
			Namespace: ns,
			Group:     group,
			Resource:  res,
			Name:      name,
		},
		PreviousRV: prev,
		Object:     meta,
	}
	if action == resourcepb.WatchEvent_MODIFIED {
		event.ObjectOld = meta
	}
	return store.WriteEvent(ctx, event)
}

func historyBody(name string, version int) []byte {
	marker := fmt.Sprintf("%s#%04d", name, version)
	prefix := fmt.Sprintf(`{"apiVersion":"dashboard.grafana.app/v1","kind":"Dashboard","metadata":{"name":"%s"},"spec":{"title":"%s","pad":"`, name, marker)
	suffix := `"}}`
	pad := historyBodyBytes - len(prefix) - len(suffix)
	if pad < 1 {
		panic("historyBody prefix exceeds historyBodyBytes")
	}
	return []byte(prefix + strings.Repeat("x", pad) + suffix)
}

func newHistoryScanSearcher(t *testing.T, store resource.StorageBackend, group, res string) resource.SearchServer {
	t.Helper()
	reg := prometheus.NewRegistry()
	indexMetrics := resource.ProvideIndexMetrics(reg)
	bleveBackend, err := search.NewBleveBackend(search.BleveOptions{
		FileThreshold:          0,
		Root:                   t.TempDir(),
		IndexMinUpdateInterval: 0,
	}, indexMetrics)
	require.NoError(t, err)

	srv, err := resource.NewSearchServer(resource.ResourceServerOptions{
		Backend:      store,
		Reg:          reg,
		IndexMetrics: indexMetrics,
		Search: resource.SearchOptions{
			Backend: bleveBackend,
			Resources: &resource.TestDocumentBuilderSupplier{
				GroupsResources: map[string]string{group: res},
			},
			// Periodic rebuilds are a separate pass. This test drives the
			// update that a dashboard search performs.
			DashboardIndexMaxAge:   0,
			IndexMinUpdateInterval: 0,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Stop(stopCtx)
	})
	return srv
}

func dashboardSearch(ns, group, res string) *resourcepb.ResourceSearchRequest {
	return &resourcepb.ResourceSearchRequest{
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: ns,
				Group:     group,
				Resource:  res,
			},
		},
		Limit: 10,
	}
}

func newHistoryScanBackend(t *testing.T) (resource.StorageBackend, *historyScanCounter) {
	t.Helper()
	ctx := context.Background()
	counter := &historyScanCounter{}

	dsn := filepath.Join(t.TempDir(), "history-scan.db")
	engine, err := xorm.NewEngine("sqlite3", "file:"+dsn+"?cache=shared&mode=rwc")
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })

	cfg := setting.NewCfg()
	require.NoError(t, migrations.MigrateResourceStore(ctx, engine, cfg))

	sqlDB := engine.DB().DB
	wrapped := &countingDB{DB: dbimpl.NewDB(sqlDB, "sqlite3"), counter: counter}
	backend, err := NewBackend(BackendOptions{
		DBProvider:    staticDBProvider{db: wrapped},
		Reg:           prometheus.NewRegistry(),
		DisablePruner: true,
	})
	require.NoError(t, err)
	if svc, ok := backend.(services.Service); ok {
		t.Cleanup(func() { svc.StopAsync() })
	}

	store, ok := backend.(resource.StorageBackend)
	require.True(t, ok)
	return store, counter
}

type staticDBProvider struct {
	db db.DB
}

func (p staticDBProvider) Init(context.Context) (db.DB, error) {
	return p.db, nil
}

// historyScanCounter records how much object data each resource_history
// list statement returns. ListModifiedSince deduplicates after Scan, so the
// yielded sequence can hide bodies the statement already sorted and sent.
type historyScanCounter struct {
	mu            sync.Mutex
	statements    int
	maxRows       int
	maxValueBytes int
}

func (c *historyScanCounter) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statements = 0
	c.maxRows = 0
	c.maxValueBytes = 0
}

func (c *historyScanCounter) Statements() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statements
}

func (c *historyScanCounter) MaxRows() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxRows
}

func (c *historyScanCounter) MaxValueBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxValueBytes
}

func (c *historyScanCounter) record(rows, valueBytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statements++
	if rows > c.maxRows {
		c.maxRows = rows
	}
	if valueBytes > c.maxValueBytes {
		c.maxValueBytes = valueBytes
	}
}

type countingDB struct {
	db.DB
	counter *historyScanCounter
}

func (c *countingDB) QueryContext(ctx context.Context, query string, args ...any) (db.Rows, error) {
	rows, err := c.DB.QueryContext(ctx, query, args...)
	if err != nil || !isHistoryListQuery(query) {
		return rows, err
	}
	return newCountingRows(rows, c.counter), nil
}

func (c *countingDB) BeginTx(ctx context.Context, opts *gosql.TxOptions) (db.Tx, error) {
	tx, err := c.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return countingTx{Tx: tx, counter: c.counter}, nil
}

type countingTx struct {
	db.Tx
	counter *historyScanCounter
}

func (c countingTx) QueryContext(ctx context.Context, query string, args ...any) (db.Rows, error) {
	rows, err := c.Tx.QueryContext(ctx, query, args...)
	if err != nil || !isHistoryListQuery(query) {
		return rows, err
	}
	return newCountingRows(rows, c.counter), nil
}

func isHistoryListQuery(query string) bool {
	// The modified-since statement reads resource_history, including each
	// row's value, ordered by resource version. Other history reads (a single
	// latest RV) are not list scans.
	return strings.Contains(query, "resource_history") &&
		strings.Contains(query, "value") &&
		strings.Contains(query, "ORDER BY")
}

type countingRows struct {
	db.Rows
	counter    *historyScanCounter
	rows       int
	valueBytes int
	once       sync.Once
}

func newCountingRows(rows db.Rows, counter *historyScanCounter) *countingRows {
	return &countingRows{Rows: rows, counter: counter}
}

func (r *countingRows) Scan(dest ...any) error {
	if err := r.Rows.Scan(dest...); err != nil {
		return err
	}
	r.rows++
	for _, d := range dest {
		if b, ok := d.(*[]byte); ok && b != nil {
			r.valueBytes += len(*b)
		}
	}
	return nil
}

func (r *countingRows) Close() error {
	err := r.Rows.Close()
	r.finish()
	return err
}

func (r *countingRows) finish() {
	r.once.Do(func() {
		r.counter.record(r.rows, r.valueBytes)
	})
}
