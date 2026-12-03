package sql

import (
	"context"
	stdsql "database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	infradb "github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// pageSize is smaller than the deletion history these tests write, so a statement
// that sorts every matching row is distinguishable from one that stops after a page.
const pageSize int64 = 2

// deletedDashboards is how many distinct deleted dashboards the trash tests write.
// It is bigger than one page plus the single extra row a bounded query may fetch
// to learn whether another page exists.
const deletedDashboards = 6

// historyRevisions is how many stored revisions one dashboard has. Same bound as above.
const historyRevisions = 6

// TestTrashListStatementIsBoundedByTheRequestedPage is the recently deleted
// dashboards list. A signed-in viewer who cannot see anyone else's deletions
// still runs it: per-item authorization happens only after the statement returns.
// The statement must not hand back more than one page, plus one extra row used
// only to decide whether a continue token exists.
func TestIntegrationTrashListStatementIsBoundedByTheRequestedPage(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Cleanup(infradb.CleanupTestDB)

	env := newBoundedQueryEnv(t)
	key := &resourcepb.ResourceKey{
		Namespace: env.namespace,
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	names := make([]string, deletedDashboards)
	for i := range names {
		names[i] = fmt.Sprintf("dash-%02d", i)
		env.write(t, cloneKey(key, names[i]), resourcepb.WatchEvent_ADDED, 0)
		env.write(t, cloneKey(key, names[i]), resourcepb.WatchEvent_DELETED, env.latest[names[i]])
	}
	// Newest deletion first. The list is ordered by resource version descending.
	newestFirst := reversed(names)

	t.Run("viewer who deleted nothing still runs the unbounded statement", func(t *testing.T) {
		rsp, queries := env.list(t, env.viewer, trashRequest(key, pageSize, ""))
		require.Nil(t, rsp.Error)
		require.Empty(t, rsp.Items, "a viewer who did not delete these dashboards and is not a folder admin is not shown them")

		got := env.statementRows(t, singleQuery(t, queries, isTrashListSQL))
		require.LessOrEqualf(t, got, int(pageSize)+1,
			"trash list for %d deleted dashboards returned %d rows for a page of %d; the statement must stop after one page plus one extra row",
			deletedDashboards, got, pageSize)
	})

	t.Run("first page is the newest deletions and the statement stays bounded", func(t *testing.T) {
		rsp, queries := env.list(t, env.deleter, trashRequest(key, pageSize, ""))
		require.Nil(t, rsp.Error)
		require.Equal(t, newestFirst[:pageSize], namesOf(t, rsp))
		require.NotEmpty(t, rsp.NextPageToken)

		got := env.statementRows(t, singleQuery(t, queries, isTrashListSQL))
		require.LessOrEqualf(t, got, int(pageSize)+1,
			"trash list returned %d rows for a page of %d", got, pageSize)
	})

	t.Run("continue token page is bounded too", func(t *testing.T) {
		first, _ := env.list(t, env.deleter, trashRequest(key, pageSize, ""))
		require.NotEmpty(t, first.NextPageToken)

		rsp, queries := env.list(t, env.deleter, trashRequest(key, pageSize, first.NextPageToken))
		require.Nil(t, rsp.Error)
		require.Equal(t, newestFirst[pageSize:pageSize*2], namesOf(t, rsp))

		got := env.statementRows(t, singleQuery(t, queries, isTrashListSQL))
		require.LessOrEqualf(t, got, int(pageSize)+1,
			"second trash page returned %d rows for a page of %d", got, pageSize)
	})
}

// TestHistoryListStatementIsBoundedByTheRequestedPage is the per-object history
// read. It selects every stored body for that dashboard and sorts them, and the
// page size is applied only while the rows are read back.
func TestIntegrationHistoryListStatementIsBoundedByTheRequestedPage(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	t.Cleanup(infradb.CleanupTestDB)

	env := newBoundedQueryEnv(t)
	key := &resourcepb.ResourceKey{
		Namespace: env.namespace,
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
		Name:      "versioned",
	}
	env.write(t, key, resourcepb.WatchEvent_ADDED, 0)
	for range historyRevisions - 1 {
		env.write(t, key, resourcepb.WatchEvent_MODIFIED, env.latest[key.Name])
	}

	t.Run("first page is the newest revisions and the statement stays bounded", func(t *testing.T) {
		rsp, queries := env.list(t, env.viewer, historyRequest(key, pageSize, ""))
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(pageSize))
		require.NotEmpty(t, rsp.NextPageToken)
		require.Greater(t, rsp.Items[0].ResourceVersion, rsp.Items[1].ResourceVersion)

		got := env.statementRows(t, singleQuery(t, queries, isHistoryListSQL))
		require.LessOrEqualf(t, got, int(pageSize)+1,
			"history list for %d revisions returned %d rows for a page of %d",
			historyRevisions, got, pageSize)
	})

	t.Run("continue token page is bounded too", func(t *testing.T) {
		first, _ := env.list(t, env.viewer, historyRequest(key, pageSize, ""))
		require.NotEmpty(t, first.NextPageToken)

		rsp, queries := env.list(t, env.viewer, historyRequest(key, pageSize, first.NextPageToken))
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(pageSize))
		require.Greater(t, rsp.Items[0].ResourceVersion, rsp.Items[1].ResourceVersion)
		require.Less(t, rsp.Items[0].ResourceVersion, first.Items[len(first.Items)-1].ResourceVersion)

		got := env.statementRows(t, singleQuery(t, queries, isHistoryListSQL))
		require.LessOrEqualf(t, got, int(pageSize)+1,
			"second history page returned %d rows for a page of %d", got, pageSize)
	})
}

func trashRequest(key *resourcepb.ResourceKey, limit int64, continueToken string) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		Limit:         limit,
		Source:        resourcepb.ListRequest_TRASH,
		NextPageToken: continueToken,
		Options:       &resourcepb.ListOptions{Key: cloneKey(key, "")},
	}
}

func historyRequest(key *resourcepb.ResourceKey, limit int64, continueToken string) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		Limit:         limit,
		Source:        resourcepb.ListRequest_HISTORY,
		NextPageToken: continueToken,
		Options:       &resourcepb.ListOptions{Key: key},
	}
}

type boundedQueryEnv struct {
	namespace string
	deleter   *identity.StaticRequester
	viewer    *identity.StaticRequester
	server    resource.ResourceServer
	rec       *recordingDB
	latest    map[string]int64
	backend   *backend
}

func newBoundedQueryEnv(t *testing.T) *boundedQueryEnv {
	t.Helper()

	storageBackend, _ := newTestBackend(t, GarbageCollectionConfig{})
	bb := storageBackend.(*backend)
	rec := &recordingDB{DB: bb.db}
	bb.db = rec

	// Folder admin is denied, so trash visibility is only the deleting user.
	// Read is allowed, which is what a viewer has on a dashboard they can open.
	access := &callbackAccess{
		fn: func(req types.CheckRequest, _ string) (types.CheckResponse, error) {
			if req.Verb == utils.VerbSetPermissions {
				return types.CheckResponse{Allowed: false}, nil
			}
			return types.CheckResponse{Allowed: true}, nil
		},
	}
	server, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend:      storageBackend,
		AccessClient: access,
	})
	require.NoError(t, err)

	const namespace = "default"
	deleter := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    7,
		UserUID:   "deleter",
		Namespace: namespace,
		OrgID:     1,
		OrgRole:   identity.RoleEditor,
	}
	viewer := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    8,
		UserUID:   "viewer",
		Namespace: namespace,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
	}
	return &boundedQueryEnv{
		namespace: namespace,
		deleter:   deleter,
		viewer:    viewer,
		server:    server,
		rec:       rec,
		latest:    map[string]int64{},
		backend:   bb,
	}
}

func (e *boundedQueryEnv) write(t *testing.T, key *resourcepb.ResourceKey, action resourcepb.WatchEvent_Type, previous int64) {
	t.Helper()

	body := dashboardBody(key.Name, e.deleter.GetUID())
	obj := &unstructured.Unstructured{}
	require.NoError(t, obj.UnmarshalJSON(body))
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	meta.SetFolder("folder-1")

	// Writes are not part of the assertion. Leave them out of the recording so a
	// later list is the only statement under test.
	e.rec.enabled = false
	rv, err := e.backend.WriteEvent(types.WithAuthInfo(context.Background(), e.deleter), resource.WriteEvent{
		Type:       action,
		Key:        key,
		Value:      body,
		GUID:       uuid.NewString(),
		PreviousRV: previous,
		Object:     meta,
	})
	require.NoError(t, err)
	require.Greater(t, rv, previous)
	e.latest[key.Name] = rv
}

func (e *boundedQueryEnv) list(t *testing.T, user *identity.StaticRequester, req *resourcepb.ListRequest) (*resourcepb.ListResponse, []recordedQuery) {
	t.Helper()

	e.rec.mu.Lock()
	e.rec.queries = nil
	e.rec.enabled = true
	e.rec.mu.Unlock()

	ctx := types.WithAuthInfo(testutil.NewTestContext(t, time.Now().Add(time.Minute)), user)
	rsp, err := e.server.List(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, rsp)

	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	e.rec.enabled = false
	out := append([]recordedQuery(nil), e.rec.queries...)
	return rsp, out
}

// statementRows runs the statement the product sent and counts the rows the
// database produces for it. Stopping after a page in Go does not change this
// count: the statement is executed on its own, with the same arguments.
func (e *boundedQueryEnv) statementRows(t *testing.T, q recordedQuery) int {
	t.Helper()

	rows, err := e.rec.DB.QueryContext(context.Background(), q.sql, q.args...)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()

	// db.Rows does not expose Columns, but the product's driver returns *sql.Rows,
	// whose column names are the SELECT list. The body is the "value" column.
	named, ok := rows.(interface{ Columns() ([]string, error) })
	require.True(t, ok, "driver rows do not report column names")
	cols, err := named.Columns()
	require.NoError(t, err)
	valueCol := -1
	for i, col := range cols {
		if col == "value" {
			valueCol = i
			break
		}
	}
	require.NotEqualf(t, -1, valueCol, "list statement must select the stored object body, columns: %v", cols)

	n := 0
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		require.NoError(t, rows.Scan(ptrs...))
		n++
		require.Greaterf(t, bodyLen(vals[valueCol]), 1000, "row %d body was not the stored dashboard", n)
	}
	require.NoError(t, rows.Err())
	return n
}

func bodyLen(v any) int {
	switch b := v.(type) {
	case []byte:
		return len(b)
	case string:
		return len(b)
	default:
		return 0
	}
}

func singleQuery(t *testing.T, queries []recordedQuery, match func(string) bool) recordedQuery {
	t.Helper()
	var found []recordedQuery
	for _, q := range queries {
		if match(q.sql) {
			found = append(found, q)
		}
	}
	require.Lenf(t, found, 1, "expected one list statement, recorded:\n%s", joinSQL(queries))
	return found[0]
}

func isTrashListSQL(q string) bool {
	return strings.Contains(q, "resource_history") &&
		strings.Contains(q, "GROUP BY") &&
		strings.Contains(q, "NOT EXISTS")
}

func isHistoryListSQL(q string) bool {
	return strings.Contains(q, "resource_history") &&
		strings.Contains(q, "ORDER BY") &&
		strings.Contains(q, "value") &&
		!strings.Contains(q, "GROUP BY") &&
		!strings.Contains(q, "NOT EXISTS")
}

func joinSQL(queries []recordedQuery) string {
	var b strings.Builder
	for _, q := range queries {
		b.WriteString(q.sql)
		b.WriteString("\n---\n")
	}
	return b.String()
}

func namesOf(t *testing.T, rsp *resourcepb.ListResponse) []string {
	t.Helper()
	names := make([]string, 0, len(rsp.Items))
	for _, item := range rsp.Items {
		obj := &unstructured.Unstructured{}
		require.NoError(t, obj.UnmarshalJSON(item.Value))
		names = append(names, obj.GetName())
	}
	return names
}

func reversed(in []string) []string {
	out := make([]string, len(in))
	for i := range in {
		out[i] = in[len(in)-1-i]
	}
	return out
}

func cloneKey(key *resourcepb.ResourceKey, name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{
		Namespace: key.Namespace,
		Group:     key.Group,
		Resource:  key.Resource,
		Name:      name,
	}
}

func dashboardBody(name, updatedBy string) []byte {
	// The padding is the stored dashboard body. A list that selects "value"
	// has to carry it for every row the statement produces.
	padding := strings.Repeat("x", 1200)
	return []byte(fmt.Sprintf(`{
		"apiVersion": "dashboard.grafana.app/v1",
		"kind": "Dashboard",
		"metadata": {
			"name": %q,
			"namespace": "default",
			"annotations": {
				"grafana.app/updatedBy": %q,
				"grafana.app/folder": "folder-1"
			}
		},
		"spec": {"title": %q, "body": %q}
	}`, name, updatedBy, name, padding))
}

type recordedQuery struct {
	sql  string
	args []any
}

// recordingDB records statements run through the backend, including statements
// run inside the transaction the list opens. Executed writes are not recorded.
type recordingDB struct {
	db.DB
	mu      sync.Mutex
	enabled bool
	queries []recordedQuery
}

func (r *recordingDB) record(query string, args []any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled {
		return
	}
	r.queries = append(r.queries, recordedQuery{sql: query, args: append([]any(nil), args...)})
}

func (r *recordingDB) QueryContext(ctx context.Context, query string, args ...any) (db.Rows, error) {
	r.record(query, args)
	return r.DB.QueryContext(ctx, query, args...)
}

func (r *recordingDB) WithTx(ctx context.Context, opts *stdsql.TxOptions, fn db.TxFunc) error {
	return r.DB.WithTx(ctx, opts, func(ctx context.Context, tx db.Tx) error {
		return fn(ctx, recordingTx{Tx: tx, rec: r})
	})
}

type recordingTx struct {
	db.Tx
	rec *recordingDB
}

func (t recordingTx) QueryContext(ctx context.Context, query string, args ...any) (db.Rows, error) {
	t.rec.record(query, args)
	return t.Tx.QueryContext(ctx, query, args...)
}

// callbackAccess is the access client the list path calls after the statement
// has already run. Trash asks for folder admin; history asks for get.
type callbackAccess struct {
	fn func(req types.CheckRequest, folder string) (types.CheckResponse, error)
}

func (c *callbackAccess) Check(_ context.Context, _ types.AuthInfo, req types.CheckRequest, folder string) (types.CheckResponse, error) {
	return c.fn(req, folder)
}

func (c *callbackAccess) Compile(_ context.Context, _ types.AuthInfo, req types.ListRequest) (types.ItemChecker, types.Zookie, error) {
	return func(name, folder string) bool {
		resp, err := c.fn(types.CheckRequest{
			Verb:      utils.VerbGet,
			Group:     req.Group,
			Resource:  req.Resource,
			Namespace: req.Namespace,
			Name:      name,
		}, folder)
		return err == nil && resp.Allowed
	}, types.NoopZookie{}, nil
}

func (c *callbackAccess) BatchCheck(_ context.Context, _ types.AuthInfo, req types.BatchCheckRequest) (types.BatchCheckResponse, error) {
	results := make(map[string]types.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		resp, err := c.fn(types.CheckRequest{
			Verb:      item.Verb,
			Group:     item.Group,
			Resource:  item.Resource,
			Name:      item.Name,
			Namespace: req.Namespace,
		}, item.Folder)
		results[item.CorrelationID] = types.BatchCheckResult{Allowed: err == nil && resp.Allowed, Error: err}
	}
	return types.BatchCheckResponse{Results: results}, nil
}
