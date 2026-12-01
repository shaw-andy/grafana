package sql

import (
	"context"
	"database/sql"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/storagebackend"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apiserver/registry/generic"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/migrations"
	unitest "github.com/grafana/grafana/pkg/storage/unified/testing"
	"github.com/grafana/grafana/pkg/util/xorm"

	claims "github.com/grafana/authlib/types"
)

// Tests for unsigned continue tokens on the unified SQL list path.
// They describe the behavior required once the offset is no longer attacker-controlled:
// a token whose offset was not issued for this list is rejected before the history
// query runs, and every history list uses the caller's page size instead of omitting
// LIMIT or substituting the maximum integer.
//
// ListHistory (and trash, which calls it) does not share this bug: getHistory reads
// the token resource version only, and resource_history_get.sql has no offset.

const (
	offsetTestNamespace = "namespace"
	offsetTestGroup     = "group"
	offsetTestResource  = "resource"
	offsetTestPageSize  = int64(1)
)

func TestUnifiedSQLListContinueOffset(t *testing.T) {
	h := newOffsetHarness(t)
	ctx := listerContext()

	for _, name := range []string{"a", "b", "c"} {
		_, err := unitest.WriteEvent(ctx, h.backend, name, resourcepb.WatchEvent_ADDED)
		require.NoError(t, err)
	}

	first, err := h.server.List(ctx, listReq(offsetTestPageSize, ""))
	require.NoError(t, err)
	require.Nil(t, first.GetError())
	require.Len(t, first.Items, 1)
	require.NotEmpty(t, first.NextPageToken)
	issued, err := GetContinueToken(first.NextPageToken)
	require.NoError(t, err)
	require.Greater(t, issued.ResourceVersion, int64(0))
	require.Greater(t, issued.StartOffset, int64(0), "the second page has to resume from a positive row offset")

	t.Run("issued continue token keeps the history scan inside the page", func(t *testing.T) {
		h.queries.reset()
		rsp, err := h.server.List(ctx, listReq(offsetTestPageSize, first.NextPageToken))
		require.NoError(t, err)
		require.Nil(t, rsp.GetError())
		require.Len(t, rsp.Items, 1)
		require.NotContains(t, string(first.Items[0].Value), `"name":"b"`)
		require.Contains(t, string(rsp.Items[0].Value), `"name":"b"`)
		h.requireHistoryPage(t, offsetTestPageSize)
	})

	t.Run("forged maximum offset is rejected before the history query", func(t *testing.T) {
		forged := *issued
		forged.StartOffset = math.MaxInt64
		h.queries.reset()
		rsp, err := h.server.List(ctx, listReq(offsetTestPageSize, forged.String()))
		h.requireRejectedWithoutOffset(t, rsp, err, math.MaxInt64)
	})

	t.Run("forged offset past the issued page is rejected before the history query", func(t *testing.T) {
		forged := *issued
		forged.StartOffset = issued.StartOffset + 1000
		h.queries.reset()
		rsp, err := h.server.List(ctx, listReq(offsetTestPageSize, forged.String()))
		h.requireRejectedWithoutOffset(t, rsp, err, forged.StartOffset)
	})

	t.Run("negative offset is rejected before the history query", func(t *testing.T) {
		forged := *issued
		forged.StartOffset = -1
		h.queries.reset()
		rsp, err := h.server.List(ctx, listReq(offsetTestPageSize, forged.String()))
		h.requireRejectedWithoutOffset(t, rsp, err, -1)
	})

	t.Run("unsigned zero offset cannot drop the history limit", func(t *testing.T) {
		forged := *issued
		forged.StartOffset = 0
		forged.ResourceVersion = issued.ResourceVersion + 1
		h.queries.reset()
		rsp, err := h.server.List(ctx, listReq(offsetTestPageSize, forged.String()))
		if err != nil || rsp.GetError() != nil {
			h.requireRejectedWithoutOffset(t, rsp, err, forged.ResourceVersion)
			return
		}
		h.requireHistoryPage(t, offsetTestPageSize)
	})

	t.Run("keys-only list rejects a forged offset before the history query", func(t *testing.T) {
		forged := *issued
		forged.StartOffset = math.MaxInt64
		forged.KeysOnly = true
		forged.Namespace = offsetTestNamespace
		req := listReq(offsetTestPageSize, forged.String())
		req.KeysOnly = true
		h.queries.reset()
		rsp, err := h.server.List(ctx, req)
		h.requireRejectedWithoutOffset(t, rsp, err, math.MaxInt64)
	})

	t.Run("resource version list uses the page limit", func(t *testing.T) {
		req := listReq(offsetTestPageSize, "")
		req.ResourceVersion = first.ResourceVersion
		h.queries.reset()
		rsp, err := h.server.List(ctx, req)
		require.NoError(t, err)
		require.Nil(t, rsp.GetError())
		require.NotEmpty(t, rsp.Items)
		h.requireHistoryPage(t, offsetTestPageSize)
	})

	t.Run("apistore list copies continue into the same history query", func(t *testing.T) {
		forged := *issued
		forged.StartOffset = math.MaxInt64
		h.queries.reset()
		err := h.store.GetList(ctx, "/group/"+offsetTestGroup+"/resource/"+offsetTestResource+"/namespace/"+offsetTestNamespace, storage.ListOptions{
			Predicate: storage.SelectionPredicate{
				Limit:    offsetTestPageSize,
				Continue: forged.String(),
			},
		}, &unstructured.UnstructuredList{})
		require.Error(t, err)
		h.requireNoHistoryOffset(t, math.MaxInt64)
	})
}

type offsetHarness struct {
	backend resource.StorageBackend
	server  resource.ResourceServer
	store   storage.Interface
	queries *recordingDB
}

func newOffsetHarness(t *testing.T) *offsetHarness {
	t.Helper()
	ctx := context.Background()

	cfg := setting.NewCfg()
	dbSec := cfg.SectionWithEnvOverrides("database")
	dbSec.Key("migration_locking").SetValue("false")
	dbSec.Key("locking_attempt_timeout_sec").SetValue("1")

	engine, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "resource.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })

	require.NoError(t, migrations.MigrateResourceStore(ctx, engine, cfg))
	raw := dbimpl.NewDB(engine.DB().DB, engine.Dialect().DriverName())
	rec := &recordingDB{DB: raw}

	backend, err := NewBackend(BackendOptions{
		DBProvider:     staticDBProvider{db: rec},
		Reg:            prometheus.NewPedanticRegistry(),
		DisablePruner:  true,
		storageMetrics: resource.ProvideStorageMetrics(prometheus.NewPedanticRegistry()),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.(interface{ Stop(context.Context) error }).Stop(context.Background()) })

	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{Backend: backend})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })

	store, _, err := apistore.NewStorage(
		&storagebackend.ConfigForResource{Config: storagebackend.Config{}, GroupResource: schema.GroupResource{Group: offsetTestGroup, Resource: offsetTestResource}},
		&resourceListBridge{server: srv},
		nil,
		func(raw string) (*resourcepb.ResourceKey, error) {
			k, err := generic.ParseKey(raw)
			if err != nil {
				return nil, err
			}
			return &resourcepb.ResourceKey{Namespace: k.Namespace, Group: k.Group, Resource: k.Resource, Name: k.Name}, nil
		},
		func() runtime.Object { return &unstructured.Unstructured{} },
		func() runtime.Object { return &unstructured.UnstructuredList{} },
		nil, nil, nil, nil,
		apistore.StorageOptions{},
	)
	require.NoError(t, err)

	return &offsetHarness{backend: backend, server: srv, store: store, queries: rec}
}

func listerContext() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:     claims.TypeUser,
		UserID:   1,
		UserUID:  "viewer",
		OrgRole:  identity.RoleViewer,
		Login:    "viewer",
		Namespace: offsetTestNamespace,
	})
}

func listReq(limit int64, token string) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		Limit:         limit,
		NextPageToken: token,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: offsetTestNamespace,
				Group:     offsetTestGroup,
				Resource:  offsetTestResource,
			},
		},
	}
}

func (h *offsetHarness) requireRejectedWithoutOffset(t *testing.T, rsp *resourcepb.ListResponse, err error, forbidden int64) {
	t.Helper()
	require.Truef(t, err != nil || (rsp != nil && rsp.Error != nil), "continue token must be rejected, err=%v rsp=%v", err, rsp.GetError())
	h.requireNoHistoryOffset(t, forbidden)
}

func (h *offsetHarness) requireNoHistoryOffset(t *testing.T, forbidden int64) {
	t.Helper()
	for _, q := range h.queries.historyLists() {
		limit, _, hasLimit := q.limitOffset()
		require.Truef(t, hasLimit, "history list ran without LIMIT: %s", q.query)
		require.LessOrEqualf(t, limit, offsetTestPageSize+1, "history list limit %d exceeds the page", limit)
		require.Falsef(t, q.contains(forbidden), "history list used attacker-controlled value %d\nquery: %s\nargs: %#v", forbidden, q.query, q.args)
		require.NotContains(t, q.query, strconv.FormatInt(forbidden, 10))
	}
}

func (h *offsetHarness) requireHistoryPage(t *testing.T, page int64) {
	t.Helper()
	qs := h.queries.historyLists()
	require.NotEmpty(t, qs, "history list did not run")
	q := qs[len(qs)-1]
	limit, offset, hasLimit := q.limitOffset()
	require.Truef(t, hasLimit, "history list omitted LIMIT: %s", q.query)
	require.Greater(t, limit, int64(0))
	require.LessOrEqualf(t, limit, page+1, "history list limit %d is not the page size", limit)
	require.GreaterOrEqual(t, offset, int64(0))
	require.NotEqual(t, int64(math.MaxInt64), limit)
	require.NotEqual(t, int64(math.MaxInt64), offset)
	require.GreaterOrEqualf(t, q.inUse, 1, "history list must hold a pooled connection while it runs")
}

type staticDBProvider struct{ db db.DB }

func (p staticDBProvider) Init(context.Context) (db.DB, error) { return p.db, nil }

type executedQuery struct {
	query string
	args  []any
	inUse int
}

func (q executedQuery) contains(want int64) bool {
	for _, arg := range q.args {
		if n, ok := asInt64(arg); ok && n == want {
			return true
		}
	}
	return false
}

func (q executedQuery) limitOffset() (limit, offset int64, hasLimit bool) {
	if !strings.Contains(q.query, "LIMIT") {
		return 0, 0, false
	}
	if strings.Contains(q.query, "OFFSET") {
		if len(q.args) < 2 {
			return 0, 0, false
		}
		limit, lok := asInt64(q.args[len(q.args)-2])
		offset, ook := asInt64(q.args[len(q.args)-1])
		return limit, offset, lok && ook
	}
	if len(q.args) < 1 {
		return 0, 0, false
	}
	limit, lok := asInt64(q.args[len(q.args)-1])
	return limit, 0, lok
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	default:
		return 0, false
	}
}

type recordingDB struct {
	db.DB
	mu      sync.Mutex
	queries []executedQuery
}

func (r *recordingDB) BeginTx(ctx context.Context, opts *sql.TxOptions) (db.Tx, error) {
	tx, err := r.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &recordingTx{Tx: tx, db: r}, nil
}

func (r *recordingDB) WithTx(ctx context.Context, opts *sql.TxOptions, fn db.TxFunc) error {
	return db.NewWithTxFunc(r.BeginTx).WithTx(ctx, opts, fn)
}

func (r *recordingDB) reset() {
	r.mu.Lock()
	r.queries = nil
	r.mu.Unlock()
}

func (r *recordingDB) record(query string, args []any) {
	copied := make([]any, len(args))
	copy(copied, args)
	r.mu.Lock()
	r.queries = append(r.queries, executedQuery{query: query, args: copied, inUse: r.DB.Stats().InUse})
	r.mu.Unlock()
}

func (r *recordingDB) historyLists() []executedQuery {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []executedQuery
	for _, q := range r.queries {
		if strings.Contains(q.query, "resource_history") && strings.Contains(q.query, "max(") {
			out = append(out, q)
		}
	}
	return out
}

type recordingTx struct {
	db.Tx
	db *recordingDB
}

func (t *recordingTx) QueryContext(ctx context.Context, query string, args ...any) (db.Rows, error) {
	t.db.record(query, args)
	return t.Tx.QueryContext(ctx, query, args...)
}

func (t *recordingTx) ExecContext(ctx context.Context, query string, args ...any) (db.Result, error) {
	t.db.record(query, args)
	return t.Tx.ExecContext(ctx, query, args...)
}

// resourceListBridge forwards apistore list calls to the in-process resource server.
// The embedded clients are never called; GetList only uses List.
type resourceListBridge struct {
	resourcepb.ResourceStoreClient
	resourcepb.ResourceStatsClient
	resourcepb.ResourceIndexClient
	resourcepb.ManagedObjectIndexClient
	resourcepb.BulkStoreClient
	resourcepb.BlobStoreClient
	resourcepb.DiagnosticsClient
	resourcepb.QuotasClient
	server resource.ResourceServer
}

func (b *resourceListBridge) List(ctx context.Context, in *resourcepb.ListRequest, _ ...grpc.CallOption) (*resourcepb.ListResponse, error) {
	return b.server.List(ctx, in)
}

var _ resource.ResourceClient = (*resourceListBridge)(nil)
