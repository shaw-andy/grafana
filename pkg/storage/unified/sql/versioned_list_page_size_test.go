package sql

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/storage/unified/sql/rvmanager"

	_ "github.com/grafana/grafana/pkg/util/sqlite"
)

// versionedListMaxContinuePages is the largest continue-token offset, measured
// in pages, that a versioned list may ask the database to skip. One past this
// is rejected before the history query runs.
const versionedListMaxContinuePages = 10

const versionedListBodySize = 4096

func TestVersionedListHonorsPageSize(t *testing.T) {
	t.Parallel()

	const (
		namespace    = "default"
		group        = "dashboard.grafana.app"
		resourceName = "dashboards"
		objects      = 12
		pageSize     = int64(2)
	)
	// Microseconds, the native resource-version unit. Large enough that the
	// snowflake form of the same instant stays positive.
	listRV := int64(1_767_000_000_000_000)
	// A list response hands this form back to the client. Sending it on the
	// next list is the request in the report.
	snowflakeRV := rvmanager.SnowflakeFromRV(listRV)
	require.Greater(t, snowflakeRV, int64(0))
	require.True(t, resource.IsSnowflake(snowflakeRV))

	viewer := signedInViewer()

	cases := []struct {
		name      string
		requestRV int64
		keysOnly  bool
	}{
		{name: "resource version from a previous list", requestRV: listRV},
		{name: "snowflake resource version from a previous list", requestRV: snowflakeRV},
		{name: "keys-only list at a resource version", requestRV: listRV, keysOnly: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, queries := newVersionedListBackend(t)
			seedVersionedHistory(t, b.db, namespace, group, resourceName, objects, listRV)

			req := versionedListRequest(namespace, group, resourceName, tc.requestRV, pageSize, "", tc.keysOnly)
			n, total := readList(t, b.backend, req)

			limit, offset, ok := historyListLimit(queries.snapshot())
			require.True(t, ok, "history list query omitted LIMIT: %s", queries.historySQL())
			require.Equal(t, pageSize+1, limit)
			require.Equal(t, int64(0), offset)
			require.LessOrEqual(t, n, int(pageSize+1))
			require.Greater(t, n, 0)
			if !tc.keysOnly {
				require.LessOrEqual(t, total, int(pageSize+1)*versionedListBodySize)
				require.Greater(t, total, versionedListBodySize)
			}
		})
	}

	t.Run("continue token still caps the page", func(t *testing.T) {
		t.Parallel()
		b, queries := newVersionedListBackend(t)
		seedVersionedHistory(t, b.db, namespace, group, resourceName, objects, listRV)

		offset := pageSize * 2
		token := (&ContinueToken{StartOffset: offset, ResourceVersion: listRV}).String()
		req := versionedListRequest(namespace, group, resourceName, listRV, pageSize, token, false)
		n, total := readList(t, b.backend, req)

		limit, gotOffset, ok := historyListLimit(queries.snapshot())
		require.True(t, ok, "history list query omitted LIMIT: %s", queries.historySQL())
		require.Equal(t, pageSize+1, limit)
		require.Equal(t, offset, gotOffset)
		require.LessOrEqual(t, n, int(pageSize+1))
		require.Greater(t, n, 0)
		require.LessOrEqual(t, total, int(pageSize+1)*versionedListBodySize)
	})

	t.Run("continue token past a small multiple of the page is rejected before the query", func(t *testing.T) {
		t.Parallel()
		b, queries := newVersionedListBackend(t)
		seedVersionedHistory(t, b.db, namespace, group, resourceName, objects, listRV)

		token := (&ContinueToken{
			StartOffset:     pageSize*versionedListMaxContinuePages + 1,
			ResourceVersion: listRV,
		}).String()
		req := versionedListRequest(namespace, group, resourceName, listRV, pageSize, token, false)
		_, err := b.ListIterator(context.Background(), req, func(iter resource.ListIterator) error {
			for iter.Next() {
			}
			return iter.Error()
		})
		require.Error(t, err)
		require.Empty(t, queries.historySQL(), "history query ran before the continue token was rejected")
	})

	t.Run("offset at the page multiple is still a capped query", func(t *testing.T) {
		t.Parallel()
		b, queries := newVersionedListBackend(t)
		seedVersionedHistory(t, b.db, namespace, group, resourceName, objects, listRV)

		offset := pageSize * versionedListMaxContinuePages
		token := (&ContinueToken{StartOffset: offset, ResourceVersion: listRV}).String()
		req := versionedListRequest(namespace, group, resourceName, listRV, pageSize, token, false)
		_, err := b.ListIterator(context.Background(), req, func(iter resource.ListIterator) error {
			for iter.Next() {
			}
			return iter.Error()
		})
		require.NoError(t, err)
		limit, gotOffset, ok := historyListLimit(queries.snapshot())
		require.True(t, ok, "history list query omitted LIMIT: %s", queries.historySQL())
		require.Equal(t, pageSize+1, limit)
		require.Equal(t, offset, gotOffset)
	})

	t.Run("signed-in list keeps one page while the history query is capped", func(t *testing.T) {
		t.Parallel()
		b, queries := newVersionedListBackend(t)
		seedVersionedHistory(t, b.db, namespace, group, resourceName, objects, listRV)

		srv, err := resource.NewUninitializedResourceServer(resource.ResourceServerOptions{Backend: b})
		require.NoError(t, err)
		t.Cleanup(func() {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_ = srv.Stop(ctx)
		})

		rsp, err := srv.List(viewer, versionedListRequest(namespace, group, resourceName, listRV, pageSize, "", false))
		require.NoError(t, err)
		require.Nil(t, rsp.GetError())
		require.Len(t, rsp.GetItems(), int(pageSize))
		for _, item := range rsp.GetItems() {
			require.Len(t, item.GetValue(), versionedListBodySize)
		}

		limit, offset, ok := historyListLimit(queries.snapshot())
		require.True(t, ok, "history list query omitted LIMIT: %s", queries.historySQL())
		require.Equal(t, pageSize+1, limit)
		require.Equal(t, int64(0), offset)
	})

	t.Run("omitted page size still caps the history query at the server default", func(t *testing.T) {
		t.Parallel()
		b, queries := newVersionedListBackend(t)
		seedVersionedHistory(t, b.db, namespace, group, resourceName, objects, listRV)

		srv, err := resource.NewUninitializedResourceServer(resource.ResourceServerOptions{Backend: b})
		require.NoError(t, err)
		t.Cleanup(func() {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_ = srv.Stop(ctx)
		})

		req := versionedListRequest(namespace, group, resourceName, listRV, 0, "", false)
		rsp, err := srv.List(viewer, req)
		require.NoError(t, err)
		require.Nil(t, rsp.GetError())
		require.Len(t, rsp.GetItems(), objects)

		limit, offset, ok := historyListLimit(queries.snapshot())
		require.True(t, ok, "history list query omitted LIMIT: %s", queries.historySQL())
		require.Equal(t, int64(501), limit) // server default page of 500, plus one
		require.Equal(t, int64(0), offset)
	})
}

func signedInViewer() context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		Login:     "viewer",
		UserID:    7,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
	})
}

func versionedListRequest(namespace, group, resourceName string, rv, limit int64, token string, keysOnly bool) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		ResourceVersion: rv,
		Limit:           limit,
		NextPageToken:   token,
		KeysOnly:        keysOnly,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: namespace,
				Group:     group,
				Resource:  resourceName,
			},
		},
	}
}

func readList(t *testing.T, b *backend, req *resourcepb.ListRequest) (int, int) {
	t.Helper()
	n := 0
	total := 0
	_, err := b.ListIterator(context.Background(), req, func(iter resource.ListIterator) error {
		for iter.Next() {
			n++
			total += len(iter.Value())
		}
		return iter.Error()
	})
	require.NoError(t, err)
	return n, total
}

type versionedListBackend struct {
	*backend
	db db.DB
}

func newVersionedListBackend(t *testing.T) (*versionedListBackend, *queryLog) {
	t.Helper()
	// One connection keeps this private in-memory database alive for the test.
	sqlDB, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	_, err = sqlDB.Exec(`
		CREATE TABLE resource_history (
			guid TEXT PRIMARY KEY,
			resource_version INTEGER,
			namespace TEXT,
			"group" TEXT,
			resource TEXT,
			name TEXT,
			folder TEXT,
			value TEXT,
			action INTEGER
		)`)
	require.NoError(t, err)

	raw := dbimpl.NewDB(sqlDB, "sqlite3")
	log := &queryLog{}
	rec := &recordingDB{DB: raw, log: log}
	b, err := NewBackend(BackendOptions{
		DBProvider:             staticDBProvider{db: rec},
		DisableStorageServices: true,
	})
	require.NoError(t, err)
	bb, ok := b.(*backend)
	require.True(t, ok)
	return &versionedListBackend{backend: bb, db: raw}, log
}

func seedVersionedHistory(t *testing.T, store db.DB, namespace, group, resourceName string, objects int, latestRV int64) {
	t.Helper()
	ctx := context.Background()
	body := strings.Repeat("x", versionedListBodySize)
	err := store.WithTx(ctx, nil, func(ctx context.Context, tx db.Tx) error {
		for i := 0; i < objects; i++ {
			name := fmt.Sprintf("dash-%02d", i)
			for _, rev := range []struct {
				rv     int64
				value  string
				action int
			}{
				{rv: latestRV - 2, value: "old", action: 1},
				{rv: latestRV - 1, value: "older", action: 2},
				{rv: latestRV, value: body, action: 2},
			} {
				guid := fmt.Sprintf("%s-%d", name, rev.rv)
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO resource_history (
						guid, resource_version, namespace, "group", resource, name, folder, value, action
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					guid, rev.rv, namespace, group, resourceName, name, "folder", rev.value, rev.action,
				); err != nil {
					return err
				}
			}
		}
		return nil
	})
	require.NoError(t, err)
}

type staticDBProvider struct {
	db db.DB
}

func (p staticDBProvider) Init(context.Context) (db.DB, error) {
	return p.db, nil
}

type capturedQuery struct {
	sql  string
	args []any
}

type queryLog struct {
	mu      sync.Mutex
	queries []capturedQuery
}

func (q *queryLog) add(query string, args []any) {
	q.mu.Lock()
	defer q.mu.Unlock()
	copied := make([]any, len(args))
	copy(copied, args)
	q.queries = append(q.queries, capturedQuery{sql: query, args: copied})
}

func (q *queryLog) snapshot() []capturedQuery {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]capturedQuery, len(q.queries))
	copy(out, q.queries)
	return out
}

func (q *queryLog) historySQL() string {
	for _, query := range q.snapshot() {
		if isHistoryListSQL(query.sql) {
			return query.sql
		}
	}
	return ""
}

type recordingDB struct {
	db.DB
	log *queryLog
}

func (r *recordingDB) BeginTx(ctx context.Context, opts *sql.TxOptions) (db.Tx, error) {
	tx, err := r.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &recordingTx{Tx: tx, log: r.log}, nil
}

func (r *recordingDB) WithTx(ctx context.Context, opts *sql.TxOptions, fn db.TxFunc) error {
	return db.NewWithTxFunc(r.BeginTx).WithTx(ctx, opts, fn)
}

type recordingTx struct {
	db.Tx
	log *queryLog
}

func (t *recordingTx) QueryContext(ctx context.Context, query string, args ...any) (db.Rows, error) {
	t.log.add(query, args)
	return t.Tx.QueryContext(ctx, query, args...)
}

func isHistoryListSQL(query string) bool {
	return strings.Contains(query, "resource_history") && strings.Contains(strings.ToLower(query), "max(")
}

func historyListLimit(queries []capturedQuery) (limit, offset int64, ok bool) {
	for _, query := range queries {
		if !isHistoryListSQL(query.sql) {
			continue
		}
		upper := strings.ToUpper(query.sql)
		idx := strings.LastIndex(upper, "LIMIT")
		if idx < 0 {
			return 0, 0, false
		}
		placeholders := strings.Count(query.sql[:idx], "?")
		if placeholders+1 >= len(query.args) {
			return 0, 0, false
		}
		limit, okLimit := asInt64(query.args[placeholders])
		offset, okOffset := asInt64(query.args[placeholders+1])
		if !okLimit || !okOffset {
			return 0, 0, false
		}
		return limit, offset, true
	}
	return 0, 0, false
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
