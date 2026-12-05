package sql

import (
	"context"
	gosql "database/sql"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/dskit/services"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	sqldb "github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// listPageSize is the page server.List uses when the caller does not set one.
// A latest-list statement may fetch one extra row so the handler can see that
// another page exists.
const listPageSize = 500

// TestLatestResourceListIsBounded fails while a signed-in list or watch can make
// the SQL backend select every stored object body for a collection. Each
// statement that returns those bodies must be limited to the requested page
// (or the server default page) plus one row.
func TestLatestResourceListIsBounded(t *testing.T) {
	env := newListLimitEnv(t)
	ctx := authlib.WithAuthInfo(context.Background(), env.user)

	const stored = 8
	const page = int64(2)
	// One extra row is how the handler learns that another page exists.
	const bound = int(page) + 1

	t.Run("latest list stops at the page", func(t *testing.T) {
		key := env.collection("latest")
		env.create(t, ctx, key, stored)
		env.rec.reset()

		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:   page,
			Options: &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(page))
		require.NotEmpty(t, rsp.NextPageToken, "a full page of a larger collection must expose another page")
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("omitted limit uses the default page", func(t *testing.T) {
		key := env.collection("default")
		env.create(t, ctx, key, stored)
		env.rec.reset()

		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Options: &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, stored)
		env.rec.assertBodyListsBounded(t, listPageSize+1)
	})

	t.Run("keys only list still bounds body reads", func(t *testing.T) {
		key := env.collection("keys")
		env.create(t, ctx, key, stored)
		env.rec.reset()

		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:    page,
			KeysOnly: true,
			Options:  &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(page))
		require.NotEmpty(t, rsp.NextPageToken)
		for _, item := range rsp.Items {
			require.Empty(t, item.Value)
			require.NotEmpty(t, item.Name)
		}
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("caller who cannot see the objects does not scan the collection", func(t *testing.T) {
		key := env.collection("denied")
		env.create(t, ctx, key, stored)
		env.access.allowGet.Store(false)
		t.Cleanup(func() { env.access.allowGet.Store(true) })
		env.rec.reset()

		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:   page,
			Options: &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Empty(t, rsp.Items)
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("continue token stays on a bounded query", func(t *testing.T) {
		key := env.collection("continue")
		env.create(t, ctx, key, stored)

		first, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:   page,
			Options: &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, first.Error)
		require.NotEmpty(t, first.NextPageToken)

		env.rec.reset()
		second, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:         page,
			NextPageToken: first.NextPageToken,
			Options:       &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, second.Error)
		require.NotEmpty(t, second.Items)
		require.LessOrEqual(t, len(second.Items), int(page))
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("list at an explicit resource version is bounded", func(t *testing.T) {
		key := env.collection("versioned")
		env.create(t, ctx, key, stored)
		listed, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:   1,
			Options: &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, listed.Error)
		require.Positive(t, listed.ResourceVersion)

		env.rec.reset()
		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:           page,
			ResourceVersion: listed.ResourceVersion,
			Options:         &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(page))
		require.NotEmpty(t, rsp.NextPageToken)
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("history list is bounded", func(t *testing.T) {
		key := env.collection("history")
		env.create(t, ctx, key, stored)
		env.rec.reset()

		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:   page,
			Source:  resourcepb.ListRequest_HISTORY,
			Options: &resourcepb.ListOptions{Key: key},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(page))
		require.NotEmpty(t, rsp.NextPageToken)
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("trash list is bounded", func(t *testing.T) {
		key := env.collection("trash")
		created := env.create(t, ctx, key, stored)
		for name, rv := range created {
			gone, err := env.srv.Delete(ctx, &resourcepb.DeleteRequest{
				Key: &resourcepb.ResourceKey{
					Namespace: key.Namespace,
					Group:     key.Group,
					Resource:  key.Resource,
					Name:      name,
				},
				ResourceVersion: rv,
			})
			require.NoError(t, err)
			require.Nil(t, gone.Error)
		}
		env.rec.reset()

		rsp, err := env.srv.List(ctx, &resourcepb.ListRequest{
			Limit:   page,
			Source:  resourcepb.ListRequest_TRASH,
			Options: &resourcepb.ListOptions{Key: proto.Clone(key).(*resourcepb.ResourceKey)},
		})
		require.NoError(t, err)
		require.Nil(t, rsp.Error)
		require.Len(t, rsp.Items, int(page))
		require.NotEmpty(t, rsp.NextPageToken)
		env.rec.assertBodyListsBounded(t, bound)
	})

	t.Run("watch initial events does not read the collection in one statement", func(t *testing.T) {
		key := env.collection("watch")
		env.create(t, ctx, key, stored)
		env.rec.reset()

		watchCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stream := newListLimitWatch(watchCtx, stored)
		done := make(chan error, 1)
		go func() {
			done <- env.srv.Watch(&resourcepb.WatchRequest{
				Since:             0,
				SendInitialEvents: true,
				Options:           &resourcepb.ListOptions{Key: key},
			}, stream)
		}()

		select {
		case <-stream.enough:
		case err := <-done:
			t.Fatalf("watch ended before initial events: %v", err)
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for initial watch events")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("watch did not return after cancel")
		}

		added := stream.added()
		require.Len(t, added, stored, "initial events must still deliver every stored object")
		for _, event := range added {
			require.GreaterOrEqual(t, len(event.GetResource().GetValue()), listLimitBodyPad,
				"initial events must carry the stored document, not only its key")
		}
		env.rec.assertBodyListsBounded(t, listPageSize+1)
	})

	t.Run("watch without initial events does not issue an unbounded probe", func(t *testing.T) {
		key := env.collection("probe")
		env.create(t, ctx, key, stored)
		env.rec.reset()

		watchCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stream := newListLimitWatch(watchCtx, 0)
		done := make(chan error, 1)
		go func() {
			done <- env.srv.Watch(&resourcepb.WatchRequest{
				Since:             0,
				SendInitialEvents: false,
				Options:           &resourcepb.ListOptions{Key: key},
			}, stream)
		}()

		require.Eventually(t, func() bool {
			return len(env.rec.bodyLists()) > 0
		}, 15*time.Second, 10*time.Millisecond)
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("watch did not return after cancel")
		}
		// The probe asks for a single row. The statement may include one extra.
		env.rec.assertBodyListsBounded(t, 2)
	})
}

const listLimitBodyPad = 2048

// resourceAPI is the handler surface these tests call. The concrete server type
// is unexported, so the tests hold it as this interface.
type resourceAPI interface {
	List(context.Context, *resourcepb.ListRequest) (*resourcepb.ListResponse, error)
	Watch(*resourcepb.WatchRequest, resourcepb.ResourceStore_WatchServer) error
	Create(context.Context, *resourcepb.CreateRequest) (*resourcepb.CreateResponse, error)
	Delete(context.Context, *resourcepb.DeleteRequest) (*resourcepb.DeleteResponse, error)
	Stop(context.Context) error
}

type listLimitEnv struct {
	srv    resourceAPI
	rec    *sqlRecorder
	access *toggleAccess
	user   *identity.StaticRequester
	next   int
}

func newListLimitEnv(t *testing.T) *listLimitEnv {
	t.Helper()
	ctx := testutil.NewTestContext(t, time.Now().Add(2*time.Minute))
	store := db.NewTestStore(t)
	eDB, err := dbimpl.ProvideResourceDB(store, setting.NewCfg(), nil)
	require.NoError(t, err)

	storage, err := NewBackend(BackendOptions{
		DBProvider:    eDB,
		IsHA:          false,
		DisablePruner: true,
	})
	require.NoError(t, err)
	svc, ok := storage.(services.Service)
	require.True(t, ok)
	require.NoError(t, services.StartAndAwaitRunning(ctx, svc))
	t.Cleanup(func() {
		svc.StopAsync()
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.AwaitTerminated(stopCtx)
	})

	sqlBackend, ok := storage.(*backend)
	require.True(t, ok)
	rec := &sqlRecorder{}
	sqlBackend.db = &recordingDB{DB: sqlBackend.db, rec: rec}

	access := &toggleAccess{}
	access.allowGet.Store(true)
	user := &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
	}
	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend:      storage,
		AccessClient: access,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Stop(stopCtx)
	})

	return &listLimitEnv{srv: srv, rec: rec, access: access, user: user}
}

func (e *listLimitEnv) collection(name string) *resourcepb.ResourceKey {
	e.next++
	return &resourcepb.ResourceKey{
		Namespace: "default",
		Group:     fmt.Sprintf("%s.listlimit.grafana.app", name),
		Resource:  "playlists",
	}
}

func (e *listLimitEnv) create(t *testing.T, ctx context.Context, key *resourcepb.ResourceKey, n int) map[string]int64 {
	t.Helper()
	created := make(map[string]int64, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("item-%02d", i)
		itemKey := &resourcepb.ResourceKey{
			Namespace: key.Namespace,
			Group:     key.Group,
			Resource:  key.Resource,
			Name:      name,
		}
		rsp, err := e.srv.Create(ctx, &resourcepb.CreateRequest{
			Key:   itemKey,
			Value: listLimitObject(name, key.Namespace, key.Group),
		})
		require.NoError(t, err)
		require.Nilf(t, rsp.Error, "create %s: %v", name, rsp.Error)
		require.Positive(t, rsp.ResourceVersion)
		created[name] = rsp.ResourceVersion
	}
	return created
}

func listLimitObject(name, namespace, group string) []byte {
	pad := strings.Repeat("x", listLimitBodyPad)
	return []byte(fmt.Sprintf(`{
		"apiVersion": %q,
		"kind": "Playlist",
		"metadata": {"name": %q, "namespace": %q, "uid": %q},
		"spec": {"title": "t", "interval": "5m", "items": [], "pad": %q}
	}`, group+"/v0alpha1", name, namespace, "uid-"+name, pad))
}

// toggleAccess allows writes, and allows or denies get, so a list can be
// exercised for a caller who is signed in but may not see the objects.
type toggleAccess struct {
	allowGet atomicBool
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) Store(v bool) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

func (b *atomicBool) Load() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}

func (c *toggleAccess) allow(verb string) bool {
	if verb == "get" {
		return c.allowGet.Load()
	}
	return true
}

func (c *toggleAccess) Check(_ context.Context, _ authlib.AuthInfo, req authlib.CheckRequest, _ string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: c.allow(req.Verb)}, nil
}

func (c *toggleAccess) Compile(_ context.Context, _ authlib.AuthInfo, _ authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	allow := c.allowGet.Load()
	return func(string, string) bool { return allow }, authlib.NoopZookie{}, nil
}

func (c *toggleAccess) BatchCheck(_ context.Context, _ authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	results := make(map[string]authlib.BatchCheckResult, len(req.Checks))
	for _, item := range req.Checks {
		results[item.CorrelationID] = authlib.BatchCheckResult{Allowed: c.allow(item.Verb)}
	}
	return authlib.BatchCheckResponse{Results: results}, nil
}

type sqlRecorder struct {
	mu      sync.Mutex
	queries []*capturedQuery
}

type capturedQuery struct {
	sql        string
	args       []any
	rows       int
	valueBytes int
}

func (r *sqlRecorder) reset() {
	r.mu.Lock()
	r.queries = nil
	r.mu.Unlock()
}

func (r *sqlRecorder) add(q *capturedQuery) {
	r.mu.Lock()
	r.queries = append(r.queries, q)
	r.mu.Unlock()
}

func (r *sqlRecorder) bodyLists() []*capturedQuery {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*capturedQuery
	for _, q := range r.queries {
		if isBodyListQuery(q.sql) {
			out = append(out, q)
		}
	}
	return out
}

func (r *sqlRecorder) assertBodyListsBounded(t *testing.T, maxRows int) {
	t.Helper()
	queries := r.bodyLists()
	require.NotEmpty(t, queries, "expected the list statement to run")
	for _, q := range queries {
		limit, ok := sqlRowLimit(q.sql, q.args)
		require.Truef(t, ok, "list statement has no row limit:\n%s", q.sql)
		require.LessOrEqualf(t, limit, int64(maxRows), "LIMIT %d is above the page bound %d\n%s", limit, maxRows, q.sql)
		require.LessOrEqualf(t, q.rows, maxRows, "list statement stepped %d rows; bound is %d\n%s", q.rows, maxRows, q.sql)
		if q.rows > 0 {
			require.GreaterOrEqualf(t, q.valueBytes, q.rows*listLimitBodyPad/2,
				"stepped rows must include stored document bodies, not only keys")
		}
	}
}

func isBodyListQuery(query string) bool {
	lower := strings.ToLower(query)
	if !strings.Contains(lower, "folder") || !strings.Contains(lower, "value") || !strings.Contains(lower, "order by") {
		return false
	}
	return strings.Contains(lower, "resource")
}

func sqlRowLimit(query string, args []any) (int64, bool) {
	upper := strings.ToUpper(query)
	idx := strings.LastIndex(upper, "LIMIT")
	if idx < 0 {
		return 0, false
	}
	rest := strings.TrimSpace(query[idx+len("LIMIT"):])
	if rest == "" {
		return 0, false
	}
	token := strings.TrimRight(strings.Fields(rest)[0], ";,")
	if token == "?" {
		n := strings.Count(query[:idx], "?")
		if n >= len(args) {
			return 0, false
		}
		return argInt(args[n])
	}
	if strings.HasPrefix(token, "$") {
		n, err := strconv.Atoi(token[1:])
		if err != nil || n < 1 || n > len(args) {
			return 0, false
		}
		return argInt(args[n-1])
	}
	n, err := strconv.ParseInt(token, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func argInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	default:
		return 0, false
	}
}

type recordingDB struct {
	sqldb.DB
	rec *sqlRecorder
}

func (r *recordingDB) WithTx(ctx context.Context, opts *gosql.TxOptions, fn sqldb.TxFunc) error {
	return r.DB.WithTx(ctx, opts, func(ctx context.Context, tx sqldb.Tx) error {
		return fn(ctx, &recordingTx{Tx: tx, rec: r.rec})
	})
}

func (r *recordingDB) BeginTx(ctx context.Context, opts *gosql.TxOptions) (sqldb.Tx, error) {
	tx, err := r.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &recordingTx{Tx: tx, rec: r.rec}, nil
}

func (r *recordingDB) QueryContext(ctx context.Context, query string, args ...any) (sqldb.Rows, error) {
	rows, err := r.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return wrapRecordedRows(r.rec, query, args, rows), nil
}

type recordingTx struct {
	sqldb.Tx
	rec *sqlRecorder
}

func (t *recordingTx) QueryContext(ctx context.Context, query string, args ...any) (sqldb.Rows, error) {
	rows, err := t.Tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return wrapRecordedRows(t.rec, query, args, rows), nil
}

func wrapRecordedRows(rec *sqlRecorder, query string, args []any, rows sqldb.Rows) sqldb.Rows {
	copied := make([]any, len(args))
	copy(copied, args)
	q := &capturedQuery{sql: query, args: copied}
	rec.add(q)
	return &recordingRows{Rows: rows, rec: rec, q: q}
}

type recordingRows struct {
	sqldb.Rows
	rec *sqlRecorder
	q   *capturedQuery
}

func (r *recordingRows) Next() bool {
	ok := r.Rows.Next()
	if ok {
		r.rec.mu.Lock()
		r.q.rows++
		r.rec.mu.Unlock()
	}
	return ok
}

func (r *recordingRows) Scan(dest ...any) error {
	if err := r.Rows.Scan(dest...); err != nil {
		return err
	}
	n := 0
	for _, d := range dest {
		switch v := d.(type) {
		case *[]byte:
			n += len(*v)
		}
	}
	if n > 0 {
		r.rec.mu.Lock()
		r.q.valueBytes += n
		r.rec.mu.Unlock()
	}
	return nil
}

type listLimitWatch struct {
	ctx    context.Context
	want   int
	enough chan struct{}

	mu     sync.Mutex
	events []*resourcepb.WatchEvent
	once   sync.Once
}

func newListLimitWatch(ctx context.Context, wantAdded int) *listLimitWatch {
	return &listLimitWatch{ctx: ctx, want: wantAdded, enough: make(chan struct{})}
}

func (w *listLimitWatch) added() []*resourcepb.WatchEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*resourcepb.WatchEvent
	for _, event := range w.events {
		if event.Type == resourcepb.WatchEvent_ADDED {
			out = append(out, event)
		}
	}
	return out
}

func (w *listLimitWatch) Send(event *resourcepb.WatchEvent) error {
	w.mu.Lock()
	w.events = append(w.events, event)
	added := 0
	for _, got := range w.events {
		if got.Type == resourcepb.WatchEvent_ADDED {
			added++
		}
	}
	w.mu.Unlock()
	if w.want > 0 && added >= w.want {
		w.once.Do(func() { close(w.enough) })
	}
	return nil
}

func (w *listLimitWatch) Context() context.Context     { return w.ctx }
func (w *listLimitWatch) SetHeader(metadata.MD) error  { return nil }
func (w *listLimitWatch) SendHeader(metadata.MD) error { return nil }
func (w *listLimitWatch) SetTrailer(metadata.MD)       {}
func (w *listLimitWatch) SendMsg(any) error            { return nil }
func (w *listLimitWatch) RecvMsg(any) error            { return nil }
