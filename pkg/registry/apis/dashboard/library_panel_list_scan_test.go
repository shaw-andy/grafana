package dashboard

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/registry/apis/dashboard/legacy"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/libraryelements"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/session"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

const unauthorizedModelMarker = "unauthorized-library-panel-model"

// TestLibraryPanelListDoesNotReadModelsTheCallerCannotRead is the spec for the
// library panel list denial-of-service. A caller who can read one older panel
// asks for a single page. Panels they cannot read are stored with large models
// and are ordered ahead of the readable panel. One list must not read those
// models. Adding more unreadable panels must not increase the model bytes that
// list reads by the size of the new models.
//
// The test fails while the list clears the SQL limit and decodes every model
// before the permission check. It passes when a list stops reading those models:
// a bounded scan, a permission check on columns other than the model, or a
// refusal before the query all satisfy it.
func TestLibraryPanelListDoesNotReadModelsTheCallerCannotRead(t *testing.T) {
	store := db.NewTestStore(t)
	ctx := context.Background()

	const modelPad = 64 * 1024
	readableUID := "readable-panel"
	require.NoError(t, insertLibraryPanel(ctx, store, libraryPanelRow{
		uid: readableUID, name: "Readable", model: libraryPanelModel("readable", 32),
	}))
	// Higher ids are visited first (ORDER BY id DESC). The caller cannot read them.
	deniedModel := libraryPanelModel(unauthorizedModelMarker, modelPad)
	require.NoError(t, insertLibraryPanel(ctx, store, libraryPanelRow{
		uid: "denied-a", name: "Denied A", model: deniedModel,
	}))
	require.NoError(t, insertLibraryPanel(ctx, store, libraryPanelRow{
		uid: "denied-b", name: "Denied B", model: deniedModel,
	}))

	counter := &atomic.Int64{}
	lister := &LibraryPanelStore{Access: newCountingLibraryAccess(t, store, counter)}
	user := libraryPanelReader(readableUID)

	smallRead, smallObj, smallErr := listLibraryPanels(t, lister, user, counter)
	require.NoError(t, smallErr)
	assertListHidesUnauthorizedModels(t, smallObj)

	extraModelBytes := 0
	for i := 0; i < 6; i++ {
		model := libraryPanelModel(unauthorizedModelMarker, modelPad)
		extraModelBytes += len(model)
		suffix := string(rune('a' + i))
		require.NoError(t, insertLibraryPanel(ctx, store, libraryPanelRow{
			uid: "denied-extra-" + suffix, name: "Denied extra " + suffix, model: model,
		}))
	}

	visible, storedModelBytes := countStoredModels(t, store)
	require.Equal(t, 9, visible)
	require.Greater(t, storedModelBytes, extraModelBytes)

	// Get selects one uid, so it must not pull the other models even though list does.
	counter.Store(0)
	getCtx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), user), "default")
	got, getErr := lister.Get(getCtx, readableUID, &metav1.GetOptions{})
	require.NoError(t, getErr)
	_, isPanel := got.(*dashv0.LibraryPanel)
	require.True(t, isPanel, "get returned %T", got)
	require.Less(t, int(counter.Load()), modelPad, "get of one library panel read other panels' models")

	largeRead, largeObj, largeErr := listLibraryPanels(t, lister, user, counter)
	if largeErr == nil {
		assertListHidesUnauthorizedModels(t, largeObj)
	}

	// Metadata for the extra rows is far smaller than their models. A list that
	// only touches permission columns stays under this budget. A list that loads
	// each model does not.
	require.Less(t, largeRead-smallRead, extraModelBytes,
		"one library panel list read the full models of panels the caller cannot read (small=%d large=%d extraModelBytes=%d)",
		smallRead, largeRead, extraModelBytes)
	require.NoError(t, largeErr)
}

func listLibraryPanels(t *testing.T, lister *LibraryPanelStore, user identity.Requester, counter *atomic.Int64) (int, any, error) {
	t.Helper()
	counter.Store(0)
	ctx := k8srequest.WithNamespace(identity.WithRequester(context.Background(), user), "default")
	obj, err := lister.List(ctx, &internalversion.ListOptions{Limit: 1})
	return int(counter.Load()), obj, err
}

func assertListHidesUnauthorizedModels(t *testing.T, obj any) {
	t.Helper()
	list, ok := obj.(*dashv0.LibraryPanelList)
	require.True(t, ok, "list storage returned %T", obj)
	raw, err := json.Marshal(list)
	require.NoError(t, err)
	require.NotContains(t, string(raw), unauthorizedModelMarker)
}

type libraryPanelRow struct {
	uid   string
	name  string
	model []byte
}

func insertLibraryPanel(ctx context.Context, store db.DB, row libraryPanelRow) error {
	now := time.Now().UTC().Truncate(time.Second)
	return store.WithDbSession(ctx, func(sess *db.Session) error {
		_, err := sess.Exec(
			`INSERT INTO library_element (org_id, folder_id, folder_uid, uid, name, kind, type, description, model, created, created_by, updated, updated_by, version)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			int64(1), int64(0), nil, row.uid, row.name, int64(1), "text", "desc",
			string(row.model), now, int64(-1), now, int64(-1), int64(1),
		)
		return err
	})
}

func libraryPanelModel(marker string, pad int) []byte {
	raw, err := json.Marshal(map[string]any{
		"type":        "text",
		"title":       marker,
		"description": "desc",
		"options":     map[string]any{"marker": marker, "pad": strings.Repeat("m", pad)},
		"fieldConfig": map[string]any{},
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func libraryPanelReader(readableUID string) identity.Requester {
	scope := libraryelements.ScopeLibraryPanelsProvider.GetResourceScopeUID(readableUID)
	return &identity.StaticRequester{
		Type:      "user",
		UserID:    7,
		UserUID:   "reader",
		OrgID:     1,
		Namespace: "default",
		Permissions: map[int64]map[string][]string{
			1: {libraryelements.ActionLibraryPanelsRead: {scope}},
		},
	}
}

func countStoredModels(t *testing.T, store *sqlstore.SQLStore) (int, int) {
	t.Helper()
	row := store.GetEngine().DB().QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(LENGTH(model)), 0) FROM library_element WHERE org_id = ?`,
		int64(1),
	)
	var n, total int
	require.NoError(t, row.Scan(&n, &total))
	return n, total
}

type countingDB struct {
	db.DB
	sess *session.SessionDB
}

func (c countingDB) GetSqlxSession() *session.SessionDB { return c.sess }

func newCountingLibraryAccess(t *testing.T, store *sqlstore.SQLStore, counter *atomic.Int64) legacy.DashboardAccessor {
	t.Helper()
	raw, err := openCountingSQLite(store.GetEngine().DataSourceName(), counter)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })

	wrapped := countingDB{
		DB:   store,
		sess: session.GetSession(sqlx.NewDb(raw, "sqlite3")),
	}
	return legacy.NewDashboardSQLAccess(
		legacysql.NewDatabaseProvider(wrapped),
		func(int64) string { return "default" },
		nil,
		acimpl.ProvideAccessControlTest(),
	)
}

func openCountingSQLite(dsn string, counter *atomic.Int64) (*sql.DB, error) {
	probe, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	base := probe.Driver()
	if err := probe.Close(); err != nil {
		return nil, err
	}
	return sql.OpenDB(&countingConnector{base: base, dsn: dsn, counter: counter}), nil
}

type countingConnector struct {
	base    driver.Driver
	dsn     string
	counter *atomic.Int64
}

func (c *countingConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.base.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, counter: c.counter}, nil
}

func (c *countingConnector) Driver() driver.Driver { return c.base }

type countingConn struct {
	driver.Conn
	counter *atomic.Int64
}

func (c *countingConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &countingStmt{Stmt: stmt, counter: c.counter}, nil
}

func (c *countingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if prep, ok := c.Conn.(driver.ConnPrepareContext); ok {
		stmt, err := prep.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &countingStmt{Stmt: stmt, counter: c.counter}, nil
	}
	return c.Prepare(query)
}

type countingStmt struct {
	driver.Stmt
	counter *atomic.Int64
}

func (s *countingStmt) Query(args []driver.Value) (driver.Rows, error) {
	rows, err := s.Stmt.Query(args)
	if err != nil {
		return nil, err
	}
	return &countingRows{Rows: rows, counter: s.counter}, nil
}

func (s *countingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if queryer, ok := s.Stmt.(driver.StmtQueryContext); ok {
		rows, err := queryer.QueryContext(ctx, args)
		if err != nil {
			return nil, err
		}
		return &countingRows{Rows: rows, counter: s.counter}, nil
	}
	values := make([]driver.Value, len(args))
	for i, arg := range args {
		values[i] = arg.Value
	}
	return s.Query(values)
}

type countingRows struct {
	driver.Rows
	counter *atomic.Int64
}

func (r *countingRows) Next(dest []driver.Value) error {
	if err := r.Rows.Next(dest); err != nil {
		return err
	}
	var n int64
	for _, v := range dest {
		switch value := v.(type) {
		case string:
			n += int64(len(value))
		case []byte:
			n += int64(len(value))
		}
	}
	r.counter.Add(n)
	return nil
}
