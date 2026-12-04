package resourcepermission

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	iamauthorizer "github.com/grafana/grafana/pkg/registry/apis/iam/authorizer"
	"github.com/grafana/grafana/pkg/registry/apis/iam/common"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/session"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// maxParentLookupsPerSearch is the most parent-folder fetches one search may
// make, however many permission rows the subject has. The dashboard and folder
// APIs must not be called once per row.
const maxParentLookupsPerSearch = 1

// TestIntegration_ResourcePermissionSearch_SubjectQueryIsCapped is the direct
// permission read behind GET .../resourcepermissions/search. One call must not
// return, or ask the database for, every permission of the subject.
func TestIntegration_ResourcePermissionSearch_SubjectQueryIsCapped(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store, backend, log := newSearchBackend(t)
	const extra = 25
	inserted := common.DefaultListLimit + extra
	seedSubject(t, store, subjectSeed{
		roleID:   41,
		roleUID:  "managed_builtins_admin_cap",
		roleName: "managed:builtins:admin:permissions",
		kind:     seedBuiltinRole,
		subject:  "Admin",
		rows:     inserted,
	})
	log.install(t, store)

	got, err := backend.ListDirectPermissionsForSubject(context.Background(), "default", "Admin")
	require.NoError(t, err)
	assertSubjectSelectCapped(t, log.snapshot(), "Admin", 1, 1)
	require.LessOrEqual(t, len(got), common.DefaultListLimit, "search loaded %d of %d Admin permissions in one call", len(got), inserted)
}

// TestIntegration_ResourcePermissionSearch_ViewerParentLookupIsBounded drives
// the search handler as a signed-in user who cannot view the subject's
// dashboards or folders. The three subject parameters share this path.
func TestIntegration_ResourcePermissionSearch_ViewerParentLookupIsBounded(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store, backend, log := newSearchBackend(t)
	const rows = 24
	subjects := []subjectSeed{
		{roleID: 51, roleUID: "managed_users_51", roleName: "managed:users:51:permissions", kind: seedUser, subject: "user-subject", userID: 51, rows: rows},
		{roleID: 52, roleUID: "managed_teams_52", roleName: "managed:teams:52:permissions", kind: seedTeam, subject: "team-subject", teamID: 52, rows: rows},
		{roleID: 53, roleUID: "managed_builtins_admin_53", roleName: "managed:builtins:admin:permissions", kind: seedBuiltinRole, subject: "Admin", rows: rows},
	}
	for _, subject := range subjects {
		subject.rows = rows
		seedSubject(t, store, subject)
		// One resource the caller is allowed to see, mixed into the same subject.
		insertPermission(t, store, subject.roleID, "dashboards:view", "dashboards:uid:visible-dash")
	}
	log.install(t, store)

	viewer := &identity.StaticRequester{
		Type:      types.TypeUser,
		UserID:    99,
		UserUID:   "viewer",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		Login:     "viewer",
		Name:      "viewer",
	}

	for _, subject := range subjects {
		t.Run(string(subject.kind)+"/"+subject.subject+"/none_visible", func(t *testing.T) {
			log.reset()
			parents := &countingParent{}
			access := &searchAccessClient{allowName: ""}
			handler := NewResourcePermissionsSearchHandler(backend, iamauthorizer.NewResourcePermissionsAuthorizer(access, parents))

			rr := doResourcePermissionSearch(t, handler, viewer, subject.query())
			require.Less(t, rr.Code, 500, "body: %s", rr.Body.String())
			require.LessOrEqual(t, len(parents.names()), maxParentLookupsPerSearch, "parent lookups %v", parents.names())
			for _, name := range parents.names() {
				require.Empty(t, name, "parent lookup for a resource the caller cannot view")
			}
			if rr.Code == http.StatusOK {
				require.Empty(t, decodeSearchPermissions(t, rr))
			}
			// A refusal still fails when the select ran without a cap first.
			assertSubjectSelectCapped(t, log.snapshot(), subject.subject, 0, 1)
		})

		t.Run(string(subject.kind)+"/"+subject.subject+"/one_visible", func(t *testing.T) {
			log.reset()
			parents := &countingParent{}
			access := &searchAccessClient{allowName: "visible-dash"}
			handler := NewResourcePermissionsSearchHandler(backend, iamauthorizer.NewResourcePermissionsAuthorizer(access, parents))

			rr := doResourcePermissionSearch(t, handler, viewer, subject.query())
			require.Less(t, rr.Code, 500, "body: %s", rr.Body.String())
			require.LessOrEqual(t, len(parents.names()), maxParentLookupsPerSearch, "parent lookups %v", parents.names())
			for _, name := range parents.names() {
				require.Equal(t, "visible-dash", name, "parent lookup must be the resource the access check allows")
			}
			if rr.Code == http.StatusOK {
				for _, perm := range decodeSearchPermissions(t, rr) {
					require.Equal(t, "dashboards:uid:visible-dash", perm.Scope)
				}
			}
			checked := access.checkedNames()
			if len(checked) > 0 {
				for _, name := range parents.names() {
					require.Contains(t, checked, name, "parent lookup for a resource that was not the one authorized")
				}
			}
			assertSubjectSelectCapped(t, log.snapshot(), subject.subject, 0, 1)
		})
	}
}

// TestIntegration_ResourcePermissionSearch_PrivilegedReadIsCapped is the same
// select when the caller has users.permissions:read. That check skips the
// per-row parent fetch, so the cap has to be on the query itself.
func TestIntegration_ResourcePermissionSearch_PrivilegedReadIsCapped(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store, backend, log := newSearchBackend(t)
	inserted := common.DefaultListLimit + 25
	seedSubject(t, store, subjectSeed{
		roleID: 61, roleUID: "managed_builtins_admin_priv", roleName: "managed:builtins:admin:permissions",
		kind: seedBuiltinRole, subject: "Admin", rows: inserted,
	})
	log.install(t, store)

	viewer := &identity.StaticRequester{
		Type: types.TypeUser, UserID: 99, UserUID: "viewer", OrgID: 1,
		OrgRole: identity.RoleViewer, Namespace: "default", Login: "viewer",
	}
	parents := &countingParent{}
	access := &searchAccessClient{usersPermissionsRead: true}
	handler := NewResourcePermissionsSearchHandler(backend, iamauthorizer.NewResourcePermissionsAuthorizer(access, parents))

	rr := doResourcePermissionSearch(t, handler, viewer, "basicRole=Admin")
	require.Less(t, rr.Code, 500, "body: %s", rr.Body.String())
	require.LessOrEqual(t, len(parents.names()), maxParentLookupsPerSearch)
	if rr.Code == http.StatusOK {
		require.LessOrEqual(t, len(decodeSearchPermissions(t, rr)), common.DefaultListLimit)
	}
	assertSubjectSelectCapped(t, log.snapshot(), "Admin", 1, 1)
}

func doResourcePermissionSearch(t *testing.T, handler *ResourcePermissionsSearchHandler, viewer *identity.StaticRequester, rawQuery string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/apis/iam.grafana.app/v0alpha1/namespaces/default/resourcepermissions/search?"+rawQuery, nil)
	req = mux.SetURLVars(req, map[string]string{"namespace": "default"})
	req = req.WithContext(identity.WithRequester(req.Context(), viewer))
	rr := httptest.NewRecorder()
	handler.DoSearch(rr, req)
	return rr
}

func decodeSearchPermissions(t *testing.T, rr *httptest.ResponseRecorder) []iamv0.PermissionSpec {
	t.Helper()
	var result iamv0.PermissionsSearchResult
	require.NoError(t, json.NewDecoder(rr.Body).Decode(&result), "body: %s", rr.Body.String())
	return result.Permissions
}

type seedKind string

const (
	seedUser        seedKind = "userUID"
	seedTeam        seedKind = "teamUID"
	seedBuiltinRole seedKind = "basicRole"
)

type subjectSeed struct {
	roleID   int64
	roleUID  string
	roleName string
	kind     seedKind
	subject  string
	userID   int64
	teamID   int64
	rows     int
}

func (s subjectSeed) query() string {
	switch s.kind {
	case seedUser:
		return "userUID=" + s.subject
	case seedTeam:
		return "teamUID=" + s.subject
	default:
		return "basicRole=" + s.subject
	}
}

func newSearchBackend(t *testing.T) (*sqlstore.SQLStore, *ResourcePermSqlBackend, *queryLog) {
	t.Helper()
	store := db.NewTestStore(t)
	sqlHelper := &legacysql.LegacyDatabaseHelper{
		DB:    store,
		Table: func(name string) string { return name },
	}
	backend := ProvideStorageBackend(func(context.Context) (*legacysql.LegacyDatabaseHelper, error) {
		return sqlHelper, nil
	}, NewMappersRegistry())
	return store, backend, &queryLog{}
}

func seedSubject(t *testing.T, store *sqlstore.SQLStore, seed subjectSeed) {
	t.Helper()
	ctx := context.Background()
	sess := store.GetSqlxSession()
	_, err := sess.Exec(ctx,
		`INSERT INTO role (id, version, org_id, uid, name, display_name, description, group_name, hidden, created, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		seed.roleID, 0, 1, seed.roleUID, seed.roleName, "", "", "", false, "2025-09-02", "2025-09-02",
	)
	require.NoError(t, err)

	switch seed.kind {
	case seedUser:
		_, err = sess.Exec(ctx,
			`INSERT INTO `+store.GetDialect().Quote("user")+` (id, org_id, uid, login, email, is_admin, is_service_account, created, updated, version)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			seed.userID, 1, seed.subject, seed.subject, seed.subject+"@example.com", false, false, "2025-09-02 00:00:00", "2025-09-02 00:00:00", 0,
		)
		require.NoError(t, err)
		_, err = sess.Exec(ctx, `INSERT INTO user_role (org_id, user_id, role_id, created) VALUES (?, ?, ?, ?)`,
			1, seed.userID, seed.roleID, "2025-09-02 00:00:00")
		require.NoError(t, err)
	case seedTeam:
		_, err = sess.Exec(ctx, `INSERT INTO team (id, org_id, uid, name, created, updated) VALUES (?, ?, ?, ?, ?, ?)`,
			seed.teamID, 1, seed.subject, seed.subject, "2025-09-02 00:00:00", "2025-09-02 00:00:00")
		require.NoError(t, err)
		_, err = sess.Exec(ctx, `INSERT INTO team_role (org_id, team_id, role_id, created) VALUES (?, ?, ?, ?)`,
			1, seed.teamID, seed.roleID, "2025-09-02 00:00:00")
		require.NoError(t, err)
	default:
		_, err = sess.Exec(ctx, `INSERT INTO builtin_role (org_id, role, role_id, created, updated) VALUES (?, ?, ?, ?, ?)`,
			1, seed.subject, seed.roleID, "2025-09-02 00:00:00", "2025-09-02 00:00:00")
		require.NoError(t, err)
	}

	for i := 0; i < seed.rows; {
		end := i + 80
		if end > seed.rows {
			end = seed.rows
		}
		var b strings.Builder
		args := make([]any, 0, (end-i)*5)
		b.WriteString(`INSERT INTO permission (role_id, action, scope, created, updated) VALUES `)
		for n := i; n < end; n++ {
			if n > i {
				b.WriteString(",")
			}
			b.WriteString("(?, ?, ?, ?, ?)")
			resource := "dashboards"
			if n%3 == 0 {
				resource = "folders"
			}
			args = append(args, seed.roleID, resource+":view", resource+":uid:res-"+strconv.Itoa(n), "2025-09-02", "2025-09-02")
		}
		_, err = sess.Exec(ctx, b.String(), args...)
		require.NoError(t, err)
		i = end
	}
}

func insertPermission(t *testing.T, store *sqlstore.SQLStore, roleID int64, action, scope string) {
	t.Helper()
	_, err := store.GetSqlxSession().Exec(context.Background(),
		`INSERT INTO permission (role_id, action, scope, created, updated) VALUES (?, ?, ?, ?, ?)`,
		roleID, action, scope, "2025-09-02", "2025-09-02",
	)
	require.NoError(t, err)
}

func assertSubjectSelectCapped(t *testing.T, queries []capturedQuery, subject string, minSelects, maxSelects int) {
	t.Helper()
	selects := subjectPermissionSelects(queries)
	require.GreaterOrEqual(t, len(selects), minSelects, "subject permission selects missing; captured %#v", queries)
	require.LessOrEqual(t, len(selects), maxSelects, "one search issued %d subject permission selects", len(selects))
	for _, q := range selects {
		limit, ok := selectLimit(q.query, q.args)
		require.Truef(t, ok, "subject permission select has no row limit:\n%s", q.query)
		require.Positive(t, limit)
		require.LessOrEqualf(t, limit, common.DefaultListLimit, "limit %d exceeds the identity list default (%d):\n%s", limit, common.DefaultListLimit, q.query)
		require.Contains(t, q.args, subject, "select must filter the requested subject")
	}
}

func subjectPermissionSelects(queries []capturedQuery) []capturedQuery {
	var out []capturedQuery
	for _, q := range queries {
		l := strings.ToLower(q.query)
		if strings.Contains(l, "permission") && strings.Contains(l, "builtin_role") && strings.HasPrefix(strings.TrimSpace(l), "select") {
			out = append(out, q)
		}
	}
	return out
}

func selectLimit(query string, args []any) (int, bool) {
	lower := strings.ToLower(query)
	idx := strings.LastIndex(lower, "limit")
	if idx < 0 {
		return 0, false
	}
	rest := strings.TrimSpace(lower[idx+len("limit"):])
	if rest == "" {
		return 0, false
	}
	if rest[0] == '?' || rest[0] == '$' {
		n := strings.Count(lower[:idx], "?")
		if n >= len(args) {
			return 0, false
		}
		return asInt(args[n])
	}
	field := strings.Fields(rest)[0]
	field = strings.Trim(field, ",;")
	n, err := strconv.Atoi(field)
	if err != nil {
		return 0, false
	}
	return n, true
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case int32:
		return int(n), true
	default:
		return 0, false
	}
}

type countingParent struct {
	mu    sync.Mutex
	calls []string
}

func (p *countingParent) HasParent(gr schema.GroupResource) bool {
	switch gr {
	case schema.GroupResource{Group: "dashboard.grafana.app", Resource: "dashboards"},
		schema.GroupResource{Group: "folder.grafana.app", Resource: "folders"}:
		return true
	default:
		return false
	}
}

func (p *countingParent) GetParent(_ context.Context, _ schema.GroupResource, _, name string) (string, error) {
	p.mu.Lock()
	p.calls = append(p.calls, name)
	p.mu.Unlock()
	return "folder-root", nil
}

func (p *countingParent) names() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.calls))
	copy(out, p.calls)
	return out
}

type searchAccessClient struct {
	usersPermissionsRead bool
	allowName            string

	mu      sync.Mutex
	checked []string
}

func (c *searchAccessClient) Check(_ context.Context, _ types.AuthInfo, req types.CheckRequest, _ string) (types.CheckResponse, error) {
	if req.Group == iamv0.GROUP && req.Resource == "users" && req.Verb == utils.VerbGetPermissions && req.Name == "*" {
		return types.CheckResponse{Allowed: c.usersPermissionsRead}, nil
	}
	return types.CheckResponse{Allowed: false}, nil
}

func (c *searchAccessClient) Compile(context.Context, types.AuthInfo, types.ListRequest) (types.ItemChecker, types.Zookie, error) {
	return nil, types.NoopZookie{}, nil
}

func (c *searchAccessClient) BatchCheck(_ context.Context, _ types.AuthInfo, req types.BatchCheckRequest) (types.BatchCheckResponse, error) {
	results := make(map[string]types.BatchCheckResult, len(req.Checks))
	c.mu.Lock()
	for _, check := range req.Checks {
		c.checked = append(c.checked, check.Name)
		results[check.CorrelationID] = types.BatchCheckResult{Allowed: c.allowName != "" && check.Name == c.allowName}
	}
	c.mu.Unlock()
	return types.BatchCheckResponse{Results: results}, nil
}

func (c *searchAccessClient) checkedNames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.checked))
	copy(out, c.checked)
	return out
}

var _ types.AccessClient = (*searchAccessClient)(nil)

// queryLog records SQL executed through a store after install. The session is
// replaced so the statements are the ones the search runs, not a copy of the
// template.
type queryLog struct {
	mu sync.Mutex
	qs []capturedQuery
}

type capturedQuery struct {
	query string
	args  []any
}

func (l *queryLog) reset() {
	l.mu.Lock()
	l.qs = nil
	l.mu.Unlock()
}

func (l *queryLog) snapshot() []capturedQuery {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]capturedQuery, len(l.qs))
	copy(out, l.qs)
	return out
}

func (l *queryLog) add(query string, args []driver.NamedValue) {
	vals := make([]any, len(args))
	for i, arg := range args {
		vals[i] = arg.Value
	}
	l.mu.Lock()
	l.qs = append(l.qs, capturedQuery{query: query, args: vals})
	l.mu.Unlock()
}

func (l *queryLog) install(t *testing.T, store *sqlstore.SQLStore) {
	t.Helper()
	dsn := store.GetEngine().DataSourceName()
	sqlDB := sql.OpenDB(&captureConnector{dsn: dsn, base: sqlite3Driver(), log: l})
	t.Cleanup(func() { _ = sqlDB.Close() })
	setUnexported(store, "sqlxsession", session.GetSession(newSQLX(sqlDB)))
}

func setUnexported(target any, field string, value any) {
	v := reflect.ValueOf(target).Elem().FieldByName(field)
	reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}
