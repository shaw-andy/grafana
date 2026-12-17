package api

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/services/sqlstore/sqlutil"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// Requests that demote or remove the last two organization admins go through
// UpdateOrgUser and RemoveOrgUser. Overlapping requests must not both commit.
func TestIntegrationOrgUserHandlersPreserveLastAdmin(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	switch sqlutil.GetTestDBType() {
	case migrator.Postgres, migrator.MySQL:
	default:
		t.Skip("overlapping membership writes are serialized by the database lock on this engine")
	}

	ss, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	orgService, usrSvc := orgAndUserServices(t, ss, cfg)
	hs := &HTTPServer{
		Cfg:                  cfg,
		log:                  log.New("org-users-test"),
		authInfoService:      &authinfotest.FakeService{},
		accesscontrolService: actest.FakeService{},
		orgService:           orgService,
	}

	delayHandlerCommit(t, ss)

	t.Run("concurrent role changes", func(t *testing.T) {
		orgID, adminA, adminB := twoHandlerAdmins(t, orgService, usrSvc, "role")
		holdHandlerMembershipWrite(t, ss, "UPDATE")
		statuses := [2]int{}
		runTogether(func() { statuses[0] = patchOrgUserRole(t, hs, orgID, adminA) }, func() { statuses[1] = patchOrgUserRole(t, hs, orgID, adminB) })
		assertHandlerPreservedLastAdmin(t, ss, orgID, []int64{adminA, adminB}, statuses[:], false)
	})

	t.Run("concurrent removals", func(t *testing.T) {
		orgID, adminA, adminB := twoHandlerAdmins(t, orgService, usrSvc, "remove")
		holdHandlerMembershipWrite(t, ss, "DELETE")
		statuses := [2]int{}
		runTogether(func() { statuses[0] = deleteOrgUser(t, hs, orgID, adminA) }, func() { statuses[1] = deleteOrgUser(t, hs, orgID, adminB) })
		assertHandlerPreservedLastAdmin(t, ss, orgID, []int64{adminA, adminB}, statuses[:], true)
	})
}

func orgAndUserServices(t *testing.T, ss *sqlstore.SQLStore, cfg *setting.Cfg) (org.Service, user.Service) {
	t.Helper()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(ss), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(ss), cfg, quotaService)
	require.NoError(t, err)
	usrSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(ss), orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	return orgService, usrSvc
}

func twoHandlerAdmins(t *testing.T, orgService org.Service, usrSvc user.Service, suffix string) (orgID, adminA, adminB int64) {
	t.Helper()
	first, err := usrSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: "handler-admin-a-" + suffix, Email: "handler-admin-a-" + suffix + "@example.com", Name: "Handler Admin A",
	})
	require.NoError(t, err)
	second, err := usrSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: "handler-admin-b-" + suffix, Email: "handler-admin-b-" + suffix + "@example.com", Name: "Handler Admin B",
	})
	require.NoError(t, err)
	err = orgService.AddOrgUser(context.Background(), &org.AddOrgUserCommand{
		OrgID: first.OrgID, UserID: second.ID, Role: org.RoleAdmin,
	})
	require.NoError(t, err)
	return first.OrgID, first.ID, second.ID
}

func patchOrgUserRole(t *testing.T, hs *HTTPServer, orgID, userID int64) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPatch, "/api/orgs/"+strconv.FormatInt(orgID, 10)+"/users/"+strconv.FormatInt(userID, 10), bytes.NewBufferString(`{"role":"Viewer"}`))
	req.Header.Set("Content-Type", "application/json")
	req = web.SetURLParams(req, map[string]string{
		":orgId":  strconv.FormatInt(orgID, 10),
		":userId": strconv.FormatInt(userID, 10),
	})
	resp := hs.UpdateOrgUser(&contextmodel.ReqContext{
		Context: &web.Context{Req: req},
		SignedInUser: &user.SignedInUser{
			UserID:  userID,
			OrgID:   orgID,
			OrgRole: org.RoleAdmin,
		},
	})
	normal, ok := resp.(*response.NormalResponse)
	require.True(t, ok)
	return normal.Status()
}

func deleteOrgUser(t *testing.T, hs *HTTPServer, orgID, userID int64) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/api/orgs/"+strconv.FormatInt(orgID, 10)+"/users/"+strconv.FormatInt(userID, 10), nil)
	req = web.SetURLParams(req, map[string]string{
		":orgId":  strconv.FormatInt(orgID, 10),
		":userId": strconv.FormatInt(userID, 10),
	})
	resp := hs.RemoveOrgUser(&contextmodel.ReqContext{
		Context: &web.Context{Req: req},
		SignedInUser: &user.SignedInUser{
			UserID:  userID,
			OrgID:   orgID,
			OrgRole: org.RoleAdmin,
		},
	})
	normal, ok := resp.(*response.NormalResponse)
	require.True(t, ok)
	return normal.Status()
}

func runTogether(a, b func()) {
	var wg sync.WaitGroup
	wg.Add(2)
	start := make(chan struct{})
	go func() {
		defer wg.Done()
		<-start
		a()
	}()
	go func() {
		defer wg.Done()
		<-start
		b()
	}()
	close(start)
	wg.Wait()
}

func delayHandlerCommit(t *testing.T, ss *sqlstore.SQLStore) {
	t.Helper()
	if ss.GetDialect().DriverName() != migrator.Postgres {
		return
	}
	sqlDB := ss.GetEngine().DB().DB
	sqlDB.SetMaxOpenConns(8)
	held := make([]*sql.Conn, 0, 8)
	for range 8 {
		conn, err := sqlDB.Conn(context.Background())
		require.NoError(t, err)
		_, err = conn.ExecContext(context.Background(), `SET commit_delay = 100000`)
		require.NoError(t, err)
		_, err = conn.ExecContext(context.Background(), `SET commit_siblings = 1`)
		require.NoError(t, err)
		held = append(held, conn)
	}
	for _, conn := range held {
		require.NoError(t, conn.Close())
	}
	t.Cleanup(func() {
		for range 8 {
			conn, err := sqlDB.Conn(context.Background())
			if err != nil {
				return
			}
			_, _ = conn.ExecContext(context.Background(), `SET commit_delay = 0`)
			_, _ = conn.ExecContext(context.Background(), `RESET commit_siblings`)
			_ = conn.Close()
		}
		sqlDB.SetMaxOpenConns(0)
	})
}

func holdHandlerMembershipWrite(t *testing.T, ss *sqlstore.SQLStore, event string) {
	t.Helper()
	engine := ss.GetEngine()
	switch ss.GetDialect().DriverName() {
	case migrator.Postgres:
		_, err := engine.Exec(`
CREATE OR REPLACE FUNCTION org_user_membership_delay() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  arrived int;
  deadline timestamptz := clock_timestamp() + interval '3 seconds';
  lock_key bigint := 910000000 + pg_backend_pid();
BEGIN
  PERFORM pg_advisory_lock(lock_key);
  LOOP
    SELECT count(*) INTO arrived
    FROM pg_locks
    WHERE locktype = 'advisory' AND classid = 0 AND objsubid = 1 AND objid >= 910000000 AND granted;
    EXIT WHEN arrived >= 2 OR clock_timestamp() > deadline;
    PERFORM pg_sleep(0.01);
  END LOOP;
  PERFORM pg_sleep(0.2);
  PERFORM pg_advisory_unlock(lock_key);
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$`)
		require.NoError(t, err)
		_, err = engine.Exec(`DROP TRIGGER IF EXISTS org_user_membership_delay ON org_user`)
		require.NoError(t, err)
		create := `CREATE TRIGGER org_user_membership_delay BEFORE UPDATE ON org_user FOR EACH ROW EXECUTE FUNCTION org_user_membership_delay()`
		if event == "DELETE" {
			create = `CREATE TRIGGER org_user_membership_delay BEFORE DELETE ON org_user FOR EACH ROW EXECUTE FUNCTION org_user_membership_delay()`
		}
		_, err = engine.Exec(create)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = engine.Exec(`DROP TRIGGER IF EXISTS org_user_membership_delay ON org_user`)
			_, _ = engine.Exec(`DROP FUNCTION IF EXISTS org_user_membership_delay()`)
		})
	case migrator.MySQL:
		_, err := engine.Exec(`DROP TRIGGER IF EXISTS org_user_membership_delay`)
		require.NoError(t, err)
		create := `CREATE TRIGGER org_user_membership_delay BEFORE UPDATE ON org_user FOR EACH ROW SET @org_user_membership_delay = SLEEP(0.5)`
		if event == "DELETE" {
			create = `CREATE TRIGGER org_user_membership_delay BEFORE DELETE ON org_user FOR EACH ROW SET @org_user_membership_delay = SLEEP(0.5)`
		}
		_, err = engine.Exec(create)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = engine.Exec(`DROP TRIGGER IF EXISTS org_user_membership_delay`)
		})
	default:
		t.Fatal("membership write delay is only installed on PostgreSQL and MySQL")
	}
}

func assertHandlerPreservedLastAdmin(t *testing.T, ss *sqlstore.SQLStore, orgID int64, userIDs []int64, statuses []int, removal bool) {
	t.Helper()
	require.Len(t, statuses, len(userIDs))
	successes := 0
	for i, status := range statuses {
		stillAdmin := handlerUserIsAdmin(t, ss, orgID, userIDs[i])
		switch {
		case status >= 200 && status < 300:
			successes++
			if removal {
				require.Falsef(t, stillAdmin, "removal of user %d committed but that user is still Admin", userIDs[i])
			} else {
				require.Falsef(t, stillAdmin, "role change for user %d committed but that user is still Admin", userIDs[i])
			}
		case status >= 400 && status < 500:
			require.Truef(t, stillAdmin, "rejected request for user %d removed their Admin membership", userIDs[i])
		default:
			t.Fatalf("user %d request returned status %d", userIDs[i], status)
		}
	}
	require.GreaterOrEqualf(t, handlerAdminCount(t, ss, orgID), 1, "organization %d has no Admin left", orgID)
	require.Lessf(t, successes, 2, "both last-admin requests committed for organization %d", orgID)
}

func handlerUserIsAdmin(t *testing.T, ss *sqlstore.SQLStore, orgID, userID int64) bool {
	t.Helper()
	var row org.OrgUser
	var found bool
	err := ss.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		var getErr error
		found, getErr = sess.Table("org_user").Where("org_id = ? AND user_id = ?", orgID, userID).Get(&row)
		return getErr
	})
	require.NoError(t, err)
	return found && row.Role == org.RoleAdmin
}

func handlerAdminCount(t *testing.T, ss *sqlstore.SQLStore, orgID int64) int {
	t.Helper()
	var n int64
	err := ss.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		var countErr error
		n, countErr = sess.Table("org_user").Where("org_id = ? AND role = ?", orgID, org.RoleAdmin).Count()
		return countErr
	})
	require.NoError(t, err)
	return int(n)
}
