package orgimpl

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/services/sqlstore/sqlutil"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Concurrent role changes and removals of the last two organization admins must
// leave at least one Admin membership. The write and the admin check run in one
// transaction; these tests hold the membership write open so a check that does
// not lock the other admin row can still see it.
func TestIntegrationConcurrentLastOrgAdminRoleChange(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	skipUnlessMVCCDatabase(t)

	ss, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	store := newOrgSQLStore(ss)
	orgID, adminA, adminB := twoOrgAdmins(t, ss, cfg)
	delayCommitWhileAnotherTransactionIsOpen(t, ss)
	holdMembershipWrite(t, ss, "UPDATE")

	var wg sync.WaitGroup
	wg.Add(2)
	start := make(chan struct{})
	errs := make([]error, 2)
	go func() {
		defer wg.Done()
		<-start
		errs[0] = store.UpdateOrgUser(context.Background(), &org.UpdateOrgUserCommand{
			OrgID: orgID, UserID: adminA, Role: org.RoleViewer,
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		errs[1] = store.UpdateOrgUser(context.Background(), &org.UpdateOrgUserCommand{
			OrgID: orgID, UserID: adminB, Role: org.RoleViewer,
		})
	}()
	close(start)
	wg.Wait()

	assertLastAdminPreserved(t, ss, orgID, []int64{adminA, adminB}, errs)
}

func TestIntegrationConcurrentLastOrgAdminRemoval(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)
	skipUnlessMVCCDatabase(t)

	ss, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	store := newOrgSQLStore(ss)
	orgID, adminA, adminB := twoOrgAdmins(t, ss, cfg)
	delayCommitWhileAnotherTransactionIsOpen(t, ss)
	holdMembershipWrite(t, ss, "DELETE")

	var wg sync.WaitGroup
	wg.Add(2)
	start := make(chan struct{})
	errs := make([]error, 2)
	go func() {
		defer wg.Done()
		<-start
		errs[0] = store.RemoveOrgUser(context.Background(), &org.RemoveOrgUserCommand{
			OrgID: orgID, UserID: adminA,
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		errs[1] = store.RemoveOrgUser(context.Background(), &org.RemoveOrgUserCommand{
			OrgID: orgID, UserID: adminB,
		})
	}()
	close(start)
	wg.Wait()

	assertLastAdminPreserved(t, ss, orgID, []int64{adminA, adminB}, errs)
}

func newOrgSQLStore(ss *sqlstore.SQLStore) sqlStore {
	return sqlStore{sql: legacysql.NewDatabaseProvider(ss), log: log.NewNopLogger()}
}

func skipUnlessMVCCDatabase(t *testing.T) {
	t.Helper()
	switch sqlutil.GetTestDBType() {
	case migrator.Postgres, migrator.MySQL:
	default:
		t.Skip("overlapping membership writes are serialized by the database lock on this engine")
	}
}

func twoOrgAdmins(t *testing.T, ss *sqlstore.SQLStore, cfg *setting.Cfg) (orgID, adminA, adminB int64) {
	t.Helper()
	_, usrSvc := createOrgAndUserSvc(t, ss, cfg)
	first, err := usrSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: "admin-a", Email: "admin-a@example.com", Name: "Admin A",
	})
	require.NoError(t, err)
	second, err := usrSvc.Create(context.Background(), &user.CreateUserCommand{
		Login: "admin-b", Email: "admin-b@example.com", Name: "Admin B",
	})
	require.NoError(t, err)

	store := newOrgSQLStore(ss)
	err = store.AddOrgUser(context.Background(), &org.AddOrgUserCommand{
		OrgID: first.OrgID, UserID: second.ID, Role: org.RoleAdmin,
	})
	require.NoError(t, err)
	require.True(t, orgUserIsAdmin(t, ss, first.OrgID, first.ID))
	require.True(t, orgUserIsAdmin(t, ss, first.OrgID, second.ID))
	require.Equal(t, 2, countOrgAdmins(t, ss, first.OrgID))
	return first.OrgID, first.ID, second.ID
}

// delayCommitWhileAnotherTransactionIsOpen makes a commit wait while any other
// transaction is still open, so the admin check in the slower transaction still
// reads the pre-commit membership rows. PostgreSQL skips the delay unless fsync
// is on and another transaction has an assigned id.
func delayCommitWhileAnotherTransactionIsOpen(t *testing.T, ss *sqlstore.SQLStore) {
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
		reset := make([]*sql.Conn, 0, 8)
		for range 8 {
			conn, err := sqlDB.Conn(context.Background())
			if err != nil {
				continue
			}
			_, _ = conn.ExecContext(context.Background(), `SET commit_delay = 0`)
			_, _ = conn.ExecContext(context.Background(), `RESET commit_siblings`)
			reset = append(reset, conn)
		}
		for _, conn := range reset {
			_ = conn.Close()
		}
		sqlDB.SetMaxOpenConns(0)
	})
}

func holdMembershipWrite(t *testing.T, ss *sqlstore.SQLStore, event string) {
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
  lock_key bigint := 900000000 + pg_backend_pid();
BEGIN
  PERFORM pg_advisory_lock(lock_key);
  LOOP
    SELECT count(*) INTO arrived
    FROM pg_locks
    WHERE locktype = 'advisory'
      AND classid = 0
      AND objsubid = 1
      AND objid >= 900000000
      AND granted;
    EXIT WHEN arrived >= 2 OR clock_timestamp() > deadline;
    PERFORM pg_sleep(0.01);
  END LOOP;
  -- Both writes are in progress. Stay here together so neither commit starts
  -- before the other write has entered this function.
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
		var create string
		switch event {
		case "UPDATE":
			create = `CREATE TRIGGER org_user_membership_delay BEFORE UPDATE ON org_user
FOR EACH ROW EXECUTE FUNCTION org_user_membership_delay()`
		case "DELETE":
			create = `CREATE TRIGGER org_user_membership_delay BEFORE DELETE ON org_user
FOR EACH ROW EXECUTE FUNCTION org_user_membership_delay()`
		default:
			t.Fatalf("unsupported membership event %s", event)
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
		var create string
		switch event {
		case "UPDATE":
			create = `CREATE TRIGGER org_user_membership_delay BEFORE UPDATE ON org_user
FOR EACH ROW SET @org_user_membership_delay = SLEEP(0.5)`
		case "DELETE":
			create = `CREATE TRIGGER org_user_membership_delay BEFORE DELETE ON org_user
FOR EACH ROW SET @org_user_membership_delay = SLEEP(0.5)`
		default:
			t.Fatalf("unsupported membership event %s", event)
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

func assertLastAdminPreserved(t *testing.T, ss *sqlstore.SQLStore, orgID int64, userIDs []int64, errs []error) {
	t.Helper()
	require.Len(t, errs, len(userIDs))
	successes := 0
	for i, err := range errs {
		stillAdmin := orgUserIsAdmin(t, ss, orgID, userIDs[i])
		if err == nil {
			successes++
			require.Falsef(t, stillAdmin, "committed change for user %d left that user as Admin", userIDs[i])
			continue
		}
		require.ErrorIsf(t, err, org.ErrLastOrgAdmin, "user %d change failed with %v", userIDs[i], err)
		require.Truef(t, stillAdmin, "rejected change for user %d removed their Admin membership", userIDs[i])
	}
	require.GreaterOrEqualf(t, countOrgAdmins(t, ss, orgID), 1, "organization %d has no Admin left", orgID)
	require.Lessf(t, successes, 2, "both last-admin changes committed for organization %d", orgID)
}

func orgUserIsAdmin(t *testing.T, ss *sqlstore.SQLStore, orgID, userID int64) bool {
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

func countOrgAdmins(t *testing.T, ss *sqlstore.SQLStore, orgID int64) int {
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
