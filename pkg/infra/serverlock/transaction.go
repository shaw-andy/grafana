package serverlock

import (
	"context"
	"errors"
	"fmt"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/unified/sql/sqltemplate"
)

var ErrNoTransaction = errors.New("serverlock: the context does not carry a database transaction")

type lockRowQuery struct {
	sqltemplate.SQLTemplate
	ServerLockTable string
	OperationUID    string
}

func (lockRowQuery) Validate() error {
	return nil
}

// LockInTransaction takes the row lock for actionName inside the transaction carried by ctx
// (see sqlstore.InTransaction) and holds it until that transaction commits or rolls back.
// Other transactions that lock the same actionName, on this or any other server, wait for it,
// so what they read afterwards includes everything the holder committed.
//
// Call it before the transaction reads anything else: under MySQL's REPEATABLE READ the first
// read fixes the snapshot, and a snapshot taken before the lock would miss the holder's rows.
func LockInTransaction(ctx context.Context, sql legacysql.LegacyDatabaseProvider, actionName string) error {
	if _, ok := ctx.Value(sqlstore.ContextSessionKey{}).(*sqlstore.DBSession); !ok {
		return ErrNoTransaction
	}

	dbHelper, err := sql(ctx)
	if err != nil {
		return fmt.Errorf("get legacy DB: %w", err)
	}

	return dbHelper.DB.WithDbSession(ctx, func(sess *db.Session) error {
		locked, err := lockRow(dbHelper, sess, actionName)
		if err != nil || locked {
			return err
		}

		created, err := insertLockRow(dbHelper, sess, actionName)
		if err != nil || created {
			return err
		}

		// Another transaction created the row after our update found nothing. The insert only
		// reports the conflict once that transaction has committed, so the row can be locked now.
		locked, err = lockRow(dbHelper, sess, actionName)
		if err != nil {
			return err
		}
		if !locked {
			return fmt.Errorf("serverlock: no lock row for %q", actionName)
		}
		return nil
	})
}

func lockRow(dbHelper *legacysql.LegacyDatabaseHelper, sess *db.Session, actionName string) (bool, error) {
	query := lockRowQuery{
		SQLTemplate:     sqltemplate.New(dbHelper.DialectForDriver()),
		ServerLockTable: dbHelper.Table("server_lock"),
		OperationUID:    actionName,
	}
	rawSQL, err := sqltemplate.Execute(lockRowTemplate, query)
	if err != nil {
		return false, err
	}
	res, err := sess.Exec(append([]any{rawSQL}, query.GetArgs()...)...)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected == 1, err
}

func insertLockRow(dbHelper *legacysql.LegacyDatabaseHelper, sess *db.Session, actionName string) (bool, error) {
	query := createLockQuery{
		SQLTemplate:     sqltemplate.New(dbHelper.DialectForDriver()),
		ServerLockTable: dbHelper.Table("server_lock"),
		OperationUID:    actionName,
	}
	rawSQL, err := sqltemplate.Execute(createLockTemplate, query)
	if err != nil {
		return false, err
	}

	if query.DialectName() == "postgres" {
		var id int64
		created, err := sess.SQL(rawSQL, query.GetArgs()...).Get(&id)
		return created && id != 0, err
	}

	if _, err := sess.Exec(append([]any{rawSQL}, query.GetArgs()...)...); err != nil {
		if dbHelper.DB.GetDialect().IsUniqueConstraintViolation(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
