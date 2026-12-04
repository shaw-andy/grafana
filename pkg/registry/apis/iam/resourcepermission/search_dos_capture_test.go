package resourcepermission

import (
	"context"
	"database/sql"
	"database/sql/driver"
	_ "unsafe"

	"github.com/jmoiron/sqlx"
)

// sqlDrivers is the database/sql driver registry. The standard library marks
// this variable for external linkname use.
//
//go:linkname sqlDrivers database/sql.drivers
var sqlDrivers map[string]driver.Driver

func sqlite3Driver() driver.Driver {
	return sqlDrivers["sqlite3"]
}

func newSQLX(db *sql.DB) *sqlx.DB {
	return sqlx.NewDb(db, "sqlite3")
}

type captureConnector struct {
	dsn  string
	base driver.Driver
	log  *queryLog
}

func (c *captureConnector) Connect(context.Context) (driver.Conn, error) {
	raw, err := c.base.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &captureConn{Conn: raw, log: c.log}, nil
}

func (c *captureConnector) Driver() driver.Driver {
	return c.base
}

type captureConn struct {
	driver.Conn
	log *queryLog
}

func (c *captureConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.log.add(query, args)
	q, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return q.QueryContext(ctx, query, args)
}

func (c *captureConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.log.add(query, args)
	e, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return e.ExecContext(ctx, query, args)
}

func (c *captureConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	c.log.add(query, nil)
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *captureConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func (c *captureConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}
