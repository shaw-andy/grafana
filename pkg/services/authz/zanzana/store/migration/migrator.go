package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode"

	openfgaconfig "github.com/openfga/openfga/pkg/server/config"
	"github.com/openfga/openfga/pkg/storage/migrate"
	"github.com/pressly/goose/v3"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/xorm"
)

var (
	openFGATables = []string{"tuple", "authorization_model", "store", "assertion", "changelog", "goose_db_version"}
)

func Run(cfg *setting.Cfg, dbType string, grafanaDBConfig *sqlstore.DatabaseConfig, logger log.Logger) error {
	connStr := grafanaDBConfig.ConnectionString
	// running grafana migrations
	engine, err := xorm.NewEngine(dbType, connStr)
	if err != nil {
		return fmt.Errorf("failed to create db engine: %w", err)
	}

	m := migrator.NewMigrator(engine, cfg)
	m.AddCreateMigration()

	if err := RunWithMigrator(m, cfg); err != nil {
		return err
	}

	// running openfga migrations
	switch dbType {
	case migrator.SQLite:
		// openfga expects sqlite but grafana uses sqlite3
		dbType = "sqlite"
	case migrator.Postgres:
		// Parse and transform the connection string to the format OpenFGA expects
		connStr = constructPostgresConnStrForOpenFGA(grafanaDBConfig)
	}

	migrationConfig := migrate.MigrationConfig{
		URI:    connStr,
		Engine: dbType,
	}

	if err := runOpenFGAMigrationsLocked(engine, m.Dialect, cfg, migrationConfig, logger); err != nil {
		return fmt.Errorf("failed to run openfga migrations: %w", err)
	}

	if err := engine.Close(); err != nil {
		logger.Warn("failed to close db engine", "error", err)
	}

	return nil
}

// runOpenFGAMigrationsLocked acquires the same advisory lock that Grafana's
// main migrator uses for this database and runs the openfga migrations under
// it. openfga's goose migrator has no cross-process locking of its own, so
// without this wrapper concurrent pod startups race on schema creation.
//
// The lock is server-wide (MySQL GET_LOCK / Postgres pg_advisory_lock), so it
// serializes correctly even though the openfga goose driver opens its own
// database connection. For SQLite Dialect.Lock is a no-op, which is fine
// because SQLite deployments are single-process.
func runOpenFGAMigrationsLocked(
	engine *xorm.Engine,
	dialect migrator.Dialect,
	cfg *setting.Cfg,
	migrationConfig migrate.MigrationConfig,
	logger log.Logger,
) error {
	sec := cfg.Raw.Section("database")
	if !sec.Key("migration_locking").MustBool(true) {
		return runOpenFGAMigrations(migrationConfig, logger)
	}

	dbName, err := dialect.GetDBName(engine.DataSourceName())
	if err != nil {
		return fmt.Errorf("failed to derive db name for advisory lock: %w", err)
	}
	// Reuse the same key as Grafana's main migrator (no additional name) so
	// openfga and Grafana migrations are mutually exclusive per database.
	key, err := migrator.GenerateAdvisoryLockID(dbName)
	if err != nil {
		return fmt.Errorf("failed to generate advisory lock id: %w", err)
	}

	lockCfg := migrator.LockCfg{
		Session: engine.NewSession(),
		Key:     key,
		Timeout: sec.Key("locking_attempt_timeout_sec").MustInt(30),
	}
	defer lockCfg.Session.Close()

	logger.Info("Locking database for openfga migrations", "key", key)
	if err := dialect.Lock(lockCfg); err != nil {
		return fmt.Errorf("failed to acquire openfga migration lock: %w", err)
	}
	defer func() {
		logger.Info("Unlocking database after openfga migrations")
		if err := dialect.Unlock(lockCfg); err != nil {
			logger.Warn("failed to release openfga migration lock", "error", err)
		}
	}()

	return runOpenFGAMigrations(migrationConfig, logger)
}

func runOpenFGAMigrations(migrationConfig migrate.MigrationConfig, logger log.Logger) error {
	migrationConfig = withPingDefaults(migrationConfig)

	err := migrate.RunMigrations(migrationConfig)
	if err == nil {
		return nil
	}

	// if an error occurs during migrations, it means that the goose schema is inconsistent with the openfga schema.
	// since zanzana is a derived state, we can reset the schema state and retry.
	logger.Warn("openfga migrations failed due to inconsistent goose schema/version state; resetting and retrying migrations", "error", err)

	if resetErr := resetOpenFGASchema(migrationConfig.Engine, migrationConfig.URI); resetErr != nil {
		return fmt.Errorf("schema reset failed: %w", errors.Join(err, resetErr))
	}

	if retryErr := migrate.RunMigrations(migrationConfig); retryErr != nil {
		return retryErr
	}

	return nil
}

// withPingDefaults fills in openfga's datastore ping timeouts when they are
// unset. openfga v1.18+ pings the datastore in a backoff.Retry loop before
// running migrations. With the zero values, PingTimeout produces an
// already-expired context (so every ping fails instantly) and Timeout maps to
// backoff MaxElapsedTime=0, which retries forever and hangs. openfga normally
// applies these defaults via its own config helpers, but we build the
// MigrationConfig directly, so we apply them here for every caller.
func withPingDefaults(cfg migrate.MigrationConfig) migrate.MigrationConfig {
	if cfg.PingTimeout == 0 {
		cfg.PingTimeout = openfgaconfig.DefaultDatastorePingTimeout
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = openfgaconfig.DefaultDatastorePingRetryMaxElapsedTime
	}
	return cfg
}

// resetOpenFGASchema drops the openfga tables to ensure migrations will run from a clean state.
// openfga tables are derived state and state will be rebuilt from reconciliation.
func resetOpenFGASchema(engine, uri string) (retErr error) {
	db, err := openDB(engine, uri)
	if err != nil {
		return fmt.Errorf("failed to open db for openfga schema reset: %w", err)
	}
	defer func() {
		if err := db.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("failed to close db: %w", err)
		}
	}()

	for _, table := range openFGATables {
		// strings are hard-coded, so this is safe.
		// #nosec G201 nosemgrep: gosec.G201
		if _, err := db.ExecContext(context.Background(), fmt.Sprintf("DROP TABLE IF EXISTS %s", table)); err != nil {
			return fmt.Errorf("failed to drop openfga table %s: %w", table, err)
		}
	}

	return nil
}

func RunWithMigrator(m *migrator.Migrator, cfg *setting.Cfg) error {
	for _, table := range openFGATables {
		m.AddMigration(fmt.Sprintf("Drop existing openfga table %s", table), migrator.NewDropTableMigration(table))
	}

	sec := cfg.Raw.Section("database")

	return m.Start(
		sec.Key("migration_locking").MustBool(true),
		sec.Key("locking_attempt_timeout_sec").MustInt(30),
	)
}

func openDB(engine, uri string) (*sql.DB, error) {
	db, err := goose.OpenDBWithDriver(engine, uri)
	if err == nil {
		return db, nil
	}
	if engine == "sqlite" {
		return goose.OpenDBWithDriver("sqlite3", uri)
	}
	return nil, err
}

// constructPostgresConnStrForOpenFGA converts the connection string Grafana
// already computed (and uses for its own sessions) into the URL form OpenFGA's
// migrator requires, e.g.
// postgresql://grafana:password@127.0.0.1:5432/grafana?sslmode=require&lock_timeout=2s&statement_timeout=10s
//
// Every setting of the effective connection string is carried over, including
// sslmode and certificate parameters supplied through the database URL query,
// so the migration session negotiates TLS exactly like the main store.
func constructPostgresConnStrForOpenFGA(grafanaDBCfg *sqlstore.DatabaseConfig) string {
	connStr := grafanaDBCfg.ConnectionString

	var opts map[string]string
	var err error
	if strings.HasPrefix(connStr, "postgres://") || strings.HasPrefix(connStr, "postgresql://") {
		var u *url.URL
		if u, err = url.Parse(connStr); err == nil {
			q := u.Query()
			if q.Get("sslmode") == "" {
				q.Set("sslmode", "require")
			}
			setDefaultTimeouts(q)
			u.RawQuery = q.Encode()
			return u.String()
		}
		opts = map[string]string{}
	} else {
		opts, err = parsePostgresKeywordValueConnStr(connStr)
	}
	if err != nil {
		// Grafana's own migrations would already have rejected this string; never
		// let a malformed value downgrade the session to cleartext.
		opts["sslmode"] = "verify-full"
	}

	host, port := opts["host"], opts["port"]
	if host == "" {
		host = "127.0.0.1"
	}
	if port == "" {
		port = "5432"
	}

	u := &url.URL{
		Scheme: "postgresql",
		User:   url.UserPassword(opts["user"], opts["password"]),
		Path:   "/" + opts["dbname"],
	}

	q := url.Values{}
	if strings.HasPrefix(host, "/") {
		q.Set("host", host)
		q.Set("port", port)
	} else {
		u.Host = net.JoinHostPort(host, port)
	}

	for k, v := range opts {
		switch k {
		case "host", "port", "user", "password", "dbname":
			continue
		}
		if v != "" {
			q.Set(k, v)
		}
	}
	// lib/pq, which Grafana uses for its own sessions, treats an empty sslmode
	// as require. pgx would instead reject it, or default to prefer when absent.
	if q.Get("sslmode") == "" {
		q.Set("sslmode", "require")
	}
	setDefaultTimeouts(q)
	u.RawQuery = q.Encode()

	return u.String()
}

func setDefaultTimeouts(q url.Values) {
	if q.Get("lock_timeout") == "" {
		q.Set("lock_timeout", "2s")
	}
	if q.Get("statement_timeout") == "" {
		q.Set("statement_timeout", "10s")
	}
}

// parsePostgresKeywordValueConnStr parses a libpq keyword/value connection
// string with the same rules as lib/pq: values may be single-quoted, backslash
// escapes the next character, and a repeated keyword overrides earlier ones.
// On error, the settings parsed so far are returned along with the error.
func parsePostgresKeywordValueConnStr(connStr string) (map[string]string, error) {
	opts := make(map[string]string)
	s := []rune(connStr)
	i := 0
	next := func() (rune, bool) {
		if i >= len(s) {
			return 0, false
		}
		r := s[i]
		i++
		return r, true
	}
	skipSpaces := func() (rune, bool) {
		r, ok := next()
		for ok && unicode.IsSpace(r) {
			r, ok = next()
		}
		return r, ok
	}

	for {
		r, ok := skipSpaces()
		if !ok {
			return opts, nil
		}

		var key, val []rune
		for !unicode.IsSpace(r) && r != '=' {
			key = append(key, r)
			if r, ok = next(); !ok {
				break
			}
		}
		if r != '=' {
			r, ok = skipSpaces()
		}
		if !ok || r != '=' {
			return opts, fmt.Errorf("missing %q after %q in connection string", "=", string(key))
		}

		if r, ok = skipSpaces(); !ok {
			opts[string(key)] = ""
			return opts, nil
		}

		if r != '\'' {
			for !unicode.IsSpace(r) {
				if r == '\\' {
					if r, ok = next(); !ok {
						return opts, errors.New("missing character after backslash in connection string")
					}
				}
				val = append(val, r)
				if r, ok = next(); !ok {
					break
				}
			}
		} else {
		quoted:
			for {
				if r, ok = next(); !ok {
					return opts, errors.New("unterminated quoted value in connection string")
				}
				switch r {
				case '\'':
					break quoted
				case '\\':
					if r, ok = next(); !ok {
						return opts, errors.New("unterminated quoted value in connection string")
					}
				}
				val = append(val, r)
			}
		}

		opts[string(key)] = string(val)
	}
}
