package vector

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lib/pq"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/util/xorm"
)

// tlsSSLModes are the pq sslmodes that never connect without TLS.
var tlsSSLModes = []pq.SSLMode{pq.SSLModeRequire, pq.SSLModeVerifyCA, pq.SSLModeVerifyFull}

func ProvideVectorBackend(cfg *setting.Cfg) (VectorBackend, error) {
	return InitVectorBackend(context.Background(), cfg, true)
}

func InitVectorBackend(ctx context.Context, cfg *setting.Cfg, ownsSchema bool) (VectorBackend, error) {
	if !cfg.EnableVectorBackend {
		return nil, nil
	}
	if cfg.VectorDBHost == "" {
		return nil, fmt.Errorf("vector backend is enabled but [database_vector] db_host is not set")
	}

	logger := log.New("vector-db")

	pqCfg, err := vectorDBConfig(cfg)
	if err != nil {
		return nil, err
	}

	// Connections are opened from the validated config, never by re-parsing a
	// connection string, so the checked sslmode is the one that is used.
	connector, err := pq.NewConnectorConfig(pqCfg)
	if err != nil {
		return nil, fmt.Errorf("open vector database: %w", err)
	}
	sqlDB := sql.OpenDB(connector)
	// The migrator derives its advisory lock key from an unquoted dbname=.
	engine, err := xorm.NewEngineWithDB("postgres", "dbname="+pqCfg.Database, sqlDB)
	if err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("open vector database: %w", err)
	}

	if ownsSchema {
		logger.Info("Running vector database migrations")
		if err := MigrateVectorStore(ctx, engine, cfg); err != nil {
			return nil, fmt.Errorf("migrate vector database: %w", err)
		}
	} else {
		logger.Info("Skipping vector database migrations")
	}

	database := dbimpl.NewDB(engine.DB().DB, engine.Dialect().DriverName())

	// Pass the engine as the GC keep-alive — without this the local
	// `engine` goes out of scope when this function returns, and xorm's
	// finalizer eventually closes the underlying *sql.DB while the
	// backfiller / promoter are still using it.
	return NewPgvectorBackend(ctx, database, cfg.VectorPromotionThreshold, cfg.VectorPromoterInterval, ownsSchema, engine), nil
}

// vectorDBConfig parses the [database_vector] settings and refuses any
// resulting config that could carry the session without TLS.
func vectorDBConfig(cfg *setting.Cfg) (pq.Config, error) {
	connStr := strings.Join([]string{
		"host=" + quoteConnValue(cfg.VectorDBHost),
		"port=" + quoteConnValue(cfg.VectorDBPort),
		"dbname=" + quoteConnValue(cfg.VectorDBName),
		"user=" + quoteConnValue(cfg.VectorDBUser),
		"password=" + quoteConnValue(cfg.VectorDBPassword),
		"sslmode=" + quoteConnValue(cfg.VectorDBSSLMode),
	}, " ")

	pqCfg, err := pq.NewConfig(connStr)
	if err != nil {
		return pq.Config{}, fmt.Errorf("invalid [database_vector] connection settings: %w", err)
	}

	if !slices.Contains(tlsSSLModes, pqCfg.SSLMode) && !isUnixSocketOnly(pqCfg) && !cfg.VectorDBAllowInsecureSSLMode {
		return pq.Config{}, fmt.Errorf(
			"[database_vector] connection would use sslmode %q, which does not require TLS; set db_sslmode to require, verify-ca or verify-full, or set db_allow_insecure_sslmode = true",
			pqCfg.SSLMode)
	}
	return pqCfg, nil
}

// isUnixSocketOnly reports whether every connection target is a local unix
// socket. pq disables TLS for a whole config when its first host is a socket,
// so a config that also lists network hosts must not be treated as local.
func isUnixSocketOnly(c pq.Config) bool {
	if len(c.Multi) > 0 || c.Hostaddr != (netip.Addr{}) {
		return false
	}
	return filepath.IsAbs(c.Host) || strings.HasPrefix(c.Host, "@")
}

// quoteConnValue quotes a value for a key=value connection string so it is
// always read back as a single value, whatever characters it contains.
func quoteConnValue(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}
