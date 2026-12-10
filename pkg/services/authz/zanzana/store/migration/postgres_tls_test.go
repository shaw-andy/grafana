package migration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/lib/pq"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
)

const placeholderPassword = "placeholder"

// postgresWireProbe accepts PostgreSQL startup connections and records whether
// the client asked for TLS before sending a cleartext password message.
type postgresWireProbe struct {
	ln        net.Listener
	tls       atomic.Bool
	cleartext atomic.Bool
	conns     atomic.Int32
}

func startPostgresWireProbe(t *testing.T) *postgresWireProbe {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &postgresWireProbe{ln: ln}
	go p.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *postgresWireProbe) addr() string {
	return p.ln.Addr().String()
}

func (p *postgresWireProbe) reset() {
	p.tls.Store(false)
	p.cleartext.Store(false)
	p.conns.Store(0)
}

func (p *postgresWireProbe) serve() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.handle(conn)
		_ = conn.Close()
	}
}

func (p *postgresWireProbe) handle(conn net.Conn) {
	p.conns.Add(1)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(hdr)
	if n < 4 || n > 8192 {
		return
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}
	// pgx startTLS and lib/pq both send int32(8), int32(80877103) before any
	// startup or password message when the effective sslmode uses TLS.
	if n == 8 && binary.BigEndian.Uint32(body) == 80877103 {
		p.tls.Store(true)
		_, _ = conn.Write([]byte{'N'})
		return
	}

	// Cleartext startup. Ask for a cleartext password the way Postgres does
	// (AuthenticationCleartextPassword) and record only that a password
	// message arrived, not its contents.
	msg, err := (&pgproto3.AuthenticationCleartextPassword{}).Encode(nil)
	if err != nil {
		return
	}
	if _, err := conn.Write(msg); err != nil {
		return
	}
	var pre [5]byte
	if _, err := io.ReadFull(conn, pre[:]); err != nil {
		return
	}
	if pre[0] != 'p' {
		return
	}
	p.cleartext.Store(true)
	ln := binary.BigEndian.Uint32(pre[1:])
	if ln > 4 {
		_, _ = io.CopyN(io.Discard, conn, int64(ln-4))
	}
}

func shippedSSLMode(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	defaults := filepath.Join(filepath.Dir(file), "../../../../../../conf/defaults.ini")
	f, err := ini.Load(defaults)
	require.NoError(t, err)
	mode := f.Section("database").Key("ssl_mode").String()
	require.Equal(t, "disable", mode)
	return mode
}

func databaseConfigFromURL(t *testing.T, host, user, password, rawQuery, sslMode string) *sqlstore.DatabaseConfig {
	t.Helper()
	cfg := setting.NewCfg()
	sec, err := cfg.Raw.NewSection("database")
	require.NoError(t, err)
	u := &url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(user, password),
		Host:     host,
		Path:     "/grafanadb",
		RawQuery: rawQuery,
	}
	_, err = sec.NewKey("url", u.String())
	require.NoError(t, err)
	_, err = sec.NewKey("ssl_mode", sslMode)
	require.NoError(t, err)
	dbCfg, err := sqlstore.NewDatabaseConfig(cfg, nil)
	require.NoError(t, err)
	require.Equal(t, "postgres", dbCfg.Type)
	return dbCfg
}

func pingDriver(t *testing.T, driver, dsn string) {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = db.PingContext(ctx)
}

func pingMigrationURI(t *testing.T, uri string) {
	t.Helper()
	// Same driver name migrate.RunMigrations passes to goose for postgres.
	db, err := goose.OpenDBWithDriver("pgx", uri)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = db.PingContext(ctx)
}

func requireTLSWithoutCleartextPassword(t *testing.T, p *postgresWireProbe) {
	t.Helper()
	require.Greater(t, p.conns.Load(), int32(0), "client did not connect")
	require.False(t, p.cleartext.Load(), "client sent the database password before TLS")
	require.True(t, p.tls.Load(), "client did not request TLS")
}

func TestOpenFGAPostgresMigrationKeepsDatabaseURLTLSOnTheWire(t *testing.T) {
	sslMode := shippedSSLMode(t)
	cases := []struct {
		name     string
		query    string
		wantMode pq.SSLMode
	}{
		{name: "require", query: "sslmode=require", wantMode: pq.SSLModeRequire},
		{name: "verify-full", query: "sslmode=verify-full", wantMode: pq.SSLModeVerifyFull},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := startPostgresWireProbe(t)
			dbCfg := databaseConfigFromURL(t, probe.addr(), "dbuser", placeholderPassword, tc.query, sslMode)

			main, err := pq.NewConfig(dbCfg.ConnectionString)
			require.NoError(t, err)
			require.Equal(t, tc.wantMode, main.SSLMode)
			if main.Password != placeholderPassword {
				t.Fatal("main connection string did not keep the configured database password")
			}

			pingDriver(t, "postgres", dbCfg.ConnectionString)
			requireTLSWithoutCleartextPassword(t, probe)

			probe.reset()
			// Run builds this URL and passes it to the OpenFGA migrator for postgres.
			pingMigrationURI(t, constructPostgresConnStrForOpenFGA(dbCfg))
			requireTLSWithoutCleartextPassword(t, probe)
		})
	}
}

func TestOpenFGAPostgresMigrationKeepsConnectionStringTLSOnTheWire(t *testing.T) {
	sslMode := shippedSSLMode(t)
	probe := startPostgresWireProbe(t)
	host, port, err := net.SplitHostPort(probe.addr())
	require.NoError(t, err)

	cfg := setting.NewCfg()
	sec, err := cfg.Raw.NewSection("database")
	require.NoError(t, err)
	_, err = sec.NewKey("type", "postgres")
	require.NoError(t, err)
	_, err = sec.NewKey("host", host)
	require.NoError(t, err)
	_, err = sec.NewKey("port", port)
	require.NoError(t, err)
	_, err = sec.NewKey("name", "grafanadb")
	require.NoError(t, err)
	_, err = sec.NewKey("user", "dbuser")
	require.NoError(t, err)
	_, err = sec.NewKey("password", placeholderPassword)
	require.NoError(t, err)
	_, err = sec.NewKey("ssl_mode", sslMode)
	require.NoError(t, err)
	connStr := "user=dbuser password=" + placeholderPassword + " host=" + host + " port=" + port + " dbname=grafanadb sslmode=require"
	_, err = sec.NewKey("connection_string", connStr)
	require.NoError(t, err)

	dbCfg, err := sqlstore.NewDatabaseConfig(cfg, nil)
	require.NoError(t, err)
	require.Equal(t, connStr, dbCfg.ConnectionString)

	main, err := pq.NewConfig(dbCfg.ConnectionString)
	require.NoError(t, err)
	require.Equal(t, pq.SSLModeRequire, main.SSLMode)

	pingDriver(t, "postgres", dbCfg.ConnectionString)
	requireTLSWithoutCleartextPassword(t, probe)

	probe.reset()
	pingMigrationURI(t, constructPostgresConnStrForOpenFGA(dbCfg))
	requireTLSWithoutCleartextPassword(t, probe)
}

func TestOpenFGAPostgresMigrationURLPreservesCredentialsAndCertificateParams(t *testing.T) {
	sslMode := shippedSSLMode(t)
	caPath, certPath, keyPath := writeTLSMaterial(t)
	const user = "dbuser"
	// Slash is not a valid raw userinfo character, so the migration URL has to
	// encode the password or the driver rejects it.
	const password = "placeholder/value"
	query := url.Values{}
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", caPath)
	query.Set("sslcert", certPath)
	query.Set("sslkey", keyPath)

	dbCfg := databaseConfigFromURL(t, "db.example:5432", user, password, query.Encode(), sslMode)
	main, err := pq.NewConfig(dbCfg.ConnectionString)
	if err != nil {
		t.Fatal("main connection string was rejected")
	}
	require.Equal(t, pq.SSLModeVerifyFull, main.SSLMode)
	require.Equal(t, caPath, main.SSLRootCert)
	require.Equal(t, certPath, main.SSLCert)
	require.Equal(t, keyPath, main.SSLKey)
	if main.Password != password {
		t.Fatal("main connection string did not keep the configured database password")
	}

	parsed, err := pgx.ParseConfig(constructPostgresConnStrForOpenFGA(dbCfg))
	if err != nil {
		t.Fatal("migration URL was not a usable postgres URL for the configured user, password, and TLS settings")
	}
	if parsed.Password != password {
		t.Fatal("migration URL did not keep the configured database password")
	}
	require.NotNil(t, parsed.TLSConfig)
	require.False(t, parsed.TLSConfig.InsecureSkipVerify)
	require.Equal(t, "db.example", parsed.TLSConfig.ServerName)
	require.NotNil(t, parsed.TLSConfig.RootCAs)
	require.NotEmpty(t, parsed.TLSConfig.Certificates)
	require.Equal(t, "db.example", parsed.Host)
	require.Equal(t, uint16(5432), parsed.Port)
	require.Equal(t, "grafanadb", parsed.Database)
	require.Equal(t, user, parsed.User)
}

func TestOpenFGAPostgresMigrationKeywordFallbackKeepsTrailingSSLMode(t *testing.T) {
	probe := startPostgresWireProbe(t)
	host, port, err := net.SplitHostPort(probe.addr())
	require.NoError(t, err)
	dbCfg := &sqlstore.DatabaseConfig{
		Type:             "postgres",
		ConnectionString: "user=dbuser password=" + placeholderPassword + " host=" + host + " port=" + port + " dbname=grafanadb sslmode=disable sslmode=require",
	}
	pingMigrationURI(t, constructPostgresConnStrForOpenFGA(dbCfg))
	requireTLSWithoutCleartextPassword(t, probe)
}

func TestOpenFGAPostgresMigrationKeepsExplicitSSLMode(t *testing.T) {
	probe := startPostgresWireProbe(t)
	dbCfg := databaseConfigFromURL(t, probe.addr(), "dbuser", placeholderPassword, "", "require")
	main, err := pq.NewConfig(dbCfg.ConnectionString)
	require.NoError(t, err)
	require.Equal(t, pq.SSLModeRequire, main.SSLMode)

	pingMigrationURI(t, constructPostgresConnStrForOpenFGA(dbCfg))
	requireTLSWithoutCleartextPassword(t, probe)
}

func writeTLSMaterial(t *testing.T) (caPath, certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "db.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"db.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	caPath = filepath.Join(dir, "ca.pem")
	certPath = filepath.Join(dir, "client.pem")
	keyPath = filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(caPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	return caPath, certPath, keyPath
}
