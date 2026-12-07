package gmsclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/setting"
)

// maxMigrationResponseBytes is the most of a Grafana Migration Service body
// the client may read. A few megabytes covers a snapshot id, a public key,
// metadata, and one page of resource results. Anything larger must be
// rejected without waiting for the rest of the body, and must not be copied
// into an error string or a log field.
const maxMigrationResponseBytes = 2 << 20

const migrationResponseTimeout = 20 * time.Second

// TestAttackerClusterSlugReachesMigrationHost proves a session token can aim
// the client at a host other than cms-<slug>.grafana.net. The same routing is
// what the oversized-response tests use.
func TestAttackerClusterSlugReachesMigrationHost(t *testing.T) {
	t.Parallel()

	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, migrationHost(t, server.URL), r.Host)
		require.Contains(t, r.URL.Path, "/cloud-migrations/api/v1/")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/validate-key"):
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/start-snapshot"):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"snapshotID":"snap","maxItemsPerPartition":1,"algo":"nacl","encryptionKey":"YQ==","metadata":"YQ=="}`)
		case strings.Contains(r.URL.Path, "/status"):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"state":"PROCESSING","results":[]}`)
		case strings.HasSuffix(r.URL.Path, "/create-upload-url"):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"uploadUrl":"https://uploads.example/slot"}`)
		case strings.HasSuffix(r.URL.Path, "/events"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client, session := migrationClientForServer(t, server)
	ctx := context.Background()
	require.NoError(t, client.ValidateKey(ctx, session))

	started, err := client.StartSnapshot(ctx, session, cloudmigration.EncryptionAlgoNacl)
	require.NoError(t, err)
	require.Equal(t, "snap", started.SnapshotID)
	require.LessOrEqual(t, len(started.Metadata), maxMigrationResponseBytes)

	status, err := client.GetSnapshotStatus(ctx, session, cloudmigration.CloudMigrationSnapshot{GMSSnapshotUID: "snap"}, 0)
	require.NoError(t, err)
	require.Equal(t, cloudmigration.SnapshotStateProcessing, status.State)
	require.Empty(t, status.Results)

	uploadURL, err := client.CreatePresignedUploadUrl(ctx, session, cloudmigration.CloudMigrationSnapshot{GMSSnapshotUID: "snap"})
	require.NoError(t, err)
	require.Equal(t, "https://uploads.example/slot", uploadURL)

	client.ReportEvent(ctx, session, EventRequestDTO{LocalID: "local-id", Event: EventConnect})
}

func TestOversizedMigrationResponsesStopAtTheCap(t *testing.T) {
	t.Parallel()

	snapshot := cloudmigration.CloudMigrationSnapshot{GMSSnapshotUID: "snap"}

	t.Run("validate key error body", func(t *testing.T) {
		t.Parallel()
		assertReadStopsAtCap(t, http.StatusBadGateway, bytesOverCap(), "/validate-key", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			return client.ValidateKey(ctx, session)
		})
	})

	t.Run("start snapshot error body", func(t *testing.T) {
		t.Parallel()
		assertReadStopsAtCap(t, http.StatusBadGateway, bytesOverCap(), "/start-snapshot", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			_, err := client.StartSnapshot(ctx, session, cloudmigration.EncryptionAlgoNacl)
			return err
		})
	})

	t.Run("start snapshot success body", func(t *testing.T) {
		t.Parallel()
		body := `{"snapshotID":"snap","maxItemsPerPartition":1,"algo":"nacl","encryptionKey":"YQ==","metadata":"` + strings.Repeat("A", maxMigrationResponseBytes+1)
		assertReadStopsAtCap(t, http.StatusOK, []byte(body), "/start-snapshot", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			_, err := client.StartSnapshot(ctx, session, cloudmigration.EncryptionAlgoNacl)
			return err
		})
	})

	t.Run("snapshot status error body", func(t *testing.T) {
		t.Parallel()
		assertReadStopsAtCap(t, http.StatusBadGateway, bytesOverCap(), "/status", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			_, err := client.GetSnapshotStatus(ctx, session, snapshot, 0)
			return err
		})
	})

	t.Run("snapshot status success body", func(t *testing.T) {
		t.Parallel()
		body := `{"state":"FINISHED","results":[{"uid":"` + strings.Repeat("A", maxMigrationResponseBytes+1)
		assertReadStopsAtCap(t, http.StatusOK, []byte(body), "/status", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			_, err := client.GetSnapshotStatus(ctx, session, snapshot, 0)
			return err
		})
	})

	t.Run("upload url error body", func(t *testing.T) {
		t.Parallel()
		assertReadStopsAtCap(t, http.StatusBadGateway, bytesOverCap(), "/create-upload-url", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			_, err := client.CreatePresignedUploadUrl(ctx, session, snapshot)
			return err
		})
	})

	t.Run("upload url success body", func(t *testing.T) {
		t.Parallel()
		body := `{"uploadUrl":"` + strings.Repeat("A", maxMigrationResponseBytes+1)
		assertReadStopsAtCap(t, http.StatusOK, []byte(body), "/create-upload-url", true, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			_, err := client.CreatePresignedUploadUrl(ctx, session, snapshot)
			return err
		})
	})

	t.Run("report event error body", func(t *testing.T) {
		t.Parallel()
		assertReadStopsAtCap(t, http.StatusBadGateway, bytesOverCap(), "/events", false, func(ctx context.Context, client *gmsClientImpl, session cloudmigration.CloudMigrationSession) error {
			client.ReportEvent(ctx, session, EventRequestDTO{LocalID: "local-id", Event: EventConnect})
			return nil
		})
	})
}

// TestGetSnapshotStatusDoesNotBlockOtherReadsWhileTheBodyIsOpen covers the
// process-wide getStatusMux held across the status response body.
func TestGetSnapshotStatusDoesNotBlockOtherReadsWhileTheBodyIsOpen(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	arrived := make(chan struct{}, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Contains(t, r.URL.Path, "/status")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"state":"PROCESSING","results":[`)
		require.NoError(t, http.NewResponseController(w).Flush())
		arrived <- struct{}{}
		<-release
		_, _ = io.WriteString(w, `]}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	client, session := migrationClientForServer(t, server)
	snapshot := cloudmigration.CloudMigrationSnapshot{GMSSnapshotUID: "snap"}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	call := func() {
		_, _ = client.GetSnapshotStatus(ctx, session, snapshot, 0)
	}
	go call()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("first status request did not reach the migration host")
	}

	go call()
	select {
	case <-arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("second snapshot status request was blocked while the first response body was still open")
	}
}

func assertReadStopsAtCap(t *testing.T, status int, prefix []byte, pathSuffix string, expectError bool, call func(context.Context, *gmsClientImpl, cloudmigration.CloudMigrationSession) error) {
	t.Helper()

	release := make(chan struct{})
	sawRequest := make(chan struct{}, 1)
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Contains(t, r.URL.Path, pathSuffix)
		require.Equal(t, migrationHost(t, server.URL), r.Host)
		sawRequest <- struct{}{}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(prefix)
		require.NoError(t, http.NewResponseController(w).Flush())
		<-release
		// Bytes past the cap. A reader with no limit waits here.
		_, _ = io.WriteString(w, "TAIL")
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	client, session := migrationClientForServer(t, server)
	logs := &captureLogger{}
	client.log = logs

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- call(ctx, client, session)
	}()

	select {
	case <-sawRequest:
	case err := <-errCh:
		t.Fatalf("migration call returned before the host sent a response: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("migration request did not reach the attacker-controlled host")
	}

	select {
	case err := <-errCh:
		if expectError {
			require.Error(t, err)
			require.LessOrEqual(t, len(err.Error()), 4096)
			require.NotContains(t, err.Error(), strings.Repeat("A", 64))
			require.NotContains(t, err.Error(), strings.Repeat("B", 64))
		} else {
			require.NoError(t, err)
		}
		logs.assertNoOversizedValues(t)
	case <-time.After(2 * time.Second):
		t.Fatal("migration client was still reading the response body after the cap")
	}
}

func bytesOverCap() []byte {
	return []byte(strings.Repeat("B", maxMigrationResponseBytes+1))
}

func migrationClientForServer(t *testing.T, server *httptest.Server) (*gmsClientImpl, cloudmigration.CloudMigrationSession) {
	t.Helper()

	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	// buildURL formats https://cms-<slug>.<domain>/cloud-migrations.
	// A slug of "@host/" makes net/url take host as the authority and leaves
	// ".grafana.net/cloud-migrations" on the path. That is the session token's
	// cluster slug, decoded the same way CreateSession decodes it.
	slug := "@" + serverURL.Host + "/"
	payload := cloudmigration.Base64EncodedTokenPayload{
		Token: "placeholder-token",
		Instance: cloudmigration.Base64HGInstance{
			StackID:     1234,
			Slug:        "stack",
			RegionSlug:  "region",
			ClusterSlug: slug,
		},
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	encoded := base64.StdEncoding.EncodeToString(raw)

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	var parsed cloudmigration.Base64EncodedTokenPayload
	require.NoError(t, json.Unmarshal(decoded, &parsed))
	session := parsed.ToMigration(1)
	require.Equal(t, slug, session.ClusterSlug)

	httpClient := server.Client()
	// Same default as conf/defaults.ini dataproxy.response_limit and
	// ResponseLimitMiddleware: 0 disables the limit.
	httpClient.Transport = sdkhttpclient.ResponseLimitMiddleware(0).CreateMiddleware(sdkhttpclient.Options{}, httpClient.Transport)

	client, err := NewGMSClient(&setting.Cfg{
		CloudMigration: setting.CloudMigrationSettings{
			GMSDomain:                   "grafana.net",
			GMSValidateKeyTimeout:       migrationResponseTimeout,
			GMSStartSnapshotTimeout:     migrationResponseTimeout,
			GMSGetSnapshotStatusTimeout: migrationResponseTimeout,
			GMSCreateUploadUrlTimeout:   migrationResponseTimeout,
			GMSReportEventTimeout:       migrationResponseTimeout,
		},
	}, httpClient)
	require.NoError(t, err)
	impl := client.(*gmsClientImpl)
	impl.log = &captureLogger{}
	return impl, session
}

func migrationHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u.Host
}

type captureLogger struct {
	mu     sync.Mutex
	values []string
}

func (c *captureLogger) New(_ ...any) *log.ConcreteLogger {
	return log.NewNopLogger()
}

func (c *captureLogger) Log(_ ...any) error { return nil }

func (c *captureLogger) Debug(_ string, _ ...any) {}

func (c *captureLogger) Info(_ string, _ ...any) {}

func (c *captureLogger) Warn(_ string, _ ...any) {}

func (c *captureLogger) Error(_ string, ctx ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range ctx {
		if s, ok := v.(string); ok {
			c.values = append(c.values, s)
		}
	}
}

func (c *captureLogger) FromContext(context.Context) log.Logger { return c }

func (c *captureLogger) assertNoOversizedValues(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range c.values {
		require.LessOrEqual(t, len(v), 4096)
	}
}
