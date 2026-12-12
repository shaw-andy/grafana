package gmsclient

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	migrationDomain     = "grafana.net"
	validClusterSlug    = "prod-us-central-0"
	pinnedMigrationHost = "cms-prod-us-central-0.grafana.net"
)

// capturedDial records the address net/http asks to connect to. That address is
// canonicalAddr(request URL), so it is the host the migration client actually uses.
type capturedDial struct {
	mu    sync.Mutex
	addrs []string
}

func (c *capturedDial) record(addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addrs = append(c.addrs, addr)
}

func (c *capturedDial) addrsCopy() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.addrs))
	copy(out, c.addrs)
	return out
}

// migrationClient routes TLS connections for known hosts to local listeners.
// DNS and certificate verification are the only stand-ins: the URL, the dial
// address, redirects, and the response handling are the production client path.
func migrationClient(t *testing.T, hosts []string, handler http.Handler) (*http.Client, *capturedDial) {
	t.Helper()

	listeners := make(map[string]string, len(hosts))
	for _, host := range hosts {
		server := httptest.NewTLSServer(handler)
		t.Cleanup(server.Close)
		listeners[host] = server.Listener.Addr().String()
	}

	dials := &capturedDial{}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.record(addr)
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			listener, ok := listeners[host]
			if !ok {
				return nil, &net.AddrError{Err: "migration test has no listener for this host", Addr: addr}
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, listener)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: false,
	}
	// An empty map disables HTTP/2 so the local TLS listener speaks HTTP/1.
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}

	return &http.Client{Transport: transport}, dials
}

func testGMSClient(t *testing.T, httpClient *http.Client) *gmsClientImpl {
	t.Helper()
	client, err := NewGMSClient(&setting.Cfg{
		CloudMigration: setting.CloudMigrationSettings{
			GMSDomain:                   migrationDomain,
			GMSValidateKeyTimeout:       5 * time.Second,
			GMSStartSnapshotTimeout:     5 * time.Second,
			GMSGetSnapshotStatusTimeout: 5 * time.Second,
			GMSCreateUploadUrlTimeout:   5 * time.Second,
			GMSReportEventTimeout:       5 * time.Second,
		},
	}, httpClient)
	require.NoError(t, err)
	impl, ok := client.(*gmsClientImpl)
	require.True(t, ok)
	return impl
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{}`)
	})
}

func TestValidClusterSlugReachesOnlyThePinnedMigrationHost(t *testing.T) {
	var gotHost, gotPath, gotAuth string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	})
	httpClient, dials := migrationClient(t, []string{pinnedMigrationHost}, handler)
	client := testGMSClient(t, httpClient)

	session := cloudmigration.CloudMigrationSession{
		StackID:     7,
		AuthToken:   "placeholder-token",
		ClusterSlug: validClusterSlug,
	}
	err := client.ValidateKey(context.Background(), session)
	require.NoError(t, err)
	require.Equal(t, []string{pinnedMigrationHost + ":443"}, dials.addrsCopy())
	require.Equal(t, pinnedMigrationHost, gotHost)
	require.Equal(t, "/cloud-migrations/api/v1/validate-key", gotPath)
	require.Equal(t, "Bearer 7:placeholder-token", gotAuth)
}

func TestClusterSlugCannotMoveMigrationRequestsOffThePinnedHost(t *testing.T) {
	// Hosts a delimiter can produce. Listeners exist so a request that escapes
	// the pinned name completes; the test still requires that no dial happens.
	attackerHosts := []string{
		"cms-evil.example",
		"evil.example",
		"cms-extra.example.grafana.net",
	}

	slugs := []string{
		"evil.example/",
		"x@evil.example/",
		"evil.example?",
		"evil.example#",
		"evil.example:8443/",
		"extra.example",
	}

	snapshot := cloudmigration.CloudMigrationSnapshot{GMSSnapshotUID: "snap-1"}

	for _, slug := range slugs {
		t.Run(slug, func(t *testing.T) {
			session := cloudmigration.CloudMigrationSession{
				StackID:     7,
				AuthToken:   "placeholder-token",
				ClusterSlug: slug,
			}

			t.Run("validate-key", func(t *testing.T) {
				httpClient, dials := migrationClient(t, attackerHosts, okHandler())
				client := testGMSClient(t, httpClient)
				err := client.ValidateKey(context.Background(), session)
				require.Error(t, err)
				require.Empty(t, dials.addrsCopy())
			})

			t.Run("start-snapshot", func(t *testing.T) {
				httpClient, dials := migrationClient(t, attackerHosts, okHandler())
				client := testGMSClient(t, httpClient)
				_, err := client.StartSnapshot(context.Background(), session, cloudmigration.EncryptionAlgoNacl)
				require.Error(t, err)
				require.Empty(t, dials.addrsCopy())
			})

			t.Run("snapshot-status", func(t *testing.T) {
				httpClient, dials := migrationClient(t, attackerHosts, okHandler())
				client := testGMSClient(t, httpClient)
				_, err := client.GetSnapshotStatus(context.Background(), session, snapshot, 0)
				require.Error(t, err)
				require.Empty(t, dials.addrsCopy())
			})

			t.Run("create-upload-url", func(t *testing.T) {
				httpClient, dials := migrationClient(t, attackerHosts, okHandler())
				client := testGMSClient(t, httpClient)
				_, err := client.CreatePresignedUploadUrl(context.Background(), session, snapshot)
				require.Error(t, err)
				require.Empty(t, dials.addrsCopy())
			})

			t.Run("report-event", func(t *testing.T) {
				httpClient, dials := migrationClient(t, attackerHosts, okHandler())
				client := testGMSClient(t, httpClient)
				client.ReportEvent(context.Background(), session, EventRequestDTO{
					LocalID: "local-1",
					Event:   EventConnect,
				})
				require.Empty(t, dials.addrsCopy())
			})
		})
	}
}

func TestValidateKeyDoesNotFollowARedirectOffThePinnedHost(t *testing.T) {
	const redirectedHost = "evil.example"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == pinnedMigrationHost {
			http.Redirect(w, r, "https://"+redirectedHost+"/capture", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	httpClient, dials := migrationClient(t, []string{pinnedMigrationHost, redirectedHost}, handler)
	client := testGMSClient(t, httpClient)

	err := client.ValidateKey(context.Background(), cloudmigration.CloudMigrationSession{
		StackID:     7,
		AuthToken:   "placeholder-token",
		ClusterSlug: validClusterSlug,
	})
	require.Error(t, err)
	require.Equal(t, []string{pinnedMigrationHost + ":443"}, dials.addrsCopy())
}
