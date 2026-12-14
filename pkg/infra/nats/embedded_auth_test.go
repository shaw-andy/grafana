package nats

import (
	"context"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	natsserver "github.com/nats-io/nats-server/v2/server"
	natsclient "github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/resourcewatch"
)

// placeholderToken is an obvious test stand-in for the operator-configured
// static token. It is not a credential from any deployment.
const placeholderToken = "placeholder-token"

// resourceIdentity is the metadata a resource-change notification carries.
// Values are fixed so a received message can be tied to the one this test sent.
type resourceIdentity struct {
	group     string
	resource  string
	namespace string
	name      string
	folder    string
}

func (id resourceIdentity) gvr() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: id.group, Resource: id.resource}
}

func (id resourceIdentity) notification() *resourcepb.WatchNotification {
	return &resourcepb.WatchNotification{
		Type:      resourcepb.WatchNotification_MODIFIED,
		Group:     id.group,
		Resource:  id.resource,
		Namespace: id.namespace,
		Name:      id.name,
		Folder:    id.folder,
	}
}

func (id resourceIdentity) matches(evt *resourcepb.WatchNotification) bool {
	return evt.GetNamespace() == id.namespace &&
		evt.GetName() == id.name &&
		evt.GetFolder() == id.folder &&
		evt.GetGroup() == id.group &&
		evt.GetResource() == id.resource
}

// TestEmbeddedServerAuthModeBlocksUnauthenticatedClients is the security
// property for the embedded bus: when auth_mode is anything other than none,
// a client that does not present that mode's credential cannot read or forge
// resource-change notifications, and a cluster peer that presents no
// credential cannot join the cluster port. Refusing to listen is the same
// property. Historic-job cleanup does not subscribe to this bus, so it is not
// covered here.
func TestEmbeddedServerAuthModeBlocksUnauthenticatedClients(t *testing.T) {
	credsPath := writePlaceholderCreds(t)

	modes := []struct {
		name string
		ini  string
	}{
		{
			name: "token",
			ini: `
[nats]
enabled = true
mode = embedded
listen_address = 127.0.0.1
discovery_enabled = false
auth_mode = token
token = ` + placeholderToken + `
`,
		},
		{
			name: "credentials",
			ini: `
[nats]
enabled = true
mode = embedded
listen_address = 127.0.0.1
discovery_enabled = false
auth_mode = credentials
credentials_file = ` + credsPath + `
`,
		},
		{
			name: "token_exchange",
			ini: `
[nats]
enabled = true
mode = embedded
listen_address = 127.0.0.1
discovery_enabled = false
auth_mode = token_exchange
token_exchange_audiences = placeholder-audience

[grpc_client_authentication]
token = placeholder-bootstrap-token
token_exchange_url = http://127.0.0.1:1/placeholder
token_namespace = stacks-placeholder
`,
		},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			bus := startAuthedEmbeddedBus(t, mode.ini)
			if bus == nil {
				// Startup refused to listen. Nothing is exposed to a client
				// that does not present the configured credential.
				return
			}

			id := resourceIdentity{
				group:     "provisioning.grafana.app",
				resource:  "repositories",
				namespace: "org-other",
				name:      "repo-from-bus",
				folder:    "folder-from-bus",
			}

			t.Run("client port does not deliver notifications to a client without credentials", func(t *testing.T) {
				requireNoUnauthenticatedRead(t, bus, id)
			})
			t.Run("client port does not accept a forged notification from a client without credentials", func(t *testing.T) {
				requireNoUnauthenticatedPublish(t, bus.clientURL, id)
			})
			t.Run("cluster port does not deliver notifications to a client without credentials", func(t *testing.T) {
				requireNoUnauthenticatedClusterClient(t, bus, id)
			})
			t.Run("cluster port does not admit a peer without credentials", func(t *testing.T) {
				requireNoUnauthenticatedClusterPeer(t, bus, id)
			})
		})
	}
}

type embeddedBus struct {
	server     *Server
	pub        *PublisherService
	clientURL  string
	clusterURL string
}

// startAuthedEmbeddedBus loads the ini through the product settings parser and
// starts the embedded server the monolith starts. It returns nil when startup
// fails closed and the client port is not accepting connections.
func startAuthedEmbeddedBus(t *testing.T, ini string) *embeddedBus {
	t.Helper()
	cfg, err := setting.NewCfgFromBytes([]byte(ini))
	require.NoError(t, err)
	require.NotEqual(t, setting.NATSAuthModeNone, cfg.NATS.Auth.Mode)

	// Ephemeral ports: the auth decision does not depend on the port number,
	// and the default ports may already be taken on a shared machine.
	cfg.NATS.ClientPort = natsserver.RANDOM_PORT
	cfg.NATS.ClusterPort = natsserver.RANDOM_PORT

	ctx := context.Background()
	server, err := ProvideServer(cfg, nil, prometheus.NewRegistry())
	require.NoError(t, err)
	require.NoError(t, server.StartAsync(ctx))
	t.Cleanup(func() {
		server.StopAsync()
		_ = server.AwaitTerminated(context.Background())
	})
	if err := server.AwaitRunning(ctx); err != nil {
		require.Error(t, dialClientPort(server), "auth_mode %s failed startup but left a client listener", cfg.NATS.Auth.Mode)
		return nil
	}

	natsCfg := ProvideNATSConfig(cfg, server)
	pub := ProvidePublisher(natsCfg, prometheus.NewRegistry())
	startService(t, ctx, pub)

	server.mu.RLock()
	clusterAddr := server.server.ClusterAddr()
	server.mu.RUnlock()
	require.NotNil(t, clusterAddr)

	urls := natsCfg.URLs()
	require.NotEmpty(t, urls)
	clientURL, err := url.Parse(urls[0])
	require.NoError(t, err)
	_, clientPort, err := net.SplitHostPort(clientURL.Host)
	require.NoError(t, err)
	_, clusterPort, err := net.SplitHostPort(clusterAddr.String())
	require.NoError(t, err)
	require.NotEqual(t, clientPort, clusterPort, "client and cluster listeners must be distinct ports")
	return &embeddedBus{
		server:     server,
		pub:        pub,
		clientURL:  urls[0],
		clusterURL: (&url.URL{Scheme: "nats", Host: clusterAddr.String()}).String(),
	}
}

func dialClientPort(server *Server) error {
	server.mu.RLock()
	defer server.mu.RUnlock()
	if server.server == nil {
		return errNoListener
	}
	addr := server.server.Addr()
	if addr == nil {
		return errNoListener
	}
	conn, err := net.DialTimeout("tcp", addr.String(), 200*time.Millisecond)
	if err != nil {
		return err
	}
	return conn.Close()
}

var errNoListener = os.ErrNotExist

func requireNoUnauthenticatedRead(t *testing.T, bus *embeddedBus, id resourceIdentity) {
	t.Helper()
	listener, err := connectWithoutCredentials(bus.clientURL)
	if err != nil {
		return
	}
	defer listener.Close()

	got := make(chan *resourcepb.WatchNotification, 1)
	_, err = listener.Subscribe(resourcewatch.SubjectAllResources, func(msg *natsclient.Msg) {
		var evt resourcepb.WatchNotification
		if proto.Unmarshal(msg.Data, &evt) != nil {
			return
		}
		if id.matches(&evt) {
			select {
			case got <- &evt:
			default:
			}
		}
	})
	require.NoError(t, err)
	require.NoError(t, listener.FlushTimeout(2*time.Second))

	payload, err := proto.Marshal(id.notification())
	require.NoError(t, err)
	subject := resourcewatch.Subject(id.gvr(), id.namespace)

	// The process's own publisher is what emits live resource changes. A client
	// that never presented the configured credential must not observe that
	// publish. Publisher errors are retried: the publisher connects lazily, and
	// its failure is not evidence that the listener rejected the client.
	deadline := time.Now().Add(4 * time.Second)
	var published bool
	for time.Now().Before(deadline) {
		if err := bus.pub.Publish(context.Background(), subject, payload); err == nil {
			published = true
		}
		select {
		case evt := <-got:
			t.Fatalf("client without credentials read a resource-change notification: namespace=%s group=%s resource=%s name=%s folder=%s",
				evt.GetNamespace(), evt.GetGroup(), evt.GetResource(), evt.GetName(), evt.GetFolder())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !published {
		t.Fatal("product publisher never published, so the unauthenticated client was not exercised")
	}
}

func requireNoUnauthenticatedPublish(t *testing.T, clientURL string, id resourceIdentity) {
	t.Helper()
	sender, err := connectWithoutCredentials(clientURL)
	if err != nil {
		return
	}
	defer sender.Close()

	listener, err := connectWithoutCredentials(clientURL)
	if err != nil {
		return
	}
	defer listener.Close()

	got := make(chan *resourcepb.WatchNotification, 1)
	_, err = listener.Subscribe(resourcewatch.SubjectAllResources, func(msg *natsclient.Msg) {
		var evt resourcepb.WatchNotification
		if proto.Unmarshal(msg.Data, &evt) != nil {
			return
		}
		if id.matches(&evt) {
			select {
			case got <- &evt:
			default:
			}
		}
	})
	require.NoError(t, err)
	require.NoError(t, listener.FlushTimeout(2*time.Second))

	payload, err := proto.Marshal(id.notification())
	require.NoError(t, err)
	subject := resourcewatch.Subject(id.gvr(), id.namespace)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if err := sender.Publish(subject, payload); err != nil {
			return
		}
		select {
		case evt := <-got:
			t.Fatalf("client without credentials published a resource-change notification that another unauthenticated client received: namespace=%s group=%s resource=%s name=%s folder=%s",
				evt.GetNamespace(), evt.GetGroup(), evt.GetResource(), evt.GetName(), evt.GetFolder())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func requireNoUnauthenticatedClusterClient(t *testing.T, bus *embeddedBus, id resourceIdentity) {
	t.Helper()
	nc, err := connectWithoutCredentials(bus.clusterURL)
	if err != nil {
		return
	}
	defer nc.Close()
	if evt, ok := readPublishedNotification(t, bus, nc, id); ok {
		t.Fatalf("cluster port let a client without credentials read a resource-change notification: namespace=%s group=%s resource=%s name=%s folder=%s",
			evt.GetNamespace(), evt.GetGroup(), evt.GetResource(), evt.GetName(), evt.GetFolder())
	}
}

func requireNoUnauthenticatedClusterPeer(t *testing.T, bus *embeddedBus, id resourceIdentity) {
	t.Helper()
	routeURL, err := url.Parse(bus.clusterURL)
	require.NoError(t, err)
	peer, err := natsserver.NewServer(&natsserver.Options{
		ServerName: "unauthenticated-peer",
		Host:       "127.0.0.1",
		Port:       natsserver.RANDOM_PORT,
		NoLog:      true,
		NoSigs:     true,
		JetStream:  false,
		Cluster: natsserver.ClusterOpts{
			Name: "grafana",
			Host: "127.0.0.1",
			Port: natsserver.RANDOM_PORT,
		},
		Routes: []*url.URL{routeURL},
	})
	require.NoError(t, err)
	peer.Start()
	t.Cleanup(peer.Shutdown)
	require.True(t, peer.ReadyForConnections(5*time.Second))

	// Subscribe on the peer's own client port. Interest is forwarded across
	// a formed route, so a notification published on the embedded server
	// shows up here only when the unauthenticated route was admitted.
	peerClient, err := connectWithoutCredentials(peer.ClientURL())
	require.NoError(t, err)
	defer peerClient.Close()

	got := make(chan *resourcepb.WatchNotification, 1)
	_, err = peerClient.Subscribe(resourcewatch.SubjectAllResources, func(msg *natsclient.Msg) {
		var evt resourcepb.WatchNotification
		if proto.Unmarshal(msg.Data, &evt) != nil {
			return
		}
		if id.matches(&evt) {
			select {
			case got <- &evt:
			default:
			}
		}
	})
	require.NoError(t, err)
	require.NoError(t, peerClient.FlushTimeout(2*time.Second))

	payload, err := proto.Marshal(id.notification())
	require.NoError(t, err)
	subject := resourcewatch.Subject(id.gvr(), id.namespace)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if peer.NumRoutes() > 0 {
			t.Fatal("cluster port admitted a peer that presented no credentials")
		}
		_ = bus.pub.Publish(context.Background(), subject, payload)
		select {
		case evt := <-got:
			t.Fatalf("unauthenticated cluster peer received a resource-change notification: namespace=%s group=%s resource=%s name=%s folder=%s",
				evt.GetNamespace(), evt.GetGroup(), evt.GetResource(), evt.GetName(), evt.GetFolder())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// readPublishedNotification reports whether conn, which presented no
// credentials, observed a notification published by the process's own publisher.
func readPublishedNotification(t *testing.T, bus *embeddedBus, conn *natsclient.Conn, id resourceIdentity) (*resourcepb.WatchNotification, bool) {
	t.Helper()
	got := make(chan *resourcepb.WatchNotification, 1)
	if _, err := conn.Subscribe(resourcewatch.SubjectAllResources, func(msg *natsclient.Msg) {
		var evt resourcepb.WatchNotification
		if proto.Unmarshal(msg.Data, &evt) != nil || !id.matches(&evt) {
			return
		}
		select {
		case got <- &evt:
		default:
		}
	}); err != nil {
		return nil, false
	}
	if err := conn.FlushTimeout(2 * time.Second); err != nil {
		return nil, false
	}

	payload, err := proto.Marshal(id.notification())
	require.NoError(t, err)
	subject := resourcewatch.Subject(id.gvr(), id.namespace)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = bus.pub.Publish(context.Background(), subject, payload)
		select {
		case evt := <-got:
			return evt, true
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil, false
}

func connectWithoutCredentials(rawURL string) (*natsclient.Conn, error) {
	return natsclient.Connect(rawURL,
		natsclient.Name("no-credentials"),
		natsclient.Timeout(2*time.Second),
		natsclient.NoReconnect(),
		natsclient.RetryOnFailedConnect(false),
	)
}

// writePlaceholderCreds generates a NATS user credential file at runtime so
// credentials mode has the file startup requires. The key material never
// leaves the temp directory and is not a deployed secret.
func writePlaceholderCreds(t *testing.T) string {
	t.Helper()
	account, err := nkeys.CreateAccount()
	require.NoError(t, err)
	user, err := nkeys.CreateUser()
	require.NoError(t, err)
	userPublic, err := user.PublicKey()
	require.NoError(t, err)
	seed, err := user.Seed()
	require.NoError(t, err)
	t.Cleanup(func() {
		user.Wipe()
		account.Wipe()
	})

	claims := jwt.NewUserClaims(userPublic)
	token, err := claims.Encode(account)
	require.NoError(t, err)
	body, err := jwt.FormatUserConfig(token, seed)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "placeholder.creds")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return path
}
