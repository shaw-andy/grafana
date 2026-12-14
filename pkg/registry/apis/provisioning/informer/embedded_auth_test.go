package informer

import (
	"context"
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	provisioningapis "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/generated/clientset/versioned/fake"
	"github.com/grafana/grafana/pkg/infra/nats"
	"github.com/grafana/grafana/pkg/setting"
	usinformer "github.com/grafana/grafana/pkg/storage/unified/informer"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/resourcewatch"
)

// placeholderToken is an obvious test stand-in for the operator-configured
// static token. It is not a credential from any deployment.
const placeholderToken = "placeholder-token"

// TestUnauthenticatedClientCannotDriveProvisioningInformers is the exploit
// outcome for the embedded bus. With auth_mode set to token, credentials, or
// token exchange, a NATS client that presents none of that material must not
// be able to publish a resource-change notification that the repository, job,
// or connection informer delivers as a live event. Those deliveries are what
// the repository controller, job driver, and connection controller enqueue for
// reconcile. Historic jobs do not subscribe to the bus, so they are not covered.
func TestUnauthenticatedClientCannotDriveProvisioningInformers(t *testing.T) {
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
			clientURL, sub := startEmbeddedSubscriber(t, mode.ini)
			if clientURL == "" {
				return
			}

			recorder := &typeRecorder{}
			stop := make(chan struct{})
			t.Cleanup(func() { close(stop) })

			kinds := []struct {
				name string
				gvr  schema.GroupVersionResource
				inf  *usinformer.Informer
			}{
				{
					name: "repository",
					gvr:  provisioningapis.RepositoryResourceInfo.GroupVersionResource(),
					inf:  NewRepositoryInformer(sub, fake.NewClientset(), "", time.Hour, usinformer.NewStore()),
				},
				{
					name: "job",
					gvr:  provisioningapis.JobResourceInfo.GroupVersionResource(),
					inf:  NewJobInformer(sub, fake.NewClientset(), "", time.Hour, usinformer.NewStore(), nil),
				},
				{
					name: "connection",
					gvr:  provisioningapis.ConnectionResourceInfo.GroupVersionResource(),
					inf:  NewConnectionInformer(sub, fake.NewClientset(), "", time.Hour, usinformer.NewStore()),
				},
			}
			for _, kind := range kinds {
				_, err := kind.inf.AddEventHandler(recorder)
				require.NoError(t, err)
				go kind.inf.Run(stop)
			}
			for _, kind := range kinds {
				require.Eventually(t, kind.inf.HasSynced, 15*time.Second, 20*time.Millisecond)
			}

			sender, err := connectWithoutCredentials(clientURL)
			if err != nil {
				return
			}
			defer sender.Close()

			for _, kind := range kinds {
				namespace := "org-other"
				name := "forged-" + kind.name
				subject := resourcewatch.Subject(kind.gvr, namespace)
				payload, err := proto.Marshal(&resourcepb.WatchNotification{
					Type:      resourcepb.WatchNotification_ADDED,
					Group:     kind.gvr.Group,
					Resource:  kind.gvr.Resource,
					Namespace: namespace,
					Name:      name,
					Folder:    "folder-from-bus",
				})
				require.NoError(t, err)

				deadline := time.Now().Add(4 * time.Second)
				for time.Now().Before(deadline) {
					if err := sender.Publish(subject, payload); err != nil {
						// The client port rejected the publish. This kind cannot
						// be driven by a client that presented no credentials.
						break
					}
					if got := recorder.matching(namespace, name); got != nil {
						t.Errorf("client without credentials drove the %s informer to deliver namespace=%s name=%s (%T)",
							kind.name, namespace, name, got)
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
		})
	}
}

func (r *typeRecorder) matching(namespace, name string) any {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, obj := range r.objs {
		meta, ok := obj.(metav1.Object)
		if ok && meta.GetNamespace() == namespace && meta.GetName() == name {
			return obj
		}
	}
	return nil
}

// startEmbeddedSubscriber starts the embedded server and the subscriber the
// provisioning informers use. An empty client URL means startup refused to
// listen.
func startEmbeddedSubscriber(t *testing.T, ini string) (string, nats.Subscriber) {
	t.Helper()
	cfg, err := setting.NewCfgFromBytes([]byte(ini))
	require.NoError(t, err)
	require.NotEqual(t, setting.NATSAuthModeNone, cfg.NATS.Auth.Mode)
	cfg.NATS.ClientPort = natsserver.RANDOM_PORT
	cfg.NATS.ClusterPort = natsserver.RANDOM_PORT

	ctx := context.Background()
	server, err := nats.ProvideServer(cfg, nil, prometheus.NewRegistry())
	require.NoError(t, err)
	require.NoError(t, server.StartAsync(ctx))
	t.Cleanup(func() {
		server.StopAsync()
		_ = server.AwaitTerminated(context.Background())
	})
	if err := server.AwaitRunning(ctx); err != nil {
		return "", nil
	}

	natsCfg := nats.ProvideNATSConfig(cfg, server)
	sub := nats.ProvideSubscriber(natsCfg, prometheus.NewRegistry())
	require.NoError(t, sub.StartAsync(ctx))
	require.NoError(t, sub.AwaitRunning(ctx))
	t.Cleanup(func() {
		sub.StopAsync()
		_ = sub.AwaitTerminated(context.Background())
	})

	urls := natsCfg.URLs()
	require.NotEmpty(t, urls)
	return urls[0], sub
}

func connectWithoutCredentials(rawURL string) (*natsclient.Conn, error) {
	return natsclient.Connect(rawURL,
		natsclient.Name("no-credentials"),
		natsclient.Timeout(2*time.Second),
		natsclient.NoReconnect(),
		natsclient.RetryOnFailedConnect(false),
	)
}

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
