package notifier

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-openapi/strfmt"
	"github.com/gogo/protobuf/proto"
	"github.com/matttproud/golang_protobuf_extensions/pbutil"
	"github.com/prometheus/alertmanager/silence/silencepb"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	amv2 "github.com/prometheus/alertmanager/api/v2/models"

	alertingClusterPB "github.com/grafana/alerting/cluster/clusterpb"
	dstls "github.com/grafana/dskit/crypto/tls"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	fake_secrets "github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/setting"
)

// redisPasswordPlaceholder is not a credential. It is a fixed stand-in so tests
// can tell a configured Redis password apart from the empty default.
const redisPasswordPlaceholder = "placeholder-not-a-secret"

const redisHAPrefix = "ha-test"

func TestHARedisRejectsAddressWithoutPasswordAndTLS(t *testing.T) {
	t.Run("address only", func(t *testing.T) {
		mr := startPlainRedis(t)
		err := setupRedisClustering(t, mr.Addr(), "", false, dstls.ClientConfig{})
		require.Error(t, err)
	})

	t.Run("password without tls", func(t *testing.T) {
		mr := startPlainRedis(t)
		err := setupRedisClustering(t, mr.Addr(), redisPasswordPlaceholder, false, dstls.ClientConfig{})
		require.Error(t, err)
	})

	t.Run("tls without password", func(t *testing.T) {
		mr, tlsCfg := startTLSRedis(t, "")
		err := setupRedisClustering(t, mr.Addr(), "", true, tlsCfg)
		require.Error(t, err)
	})

	t.Run("password and tls", func(t *testing.T) {
		mr, tlsCfg := startTLSRedis(t, redisPasswordPlaceholder)
		err := setupRedisClustering(t, mr.Addr(), redisPasswordPlaceholder, true, tlsCfg)
		require.NoError(t, err)
	})
}

func TestOpenRedisAddressDoesNotDeliverForgedAlerts(t *testing.T) {
	mr := startPlainRedis(t)
	env, err := startAlertingPeer(t, mr.Addr(), "", false, dstls.ClientConfig{}, nil)
	if err != nil {
		// Refusing to connect when the address is set and the password or TLS
		// settings are still the shipped defaults closes this path.
		t.Logf("high availability client rejected an address-only Redis configuration: %v", err)
		return
	}

	requirePeerAlertDelivered(t, env, "peer-open-redis-alert")

	forged := mustAlertPart(t, 1, "forged-open-redis-alert")
	requireNoInjectedAlert(t, env, redisChannel(alertBroadcastKey), forged, "forged-open-redis-alert")
}

func TestRedisPublisherCannotInjectAlerts(t *testing.T) {
	mr, tlsCfg := startTLSRedis(t, redisPasswordPlaceholder)
	clientTLS := clientTLSConfig(t, tlsCfg.CAPath)
	env, err := startAlertingPeer(t, mr.Addr(), redisPasswordPlaceholder, true, tlsCfg, clientTLS)
	require.NoError(t, err)

	requirePeerAlertDelivered(t, env, "peer-broadcast-alert")

	t.Run("partial state", func(t *testing.T) {
		forged := mustAlertPart(t, 1, "forged-partial-alert")
		requireNoInjectedAlert(t, env, redisChannel(alertBroadcastKey), forged, "forged-partial-alert")
	})

	t.Run("full state", func(t *testing.T) {
		forged := mustAlertFullState(t, 1, "forged-fullstate-alert")
		requireNoInjectedAlert(t, env, redisChannel(fullStateChannel), forged, "forged-fullstate-alert")
	})

	t.Run("tampered peer broadcast", func(t *testing.T) {
		received := capturePeerBroadcast(t, env, "bound-broadcast-alert")
		tampered := tamperAlertName(t, received, "tampered-broadcast-alert")
		require.NotEqual(t, received, tampered)
		requireNoInjectedAlert(t, env, redisChannel(alertBroadcastKey), tampered, "tampered-broadcast-alert")
		require.True(t, env.hasAlert("bound-broadcast-alert"), "the unmodified peer broadcast must still be live")
	})

	t.Run("silence state", func(t *testing.T) {
		const silenceID = "redis-injected-silence"
		body := mustSilencePart(t, "silences:1", silenceID)
		requireNoInjectedSilence(t, env, redisChannel("silences:1"), body, silenceID)
	})
}

func setupRedisClustering(t *testing.T, addr, password string, tlsEnabled bool, tlsCfg dstls.ClientConfig) error {
	t.Helper()

	reg := prometheus.NewRegistry()
	m := metrics.NewNGAlert(reg)
	cfg := redisHACfg(addr, password, tlsEnabled, tlsCfg)
	moa := &MultiOrgAlertmanager{
		logger:   log.New("redis-ha-config-test"),
		metrics:  m.GetMultiOrgAlertmanagerMetrics(),
		settings: cfg,
	}
	err := moa.setupClustering(cfg)
	t.Cleanup(func() {
		if moa.settleCancel != nil {
			moa.settleCancel()
		}
		if peer, ok := moa.peer.(*redisPeer); ok {
			peer.Shutdown()
		}
	})
	return err
}

type capturedBodies struct {
	mu    sync.Mutex
	items []string
}

func (c *capturedBodies) add(body string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = append(c.items, body)
}

func (c *capturedBodies) contains(fragment string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, item := range c.items {
		if strings.Contains(item, fragment) {
			return true
		}
	}
	return false
}

type alertingPeerEnv struct {
	moa    *MultiOrgAlertmanager
	client *redis.Client
	hooks  *capturedBodies
}

func (e *alertingPeerEnv) Close() {
	if e.moa != nil {
		e.moa.StopAndWait()
	}
	if e.client != nil {
		_ = e.client.Close()
	}
}

func (e *alertingPeerEnv) hasAlert(name string) bool {
	am, err := e.moa.AlertmanagerFor(1)
	if err != nil {
		return false
	}
	got, err := am.GetAlerts(context.Background(), true, true, true, nil, "")
	if err != nil {
		return false
	}
	for _, alert := range got {
		if string(alert.Labels["alertname"]) == name {
			return true
		}
	}
	return false
}

func (e *alertingPeerEnv) hasSilence(id string) bool {
	am, err := e.moa.AlertmanagerFor(1)
	if err != nil {
		return false
	}
	silences, err := am.ListSilences(context.Background(), nil)
	if err != nil {
		return false
	}
	encoded, err := json.Marshal(silences)
	if err != nil {
		return false
	}
	return bytes.Contains(encoded, []byte(id))
}

func (e *alertingPeerEnv) publish(t *testing.T, channel string, payload []byte) int64 {
	t.Helper()
	n, err := e.client.Publish(context.Background(), channel, string(payload)).Result()
	require.NoError(t, err)
	return n
}

func startAlertingPeer(t *testing.T, addr, password string, tlsEnabled bool, tlsCfg dstls.ClientConfig, clientTLS *tls.Config) (*alertingPeerEnv, error) {
	t.Helper()

	hooks := &capturedBodies{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hooks.add(string(body))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	cfg := redisHACfg(addr, password, tlsEnabled, tlsCfg)
	cfg.DataPath = t.TempDir()
	cfg.AppURL = "http://localhost:3000"
	cfg.UnifiedAlerting.DefaultConfiguration = setting.GetAlertmanagerDefaultConfiguration()
	cfg.UnifiedAlerting.AlertmanagerConfigPollInterval = 3 * time.Minute

	configJSON := webhookConfig(server.URL)
	cfgStore := NewFakeConfigStore(t, map[int64]*models.AlertConfiguration{
		1: {
			OrgID:                     1,
			AlertmanagerConfiguration: configJSON,
			ConfigurationVersion:      "v1",
		},
	})
	reg := prometheus.NewRegistry()
	m := metrics.NewNGAlert(reg)
	secretsService := secretsManager.SetupTestService(t, fake_secrets.NewFakeSecretsStore())

	moa, err := NewMultiOrgAlertmanager(
		cfg,
		cfgStore,
		NewFakeOrgStore(t, []int64{1}),
		fakes.NewFakeKVStore(t),
		fakes.NewFakeProvisioningStore(),
		secretsService.GetDecryptedValue,
		m.GetMultiOrgAlertmanagerMetrics(),
		nil,
		fakes.NewFakeReceiverPermissionsService(),
		fakes.NewFakeRoutePermissionsService(),
		log.New("redis-alert-injection-test"),
		secretsService,
		featuremgmt.WithFeatures(),
		nil,
		false,
		NewExternalAMSyncer(nil, nil, cfg, m.GetMultiOrgAlertmanagerMetrics(), log.New("redis-alert-injection-test"), nil, nil, nil),
	)
	if err != nil {
		return nil, err
	}
	client := redis.NewClient(&redis.Options{
		Addr:      addr,
		Password:  password,
		TLSConfig: clientTLS,
	})
	env := &alertingPeerEnv{moa: moa, client: client, hooks: hooks}
	t.Cleanup(env.Close)

	require.NoError(t, moa.LoadAndSyncAlertmanagersForOrgs(context.Background()))
	if am, readyErr := moa.AlertmanagerFor(1); readyErr != nil || !am.Ready() {
		_, err = moa.ApplyConfig(context.Background(), 1, cfgStore.configs[1])
		require.NoError(t, err)
	}

	// Settle blocks contact-point delivery until the cluster is marked ready.
	// Cancelling uses the same timeout path the client already has when gossip
	// does not settle, so notifications are not held for the full wait.
	if moa.settleCancel != nil {
		moa.settleCancel()
	}

	require.Eventually(t, func() bool {
		am, err := moa.AlertmanagerFor(1)
		return err == nil && am.Ready()
	}, 10*time.Second, 50*time.Millisecond)

	return env, nil
}

func requirePeerAlertDelivered(t *testing.T, env *alertingPeerEnv, name string) {
	t.Helper()
	require.Eventually(t, func() bool {
		env.moa.BroadcastAlerts(1, postableAlerts(name))
		return env.hasAlert(name) && env.hooks.contains(name)
	}, 10*time.Second, 100*time.Millisecond, "a broadcast from the cluster peer must be accepted and delivered to the contact point")
}

func requireNoInjectedAlert(t *testing.T, env *alertingPeerEnv, channel string, payload []byte, name string) {
	t.Helper()
	requireSubscribers(t, env, channel, payload)
	require.Never(t, func() bool {
		_ = env.publish(t, channel, payload)
		return env.hasAlert(name) || env.hooks.contains(name)
	}, 4*time.Second, 100*time.Millisecond, "unsigned redis payload %s was inserted and notified", name)
}

func requireNoInjectedSilence(t *testing.T, env *alertingPeerEnv, channel string, payload []byte, id string) {
	t.Helper()
	requireSubscribers(t, env, channel, payload)
	require.Never(t, func() bool {
		_ = env.publish(t, channel, payload)
		return env.hasSilence(id)
	}, 4*time.Second, 100*time.Millisecond, "unsigned redis silence %s was merged", id)
}

func requireSubscribers(t *testing.T, env *alertingPeerEnv, channel string, payload []byte) {
	t.Helper()
	require.Eventually(t, func() bool {
		return env.publish(t, channel, payload) >= 1
	}, 5*time.Second, 50*time.Millisecond)
}

func capturePeerBroadcast(t *testing.T, env *alertingPeerEnv, name string) []byte {
	t.Helper()

	ctx := context.Background()
	sub := env.client.Subscribe(ctx, redisChannel(alertBroadcastKey))
	t.Cleanup(func() { _ = sub.Close() })
	_, err := sub.ReceiveTimeout(ctx, 5*time.Second)
	require.NoError(t, err)

	var received []byte
	require.Eventually(t, func() bool {
		env.moa.BroadcastAlerts(1, postableAlerts(name))
		msg, err := sub.ReceiveTimeout(ctx, 300*time.Millisecond)
		if err != nil {
			return false
		}
		published, ok := msg.(*redis.Message)
		if !ok || !bytes.Contains([]byte(published.Payload), []byte(name)) {
			return false
		}
		received = append([]byte(nil), published.Payload...)
		return true
	}, 8*time.Second, 50*time.Millisecond)
	return received
}

func tamperAlertName(t *testing.T, published []byte, name string) []byte {
	t.Helper()

	var part alertingClusterPB.Part
	require.NoError(t, proto.Unmarshal(published, &part))
	var payload AlertBroadcastPayload
	require.NoError(t, json.Unmarshal(part.Data, &payload))
	require.NotEmpty(t, payload.Alerts.PostableAlerts)
	payload.Alerts.PostableAlerts[0].Labels["alertname"] = name
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	part.Data = encoded
	out, err := proto.Marshal(&part)
	require.NoError(t, err)
	return out
}

func mustAlertPart(t *testing.T, orgID int64, name string) []byte {
	t.Helper()
	return mustPart(t, alertBroadcastKey, mustAlertPayload(t, orgID, name))
}

func mustAlertFullState(t *testing.T, orgID int64, name string) []byte {
	t.Helper()
	state := &alertingClusterPB.FullState{
		Parts: []alertingClusterPB.Part{{
			Key:  alertBroadcastKey,
			Data: mustAlertPayload(t, orgID, name),
		}},
	}
	out, err := proto.Marshal(state)
	require.NoError(t, err)
	return out
}

func mustSilencePart(t *testing.T, key, id string) []byte {
	t.Helper()
	return mustPart(t, key, mustSilenceSnapshot(t, id))
}

func mustPart(t *testing.T, key string, data []byte) []byte {
	t.Helper()
	out, err := proto.Marshal(&alertingClusterPB.Part{Key: key, Data: data})
	require.NoError(t, err)
	return out
}

func mustAlertPayload(t *testing.T, orgID int64, name string) []byte {
	t.Helper()
	out, err := json.Marshal(AlertBroadcastPayload{
		OrgID:  orgID,
		Alerts: postableAlerts(name),
	})
	require.NoError(t, err)
	return out
}

func postableAlerts(name string) apimodels.PostableAlerts {
	now := time.Now()
	return apimodels.PostableAlerts{
		PostableAlerts: []amv2.PostableAlert{{
			Annotations: amv2.LabelSet{"summary": name},
			StartsAt:    strfmt.DateTime(now.Add(-time.Second)),
			EndsAt:      strfmt.DateTime(now.Add(time.Hour)),
			Alert: amv2.Alert{
				Labels: amv2.LabelSet{"alertname": name},
			},
		}},
	}
}

func mustSilenceSnapshot(t *testing.T, id string) []byte {
	t.Helper()
	now := time.Now().UTC()
	var buf bytes.Buffer
	_, err := pbutil.WriteDelimited(&buf, &silencepb.MeshSilence{
		Silence: &silencepb.Silence{
			Id: id,
			Matchers: []*silencepb.Matcher{{
				Type:    silencepb.Matcher_EQUAL,
				Name:    "alertname",
				Pattern: "injected",
			}},
			StartsAt:  now.Add(-time.Minute),
			EndsAt:    now.Add(time.Hour),
			UpdatedAt: now,
			CreatedBy: "redis-publisher",
			Comment:   id,
		},
		ExpiresAt: now.Add(2 * time.Hour),
	})
	require.NoError(t, err)
	return buf.Bytes()
}

func redisHACfg(addr, password string, tlsEnabled bool, tlsCfg dstls.ClientConfig) *setting.Cfg {
	return &setting.Cfg{
		UnifiedAlerting: setting.UnifiedAlertingSettings{
			HARedisAddr:        addr,
			HARedisPassword:    password,
			HARedisTLSEnabled:  tlsEnabled,
			HARedisTLSConfig:   tlsCfg,
			HARedisMaxConns:    5,
			HARedisPrefix:      redisHAPrefix,
			HAPushPullInterval: time.Minute,
			HAPeerTimeout:      0,
			HARedisPeerName:    "peer-under-test",
		},
	}
}

func webhookConfig(url string) string {
	return fmt.Sprintf(`{
		"alertmanager_config": {
			"route": {
				"receiver": "webhook",
				"group_by": ["alertname"],
				"group_wait": "200ms",
				"group_interval": "5s",
				"repeat_interval": "1h"
			},
			"receivers": [{
				"name": "webhook",
				"grafana_managed_receiver_configs": [{
					"uid": "wh-1",
					"name": "webhook",
					"type": "webhook",
					"version": "v1",
					"disableResolveMessage": false,
					"settings": {"url": %q}
				}]
			}]
		}
	}`, url)
}

func redisChannel(key string) string {
	return redisHAPrefix + ":" + key
}

func startPlainRedis(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)
	return mr
}

func startTLSRedis(t *testing.T, password string) (*miniredis.Miniredis, dstls.ClientConfig) {
	t.Helper()
	paths := createX509TestDir(t)
	cert, err := tls.LoadX509KeyPair(paths.serverCert, paths.serverKey)
	require.NoError(t, err)
	mr, err := miniredis.RunTLS(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.NoClientCert,
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	t.Cleanup(mr.Close)
	if password != "" {
		mr.RequireAuth(password)
	}
	return mr, dstls.ClientConfig{
		CAPath:     paths.ca,
		ServerName: "localhost",
	}
}

func clientTLSConfig(t *testing.T, caPath string) *tls.Config {
	t.Helper()
	pem, err := os.ReadFile(caPath)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(pem))
	return &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}
}
