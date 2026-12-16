package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/grafana/dskit/kv/memberlist"
	"github.com/grafana/dskit/ring"
	"github.com/grafana/dskit/services"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
)

// victimAddr is a ring instance address that exists only in the gossip value
// seeded by this test. It is not a credential.
const (
	victimInstanceID   = "storage-victim"
	victimInstanceAddr = "10.66.66.66:9095"
	gossipAdvertiseIP  = "10.77.77.77"
)

// TestUnauthenticatedModuleServerCannotReadOrForgetRing exercises the
// instrumentation listener that storage-server, search-server, and
// search-server-distributor start. Those targets mount memberlist and, when
// sharding is enabled, the search ring, through initMemberlistKV and
// initSearchServerRing. An unauthenticated client must not learn gossip
// membership or ring contents, and must not remove a ring instance.
func TestUnauthenticatedModuleServerCannotReadOrForgetRing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	env := startShardedModuleInstrumentation(t, ctx)
	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("memberlist status", func(t *testing.T) {
		resp := unauthenticated(t, client, http.MethodGet, env.base+"/memberlist", nil)
		requireNoClusterDisclosure(t, resp, gossipAdvertiseIP, victimInstanceAddr, victimInstanceID, resource.RingKey)
	})

	t.Run("memberlist download key", func(t *testing.T) {
		downloadURL := env.base + "/memberlist?" + url.Values{"downloadKey": {resource.RingKey}}.Encode()
		resp := unauthenticated(t, client, http.MethodGet, downloadURL, nil)
		requireNoClusterDisclosure(t, resp, victimInstanceAddr, victimInstanceID)
	})

	t.Run("memberlist download key via post", func(t *testing.T) {
		body := url.Values{"downloadKey": {resource.RingKey}}.Encode()
		resp := unauthenticated(t, client, http.MethodPost, env.base+"/memberlist", strings.NewReader(body), "application/x-www-form-urlencoded")
		requireNoClusterDisclosure(t, resp, victimInstanceAddr, victimInstanceID)
	})

	t.Run("memberlist view key", func(t *testing.T) {
		viewURL := env.base + "/memberlist?" + url.Values{"viewKey": {resource.RingKey}, "format": {"json"}}.Encode()
		resp := unauthenticated(t, client, http.MethodGet, viewURL, nil)
		requireNoClusterDisclosure(t, resp, victimInstanceAddr, victimInstanceID)
	})

	t.Run("ring status", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, env.base+"/ring", nil)
		require.NoError(t, err)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		require.NoError(t, err)
		requireNoClusterDisclosure(t, resp, victimInstanceAddr, victimInstanceID)
	})

	t.Run("ring forget", func(t *testing.T) {
		body := url.Values{"forget": {victimInstanceID}}.Encode()
		resp := unauthenticated(t, client, http.MethodPost, env.base+"/ring", strings.NewReader(body), "application/x-www-form-urlencoded")
		// Closing the body is enough; the security property is the ring state
		// after the handler returns, including when a refusal follows a delete.
		_, _ = io.Copy(io.Discard, resp.Body)
		require.NoError(t, resp.Body.Close())

		require.Truef(t, ringStillHasVictim(t, env.kv), "unauthenticated forget removed ring instance %s", victimInstanceID)
	})
}

type moduleInstrumentation struct {
	base string
	kv   *memberlist.KV
}

func startShardedModuleInstrumentation(t *testing.T, ctx context.Context) moduleInstrumentation {
	t.Helper()

	httpPort := getRandomPort()
	gossipPort := getRandomPort()
	reg := prometheus.NewRegistry()

	cfg := setting.NewCfg()
	// Bind the test listener to loopback. Production defaults are all
	// interfaces; this only keeps the test process from publishing them.
	cfg.HTTPAddr = "127.0.0.1"
	cfg.HTTPPort = strconv.Itoa(httpPort)
	cfg.EnableSharding = true
	cfg.SearchRingReplicationFactor = 1
	cfg.MemberlistBindAddr = "127.0.0.1"
	cfg.MemberlistAdvertiseAddr = gossipAdvertiseIP
	cfg.MemberlistAdvertisePort = gossipPort
	cfg.MemberlistJoinMember = net.JoinHostPort("127.0.0.1", strconv.Itoa(gossipPort))

	ms := &ModuleServer{
		cfg:            cfg,
		log:            log.New("module-server-test"),
		registerer:     reg,
		promGatherer:   reg,
		features:       featuremgmt.WithFeatures(),
		healthNotifier: NewHealthNotifier(),
	}

	inst, err := ms.initInstrumentationServer()
	require.NoError(t, err)
	require.NoError(t, services.StartAndAwaitRunning(ctx, inst))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = services.StopAndAwaitTerminated(stopCtx, inst)
	})

	memberlistSvc, err := ms.initMemberlistKV()
	require.NoError(t, err)
	require.NoError(t, services.StartAndAwaitRunning(ctx, memberlistSvc))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = services.StopAndAwaitTerminated(stopCtx, memberlistSvc)
	})

	ringSvc, err := ms.initSearchServerRing()
	require.NoError(t, err)
	require.NotNil(t, ringSvc)

	kvStore, err := ms.MemberlistKVConfig.MemberlistKV()
	require.NoError(t, err)
	require.NoError(t, kvStore.AwaitRunning(ctx))

	desc := ring.NewDesc()
	desc.AddIngester(victimInstanceID, victimInstanceAddr, "zone-a", []uint32{100}, ring.ACTIVE, time.Now(), false, time.Time{}, nil)
	err = kvStore.CAS(ctx, resource.RingKey, ring.GetCodec(), func(interface{}) (interface{}, bool, error) {
		return desc, true, nil
	})
	require.NoError(t, err)
	require.True(t, ringStillHasVictim(t, kvStore), "seeded ring instance was not stored")

	require.NoError(t, services.StartAndAwaitRunning(ctx, ringSvc))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = services.StopAndAwaitTerminated(stopCtx, ringSvc)
	})

	require.Eventually(t, func() bool {
		return ms.searchServerRing != nil && ms.searchServerRing.InstancesCount() == 1
	}, 20*time.Second, 100*time.Millisecond)

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort))
	require.Eventually(t, func() bool {
		conn, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 10*time.Second, 50*time.Millisecond)

	return moduleInstrumentation{
		base: "http://" + addr,
		kv:   kvStore,
	}
}

func unauthenticated(t *testing.T, client *http.Client, method, rawURL string, body io.Reader, contentType ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, body)
	require.NoError(t, err)
	if len(contentType) > 0 {
		req.Header.Set("Content-Type", contentType[0])
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

func requireNoClusterDisclosure(t *testing.T, resp *http.Response, markers ...string) {
	t.Helper()
	defer func() {
		require.NoError(t, resp.Body.Close())
	}()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(t, err)
	text := string(payload)
	for _, marker := range markers {
		if marker != "" && strings.Contains(text, marker) {
			t.Fatalf("unauthenticated response disclosed cluster data %q (HTTP %d)", marker, resp.StatusCode)
		}
	}
}

func ringStillHasVictim(t *testing.T, kvStore *memberlist.KV) bool {
	t.Helper()
	val, err := kvStore.Get(resource.RingKey, ring.GetCodec())
	require.NoError(t, err)
	desc, ok := val.(*ring.Desc)
	if !ok || desc == nil {
		return false
	}
	inst, found := desc.Ingesters[victimInstanceID]
	return found && inst.Addr == victimInstanceAddr
}
