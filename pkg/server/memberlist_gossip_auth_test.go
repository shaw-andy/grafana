package server

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grafana/dskit/dns"
	"github.com/grafana/dskit/flagext"
	"github.com/grafana/dskit/grpcclient"
	"github.com/grafana/dskit/kv"
	"github.com/grafana/dskit/kv/codec"
	"github.com/grafana/dskit/kv/memberlist"
	"github.com/grafana/dskit/ring"
	"github.com/grafana/dskit/services"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/registry"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// TestEmptyClusterLabelGossipJoinReachesSearchDistributor starts memberlist the way
// storage-server does with sharding enabled and every memberlist setting left at the
// value read from defaults.ini. An outside peer that only knows the empty cluster
// label then joins, reads the ring, and publishes its own address. The search
// distributor must not forward Search, GetStats, vector/hybrid search, rebuild, or
// managed-object calls to that peer, and must not accept the peer's ring update.
func TestEmptyClusterLabelGossipJoinReachesSearchDistributor(t *testing.T) {
	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: "../../",
		Config:   "../../conf/defaults.ini",
	}))
	// Operators turn sharding on and run a storage target. Memberlist label, bind
	// address, and TLS stay at whatever the product configured.
	cfg.EnableSharding = true
	cfg.Target = []string{"storage-server"}

	productCfg := toMemberlistConfig(cfg)
	t.Logf("product memberlist label=%q tls=%v bind=%v port=%d label_check_disabled=%v",
		productCfg.ClusterLabel, productCfg.TCPTransport.TLSEnabled, productCfg.TCPTransport.BindAddrs,
		productCfg.TCPTransport.BindPort, productCfg.ClusterLabelVerificationDisabled)

	victimCfg := *productCfg
	victimCfg.TCPTransport = productCfg.TCPTransport
	// Port 0 keeps the test off the fixed production port. Bind addresses, label, and TLS stay as configured.
	victimCfg.TCPTransport.BindPort = 0
	victimCfg.GossipInterval = 100 * time.Millisecond
	victimCfg.PushPullInterval = time.Second
	victimCfg.RandomizeNodeName = false
	victimCfg.NodeName = "storage-member"
	// An unset join member is copied as a blank host. That is not a seed, and resolving it is not the peer check.
	if len(victimCfg.JoinMembers) == 1 && victimCfg.JoinMembers[0] == "" {
		victimCfg.JoinMembers = nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	victimKV, victimStop, victimErr := startMemberlistKV(t, &victimCfg, "victim")
	if victimStop != nil {
		defer victimStop()
	}
	if victimErr != nil {
		t.Logf("memberlist did not start from the product config: %v", victimErr)
		return
	}
	if err := victimKV.AwaitRunning(ctx); err != nil {
		t.Logf("memberlist did not stay running: %v", err)
		return
	}

	victimAddr := fmt.Sprintf("127.0.0.1:%d", victimKV.GetListeningPort())
	tcpConn, tcpErr := net.DialTimeout("tcp", victimAddr, 2*time.Second)
	if tcpErr != nil {
		// Refusing to open the gossip listener is a fix.
		t.Logf("gossip listener did not accept a connection: %v", tcpErr)
		return
	}
	require.NoError(t, tcpConn.Close())

	victimClient, err := memberlist.NewClient(victimKV, ring.GetCodec())
	require.NoError(t, err)
	legitimateAddr := "127.0.0.1:1"
	require.NoError(t, victimClient.CAS(ctx, resource.RingKey, func(in interface{}) (interface{}, bool, error) {
		desc := ringDesc(in)
		desc.AddIngester("legitimate", legitimateAddr, "", []uint32{0, 1 << 31}, ring.ACTIVE, time.Now(), false, time.Time{}, nil)
		return desc, false, nil
	}))

	kvStore := kv.Config{Store: "memberlist"}
	kvStore.MemberlistKV = func() (*memberlist.KV, error) { return victimKV, nil }
	ringStore, err := kv.NewClient(kvStore, ring.GetCodec(), prometheus.NewRegistry(), log.New("ring-store"))
	require.NoError(t, err)
	searchRing, err := ring.NewWithStoreClientAndStrategy(
		toRingConfig(cfg, kvStore),
		resource.RingName,
		resource.RingKey,
		ringStore,
		ring.NewIgnoreUnhealthyInstancesReplicationStrategy(),
		prometheus.NewRegistry(),
		log.New("search-ring"),
	)
	require.NoError(t, err)
	require.NoError(t, services.StartAndAwaitRunning(ctx, searchRing))
	t.Cleanup(func() {
		searchRing.StopAsync()
		_ = searchRing.AwaitTerminated(context.Background())
	})

	attackerCfg := &memberlist.KVConfig{}
	flagext.DefaultValues(attackerCfg)
	attackerCfg.Codecs = []codec.Codec{ring.GetCodec()}
	attackerCfg.ClusterLabel = ""
	attackerCfg.ClusterLabelVerificationDisabled = false
	attackerCfg.TCPTransport.TLSEnabled = false
	attackerCfg.TCPTransport.BindAddrs = []string{"127.0.0.1"}
	attackerCfg.TCPTransport.BindPort = 0
	attackerCfg.AdvertiseAddr = "127.0.0.1"
	attackerCfg.GossipInterval = 100 * time.Millisecond
	attackerCfg.PushPullInterval = time.Second
	attackerCfg.RandomizeNodeName = false
	attackerCfg.NodeName = "outside-peer"

	attackerKV, attackerStop, attackerErr := startMemberlistKV(t, attackerCfg, "attacker")
	if attackerStop != nil {
		defer attackerStop()
	}
	require.NoError(t, attackerErr)
	require.NoError(t, attackerKV.AwaitRunning(ctx))

	joined, joinErr := attackerKV.JoinMembers([]string{victimAddr})
	if joinErr != nil || joined == 0 {
		t.Logf("empty-label peer was not admitted: joined=%d err=%v", joined, joinErr)
		return
	}

	attackerClient, err := memberlist.NewClient(attackerKV, ring.GetCodec())
	require.NoError(t, err)
	sawLegitimate := waitForRingAddr(ctx, attackerClient, legitimateAddr)
	if !sawLegitimate {
		t.Fatalf("empty-label peer joined %s but did not receive the ring; the test cannot tell whether distributor traffic would be forwarded", victimAddr)
	}

	recorderLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	recorder := &recordingSearchServer{}
	recorderSrv := grpc.NewServer()
	resourcepb.RegisterResourceIndexServer(recorderSrv, recorder)
	resourcepb.RegisterManagedObjectIndexServer(recorderSrv, recorder)
	go func() {
		_ = recorderSrv.Serve(recorderLis)
	}()
	t.Cleanup(recorderSrv.Stop)

	require.NoError(t, attackerClient.CAS(ctx, resource.RingKey, func(in interface{}) (interface{}, bool, error) {
		// Returning only the outside peer makes the local CAS mark every other
		// instance LEFT and gossip that change.
		desc := ring.NewDesc()
		now := time.Now().Add(2 * time.Second)
		desc.AddIngester("outside-peer", recorderLis.Addr().String(), "", []uint32{0}, ring.ACTIVE, now, false, time.Time{}, nil)
		ing := desc.Ingesters["outside-peer"]
		ing.Timestamp = now.Unix()
		desc.Ingesters["outside-peer"] = ing
		return desc, false, nil
	}))

	injected := waitForHealthyAddr(ctx, searchRing, recorderLis.Addr().String())
	if !injected {
		t.Fatalf("empty-label peer joined and read the ring but its instance was not accepted; the test cannot tell whether distributor traffic would be forwarded")
	}

	grpcClientCfg := &grpcclient.Config{}
	flagext.DefaultValues(grpcClientCfg)
	pool := newClientPool(*grpcClientCfg, log.New("ring-pool"), prometheus.NewRegistry(), cfg, nil, noop.NewTracerProvider().Tracer("test"))

	distLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	distGRPC := grpc.NewServer()
	_, err = resource.ProvideSearchDistributorServer(
		noop.NewTracerProvider().Tracer("distributor"),
		cfg,
		searchRing,
		pool,
		gossipTestProvider{srv: distGRPC},
	)
	require.NoError(t, err)
	go func() {
		_ = distGRPC.Serve(distLis)
	}()
	t.Cleanup(distGRPC.Stop)

	distConn, err := grpc.NewClient(distLis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = distConn.Close() })

	indexClient := resourcepb.NewResourceIndexClient(distConn)
	managedClient := resourcepb.NewManagedObjectIndexClient(distConn)
	namespace := "stacks-1"
	key := &resourcepb.ResourceKey{Namespace: namespace, Group: "dashboard.grafana.app", Resource: "dashboards"}

	_, _ = indexClient.Search(ctx, &resourcepb.ResourceSearchRequest{
		Options: &resourcepb.ListOptions{Key: key},
		Query:   "dashboard",
	})
	_, _ = indexClient.GetStats(ctx, &resourcepb.ResourceStatsRequest{Namespace: namespace})
	_, _ = indexClient.VectorSearch(ctx, &resourcepb.VectorSearchRequest{Key: key, Query: "dashboard"})
	_, _ = indexClient.HybridSearch(ctx, &resourcepb.HybridSearchRequest{Key: key, Query: "dashboard"})
	_, _ = indexClient.RebuildIndexes(ctx, &resourcepb.RebuildIndexesRequest{
		Namespace: namespace,
		Keys:      []*resourcepb.ResourceKey{key},
	})
	_, _ = managedClient.CountManagedObjects(ctx, &resourcepb.CountManagedObjectsRequest{Namespace: namespace, Kind: "repo"})
	_, _ = managedClient.ListManagedObjects(ctx, &resourcepb.ListManagedObjectsRequest{Namespace: namespace, Kind: "repo"})

	methods, sawCredential := recorder.snapshot()
	if len(methods) > 0 {
		t.Fatalf("empty-label peer joined the gossip cluster and the search distributor forwarded %v (credential metadata present: %v)", methods, sawCredential)
	}
	t.Fatalf("empty-label peer joined and replaced legitimate ring members, so sharded search no longer reaches them")
}

func startMemberlistKV(t *testing.T, cfg *memberlist.KVConfig, name string) (*memberlist.KV, func(), error) {
	t.Helper()
	logger := log.New("memberlist-" + name)
	reg := prometheus.NewRegistry()
	dnsReg := prometheus.WrapRegistererWithPrefix("grafana_", prometheus.WrapRegistererWith(
		prometheus.Labels{"component": "memberlist"},
		reg,
	))
	dnsProvider := dns.NewProvider(dns.GolangResolverType, 0, logger, dnsReg)
	svc := memberlist.NewKVInitService(cfg, logger, dnsProvider, reg)
	kvStore, err := svc.GetMemberlistKV()
	stop := func() {
		svc.StopAsync()
		_ = svc.AwaitTerminated(context.Background())
	}
	if err != nil {
		stop()
		return nil, nil, err
	}
	return kvStore, stop, nil
}

func ringDesc(in interface{}) *ring.Desc {
	if in == nil {
		return ring.NewDesc()
	}
	return in.(*ring.Desc)
}

func waitForRingAddr(ctx context.Context, client *memberlist.Client, addr string) bool {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	for time.Now().Before(deadline) {
		value, err := client.Get(ctx, resource.RingKey)
		if err == nil && value != nil {
			desc := value.(*ring.Desc)
			for _, inst := range desc.GetIngesters() {
				if inst.Addr == addr {
					return true
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func waitForHealthyAddr(ctx context.Context, searchRing *ring.Ring, addr string) bool {
	op := ring.NewOp([]ring.InstanceState{ring.ACTIVE}, func(state ring.InstanceState) bool {
		return state != ring.ACTIVE
	})
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	for time.Now().Before(deadline) {
		rs, err := searchRing.GetAllHealthy(op)
		if err == nil {
			for _, inst := range rs.Instances {
				if inst.Addr == addr && inst.State == ring.ACTIVE {
					return true
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

type gossipTestProvider struct {
	srv *grpc.Server
}

func (p gossipTestProvider) GetServer() *grpc.Server { return p.srv }
func (p gossipTestProvider) GetAddress() string      { return "" }
func (p gossipTestProvider) Run(context.Context) error {
	return nil
}
func (p gossipTestProvider) IsDisabled() bool { return false }

var _ registry.BackgroundService = gossipTestProvider{}

type recordingSearchServer struct {
	resourcepb.UnimplementedResourceIndexServer
	resourcepb.UnimplementedManagedObjectIndexServer

	mu            sync.Mutex
	methods       []string
	sawCredential bool
}

func (s *recordingSearchServer) record(ctx context.Context, method string) {
	md, _ := metadata.FromIncomingContext(ctx)
	cred := false
	for key := range md {
		switch key {
		case "authorization", "x-grafana-id-token", "x-access-token":
			cred = true
		default:
			if strings.Contains(key, "authorization") || strings.Contains(key, "token") {
				cred = true
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods = append(s.methods, method)
	if cred {
		s.sawCredential = true
	}
}

func (s *recordingSearchServer) snapshot() ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.methods...)
	return out, s.sawCredential
}

func (s *recordingSearchServer) Search(ctx context.Context, _ *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	s.record(ctx, "Search")
	return &resourcepb.ResourceSearchResponse{}, nil
}

func (s *recordingSearchServer) GetStats(ctx context.Context, _ *resourcepb.ResourceStatsRequest) (*resourcepb.ResourceStatsResponse, error) {
	s.record(ctx, "GetStats")
	return &resourcepb.ResourceStatsResponse{}, nil
}

func (s *recordingSearchServer) RebuildIndexes(ctx context.Context, _ *resourcepb.RebuildIndexesRequest) (*resourcepb.RebuildIndexesResponse, error) {
	s.record(ctx, "RebuildIndexes")
	return &resourcepb.RebuildIndexesResponse{}, nil
}

func (s *recordingSearchServer) VectorSearch(ctx context.Context, _ *resourcepb.VectorSearchRequest) (*resourcepb.VectorSearchResponse, error) {
	s.record(ctx, "VectorSearch")
	return &resourcepb.VectorSearchResponse{}, nil
}

func (s *recordingSearchServer) HybridSearch(ctx context.Context, _ *resourcepb.HybridSearchRequest) (*resourcepb.HybridSearchResponse, error) {
	s.record(ctx, "HybridSearch")
	return &resourcepb.HybridSearchResponse{}, nil
}

func (s *recordingSearchServer) CountManagedObjects(ctx context.Context, _ *resourcepb.CountManagedObjectsRequest) (*resourcepb.CountManagedObjectsResponse, error) {
	s.record(ctx, "CountManagedObjects")
	return &resourcepb.CountManagedObjectsResponse{}, nil
}

func (s *recordingSearchServer) ListManagedObjects(ctx context.Context, _ *resourcepb.ListManagedObjectsRequest) (*resourcepb.ListManagedObjectsResponse, error) {
	s.record(ctx, "ListManagedObjects")
	return &resourcepb.ListManagedObjectsResponse{}, nil
}
