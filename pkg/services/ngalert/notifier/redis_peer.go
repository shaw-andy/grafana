package notifier

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gogo/protobuf/proto"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"

	alertingCluster "github.com/grafana/alerting/cluster"
	alertingClusterPB "github.com/grafana/alerting/cluster/clusterpb"
	dstls "github.com/grafana/dskit/crypto/tls"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
)

type redisConfig struct {
	addr             string
	username         string
	password         string
	db               int
	name             string
	prefix           string
	maxConns         int
	clusterMode      bool
	sentinelMode     bool
	masterName       string
	sentinelUsername string
	sentinelPassword string

	tlsEnabled bool
	tls        dstls.ClientConfig

	// heartbeatSecret returns a secret shared by every peer of the cluster and
	// unknown to other redis clients. It authenticates heartbeat values so that
	// keys not written by a peer are never counted as members.
	heartbeatSecret func(ctx context.Context) (string, error)
}

const (
	peerPattern             = "*"
	fullState               = "full_state"
	fullStateChannel        = fullState
	fullStateChannelReq     = fullStateChannel + ":request"
	update                  = "update"
	redisServerLabel        = "redis-server"
	networkRetryIntervalMin = time.Millisecond * 100
	networkRetryIntervalMax = time.Second * 10
	membersSyncInterval     = time.Second * 5
	waitForMsgIdle          = time.Millisecond * 100
	reasonBufferOverflow    = "buffer_overflow"
	reasonRedisIssue        = "redis_issue"
	heartbeatInterval       = time.Second * 5
	heartbeatTimeout        = time.Minute
	defaultPoolSize         = 5
	// The duration we want to return the members if the network is down.
	membersValidFor = time.Minute
	// Domain separation so the heartbeat MAC key differs from other uses of the secret.
	heartbeatKeyLabel = "grafana-alerting-redis-peer-heartbeat-v1"
	// Peers that start at the same time can briefly hold different secrets
	// until they reload the stored one.
	heartbeatSecretRefreshInterval = time.Minute
	heartbeatSecretLoadTimeout     = time.Second * 10
	redisHeartbeatSecretNamespace  = "alerting.redis_peer"
	redisHeartbeatSecretKVKey      = "heartbeat_secret"
)

type redisPeer struct {
	name      string
	redis     redis.UniversalClient
	prefix    string
	logger    log.Logger
	states    map[string]alertingCluster.State
	subs      map[string]*redis.PubSub
	statesMtx sync.RWMutex
	subsMtx   sync.RWMutex

	readyc    chan struct{}
	shutdownc chan struct{}

	pushPullInterval time.Duration

	messagesReceived        *prometheus.CounterVec
	messagesReceivedSize    *prometheus.CounterVec
	messagesSent            *prometheus.CounterVec
	messagesSentSize        *prometheus.CounterVec
	messagesPublishFailures *prometheus.CounterVec
	nodePingDuration        *prometheus.HistogramVec
	nodePingFailures        prometheus.Counter

	// List of active members of the cluster. Should be accessed through the Members function.
	members    []string
	membersMtx sync.Mutex
	// The time when we fetched the members from redis the last time successfully.
	membersFetchedAt time.Time

	heartbeatSecret func(ctx context.Context) (string, error)
	heartbeatKey    []byte
	heartbeatKeyMtx sync.RWMutex
}

func newRedisPeer(cfg redisConfig, logger log.Logger, reg prometheus.Registerer,
	pushPullInterval time.Duration) (*redisPeer, error) {
	name := "peer-" + uuid.New().String()
	// If a specific name is provided, overwrite default one.
	if cfg.name != "" {
		name = cfg.name
	}
	// Allow zero through, since it'll fall back to go-redis's default.
	poolSize := defaultPoolSize
	if cfg.maxConns >= 0 {
		poolSize = cfg.maxConns
	}

	addrs := strings.Split(cfg.addr, ",")

	heartbeatSecret := ""
	if cfg.heartbeatSecret != nil {
		ctx, cancel := context.WithTimeout(context.Background(), heartbeatSecretLoadTimeout)
		secret, err := cfg.heartbeatSecret(ctx)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("failed to load the redis heartbeat secret: %w", err)
		}
		heartbeatSecret = secret
	} else {
		logger.Warn("No shared secret configured for redis heartbeats; any client that can write to redis can forge cluster members")
	}

	var tlsClientConfig *tls.Config
	var err error
	if cfg.tlsEnabled {
		tlsClientConfig, err = cfg.tls.GetTLSConfig()
		if err != nil {
			logger.Error("Failed to get TLS config", "err", err)
			return nil, err
		}
	}

	rdb := redis.NewUniversalClient(&redis.UniversalOptions{
		Addrs:     addrs,
		Username:  cfg.username,
		Password:  cfg.password,
		DB:        cfg.db,
		PoolSize:  poolSize,
		TLSConfig: tlsClientConfig,

		// Options specific to Sentinel mode.
		MasterName:       cfg.masterName,
		SentinelUsername: cfg.sentinelUsername,
		SentinelPassword: cfg.sentinelPassword,
	})

	cmd := rdb.Ping(context.Background())
	if cmd.Err() != nil {
		logger.Error("Failed to ping redis - redis-based alertmanager clustering may not be available", "err", cmd.Err())
	}

	// Make sure that the prefix uses a colon at the end as deliminator.
	if cfg.prefix != "" && cfg.prefix[len(cfg.prefix)-1] != ':' {
		cfg.prefix = cfg.prefix + ":"
	}
	p := &redisPeer{
		name:             name,
		redis:            rdb,
		logger:           logger,
		states:           map[string]alertingCluster.State{},
		subs:             map[string]*redis.PubSub{},
		pushPullInterval: pushPullInterval,
		readyc:           make(chan struct{}),
		shutdownc:        make(chan struct{}),
		prefix:           cfg.prefix,
		members:          make([]string, 0),
		heartbeatSecret:  cfg.heartbeatSecret,
		heartbeatKey:     deriveHeartbeatKey(heartbeatSecret),
	}

	// The metrics for the redis peer are exactly the same as for the official
	// upstream Memberlist implementation. Three metrics that doesn't make sense
	// for redis are not available: messagesPruned, messagesQueued, nodeAlive.
	messagesReceived := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alertmanager_cluster_messages_received_total",
		Help: "Total number of cluster messages received.",
	}, []string{"msg_type"})
	messagesReceivedSize := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alertmanager_cluster_messages_received_size_total",
		Help: "Total size of cluster messages received.",
	}, []string{"msg_type"})
	messagesSent := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alertmanager_cluster_messages_sent_total",
		Help: "Total number of cluster messages sent.",
	}, []string{"msg_type"})
	messagesSentSize := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alertmanager_cluster_messages_sent_size_total",
		Help: "Total size of cluster messages sent.",
	}, []string{"msg_type"})
	messagesPublishFailures := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "alertmanager_cluster_messages_publish_failures_total",
		Help: "Total number of messages that failed to be published.",
	}, []string{"msg_type", "reason"})
	gossipClusterMembers := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "alertmanager_cluster_members",
		Help: "Number indicating current number of members in cluster.",
	}, func() float64 {
		return float64(p.ClusterSize())
	})
	peerPosition := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "alertmanager_peer_position",
		Help: "Position the Alertmanager instance believes it's in. The position determines a peer's behavior in the cluster.",
	}, func() float64 {
		return float64(p.Position())
	})
	healthScore := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "alertmanager_cluster_health_score",
		Help: "Health score of the cluster. Lower values are better and zero means 'totally healthy'.",
	}, func() float64 {
		return float64(p.GetHealthScore())
	})
	nodePingDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "alertmanager_cluster_pings_seconds",
		Help:    "Histogram of latencies for ping messages.",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5},
	}, []string{"peer"},
	)
	nodePingFailures := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "alertmanager_cluster_pings_failures_total",
		Help: "Total number of failed pings.",
	})

	messagesReceived.WithLabelValues(fullState)
	messagesReceivedSize.WithLabelValues(fullState)
	messagesReceived.WithLabelValues(update)
	messagesReceivedSize.WithLabelValues(update)
	messagesSent.WithLabelValues(fullState)
	messagesSentSize.WithLabelValues(fullState)
	messagesSent.WithLabelValues(update)
	messagesSentSize.WithLabelValues(update)
	messagesPublishFailures.WithLabelValues(fullState, reasonRedisIssue)
	messagesPublishFailures.WithLabelValues(update, reasonRedisIssue)
	messagesPublishFailures.WithLabelValues(update, reasonBufferOverflow)

	reg.MustRegister(messagesReceived, messagesReceivedSize, messagesSent, messagesSentSize,
		gossipClusterMembers, peerPosition, healthScore, nodePingDuration, nodePingFailures,
		messagesPublishFailures,
	)

	p.messagesReceived = messagesReceived
	p.messagesReceivedSize = messagesReceivedSize
	p.messagesSent = messagesSent
	p.messagesSentSize = messagesSentSize
	p.messagesPublishFailures = messagesPublishFailures
	p.nodePingDuration = nodePingDuration
	p.nodePingFailures = nodePingFailures

	p.subsMtx.Lock()
	p.subs[fullStateChannel] = p.redis.Subscribe(context.Background(), p.withPrefix(fullStateChannel))
	p.subs[fullStateChannelReq] = p.redis.Subscribe(context.Background(), p.withPrefix(fullStateChannelReq))
	p.subsMtx.Unlock()

	go p.heartbeatLoop()
	go p.membersSyncLoop()
	go p.fullStateSyncPublishLoop()
	go p.fullStateSyncReceiveLoop()
	go p.fullStateReqReceiveLoop()

	return p, nil
}

func (p *redisPeer) withPrefix(str string) string {
	return p.prefix + str
}

// redisHeartbeatSecretLoader keeps the heartbeat secret in the database every
// peer shares, so a client with access to redis only cannot forge heartbeats.
func redisHeartbeatSecretLoader(kv kvstore.KVStore) func(ctx context.Context) (string, error) {
	store := kvstore.WithNamespace(kv, 0, redisHeartbeatSecretNamespace)
	return func(ctx context.Context) (string, error) {
		secret, ok, err := store.Get(ctx, redisHeartbeatSecretKVKey)
		if err != nil {
			return "", err
		}
		if ok && secret != "" {
			return secret, nil
		}
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		// A peer racing to create the secret can make this insert fail on the
		// unique index, so read back and use whatever value was stored.
		setErr := store.Set(ctx, redisHeartbeatSecretKVKey, hex.EncodeToString(buf))
		secret, ok, err = store.Get(ctx, redisHeartbeatSecretKVKey)
		if err != nil {
			return "", err
		}
		if !ok || secret == "" {
			if setErr != nil {
				return "", setErr
			}
			return "", errors.New("redis heartbeat secret was not stored")
		}
		return secret, nil
	}
}

func deriveHeartbeatKey(secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(heartbeatKeyLabel))
	return mac.Sum(nil)
}

// heartbeatMAC binds the timestamp to the full redis key, so a valid
// heartbeat cannot be copied to a different key name.
func (p *redisPeer) heartbeatMAC(key string, ts int64) []byte {
	p.heartbeatKeyMtx.RLock()
	mac := hmac.New(sha256.New, p.heartbeatKey)
	p.heartbeatKeyMtx.RUnlock()
	mac.Write([]byte(key))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	return mac.Sum(nil)
}

func (p *redisPeer) heartbeatValue(key string, ts int64) string {
	return strconv.FormatInt(ts, 10) + ":" + hex.EncodeToString(p.heartbeatMAC(key, ts))
}

// parseHeartbeat returns the timestamp of a heartbeat value written by a peer
// holding the same heartbeat secret.
func (p *redisPeer) parseHeartbeat(key, val string) (int64, error) {
	tsStr, macStr, ok := strings.Cut(val, ":")
	if !ok {
		return 0, errors.New("heartbeat value is not signed")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return 0, err
	}
	got, err := hex.DecodeString(macStr)
	if err != nil {
		return 0, err
	}
	if !hmac.Equal(got, p.heartbeatMAC(key, ts)) {
		return 0, errors.New("heartbeat signature mismatch")
	}
	return ts, nil
}

func (p *redisPeer) heartbeatLoop() {
	ticker := time.NewTicker(heartbeatInterval)
	for {
		select {
		case <-ticker.C:
			startTime := time.Now()
			key := p.withPrefix(p.name)
			cmd := p.redis.Set(context.Background(), key, p.heartbeatValue(key, time.Now().Unix()), time.Minute*5)
			reqDur := time.Since(startTime)
			if cmd.Err() != nil {
				p.nodePingFailures.Inc()
				p.logger.Error("Error setting the heartbeat key", "err", cmd.Err(), "peer", p.withPrefix(p.name))
				continue
			}
			p.nodePingDuration.WithLabelValues(redisServerLabel).Observe(reqDur.Seconds())
		case <-p.shutdownc:
			ticker.Stop()
			return
		}
	}
}

func (p *redisPeer) membersSyncLoop() {
	ticker := time.NewTicker(membersSyncInterval)
	var refresh <-chan time.Time
	if p.heartbeatSecret != nil {
		refreshTicker := time.NewTicker(heartbeatSecretRefreshInterval)
		defer refreshTicker.Stop()
		refresh = refreshTicker.C
	}
	for {
		select {
		case <-ticker.C:
			p.membersSync()
		case <-refresh:
			p.refreshHeartbeatKey()
		case <-p.shutdownc:
			ticker.Stop()
			return
		}
	}
}

func (p *redisPeer) refreshHeartbeatKey() {
	ctx, cancel := context.WithTimeout(context.Background(), heartbeatSecretLoadTimeout)
	defer cancel()
	secret, err := p.heartbeatSecret(ctx)
	if err != nil {
		p.logger.Error("Failed to reload the redis heartbeat secret, keeping the current one", "err", err)
		return
	}
	key := deriveHeartbeatKey(secret)
	p.heartbeatKeyMtx.Lock()
	p.heartbeatKey = key
	p.heartbeatKeyMtx.Unlock()
}

func (p *redisPeer) membersSync() {
	startTime := time.Now()
	members, err := p.membersScan()
	if err != nil {
		p.logger.Error("Error getting keys from redis", "err", err, "pattern", p.withPrefix(peerPattern))
		// To prevent a spike of duplicate messages, we return for the duration of
		// membersValidFor the last known members and only empty the list if we do
		// not eventually recover.
		if p.membersFetchedAt.Before(time.Now().Add(-membersValidFor)) {
			p.membersMtx.Lock()
			p.members = []string{}
			p.membersMtx.Unlock()
			return
		}
		p.logger.Warn("Fetching members from redis failed, falling back to last known members", "last_known", p.members)
		return
	}
	// This might happen on startup, when no value is in the store yet.
	if len(members) == 0 {
		p.membersMtx.Lock()
		p.members = []string{}
		p.membersMtx.Unlock()
		return
	}
	values := p.redis.MGet(context.Background(), members...)
	if values.Err() != nil {
		p.logger.Error("Error getting values from redis", "err", values.Err(), "keys", members)
	}
	// After getting the list of possible members from redis, we filter
	// those out that have failed to send a heartbeat during the heartbeatTimeout.
	peers := p.filterUnhealthyMembers(members, values.Val())
	sort.Strings(peers)

	// Redis Scan may return duplicate elements
	// Filtering duplicates with Compact after sorting to prevent inconsistencies when calculating Position
	peers = slices.Compact(peers)

	dur := time.Since(startTime)
	p.logger.Debug("Membership sync done", "duration_ms", dur.Milliseconds())
	p.membersMtx.Lock()
	p.members = peers
	p.membersMtx.Unlock()
	p.membersFetchedAt = time.Now()
}

func (p *redisPeer) membersScan() ([]string, error) {
	var (
		cursor  uint64
		err     error
		members = []string{}
		keys    []string
	)
	// The 100 is a hint for the server, how many records there might be for the
	// provided pattern. It _might_ only return the first 100 records, which should
	// be more than enough for our use case.
	// More here: https://redis.io/commands/scan/
	for {
		keys, cursor, err = p.redis.Scan(context.Background(), cursor, p.withPrefix(peerPattern), 100).Result()
		if err != nil {
			return []string{}, err
		}
		members = append(members, keys...)
		if cursor == 0 {
			break
		}
	}
	return members, nil
}

// filterUnhealthyMembers will filter out the keys that are not authenticated
// heartbeats and the members that have failed to send a heartbeat since
// heartbeatTimeout.
func (p *redisPeer) filterUnhealthyMembers(members []string, values []any) []string {
	peers := []string{}
	for i, peer := range members {
		if i >= len(values) {
			break
		}
		val, ok := values[i].(string)
		if !ok {
			continue
		}
		ts, err := p.parseHeartbeat(peer, val)
		if err != nil {
			p.logger.Debug("Ignoring key that is not a valid peer heartbeat", "err", err, "key", peer)
			continue
		}
		tm := time.Unix(ts, 0)
		if tm.Before(time.Now().Add(-heartbeatTimeout)) {
			continue
		}
		peers = append(peers, peer)
	}
	return peers
}

func (p *redisPeer) Position() int {
	self := p.withPrefix(p.name)
	members := p.Members()
	// Members is sorted, so the insertion point is our index if present and
	// otherwise the position we take once our heartbeat becomes visible.
	pos := sort.SearchStrings(members, self)
	if pos < len(members) && members[pos] == self {
		p.logger.Debug("Cluster position found", "name", p.name, "position", pos)
		return pos
	}
	p.logger.Warn("Own heartbeat not found in cluster members, using sorted position", "name", p.name, "position", pos, "members", len(members))
	return pos
}

// Returns the known size of the Cluster. This also includes dead nodes that
// haven't timeout yet.
func (p *redisPeer) ClusterSize() int {
	members, err := p.membersScan()
	if err != nil {
		p.logger.Error("Error getting keys from redis", "err", err, "pattern", p.withPrefix(peerPattern))
		return 0
	}
	return len(members)
}

// If the cluster is healthy it should return 0, otherwise the number of
// unhealthy nodes.
func (p *redisPeer) GetHealthScore() int {
	size := p.ClusterSize()
	members := len(p.Members())
	if size > members {
		return size - members
	}
	return 0
}

// Members returns a list of active cluster Members.
func (p *redisPeer) Members() []string {
	p.membersMtx.Lock()
	defer p.membersMtx.Unlock()
	return p.members
}

func (p *redisPeer) WaitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.readyc:
		return nil
	}
}

// Settle is mostly copied from upstream.
// Ref: https://github.com/prometheus/alertmanager/blob/2888649b473970400c0bd375fdd563486dc80481/cluster/cluster.go#L674-L712
func (p *redisPeer) Settle(ctx context.Context, interval time.Duration) {
	const NumOkayRequired = 3
	p.logger.Info("Waiting for gossip to settle...", "interval", interval)
	start := time.Now()
	nPeers := 0
	nOkay := 0
	totalPolls := 0
	for {
		select {
		case <-ctx.Done():
			elapsed := time.Since(start)
			p.logger.Info("Gossip not settled but continuing anyway", "polls", totalPolls, "elapsed", elapsed)
			close(p.readyc)
			return
		case <-time.After(interval):
		}
		elapsed := time.Since(start)
		n := len(p.Members())
		if nOkay >= NumOkayRequired {
			p.logger.Info("Gossip settled; proceeding", "elapsed", elapsed)
			break
		}
		if n == nPeers {
			nOkay++
			p.logger.Debug("Gossip looks settled", "elapsed", elapsed)
		} else {
			nOkay = 0
			p.logger.Info("Gossip not settled", "polls", totalPolls, "before", nPeers, "now", n, "elapsed", elapsed)
		}
		nPeers = n
		totalPolls++
	}
	p.requestFullState()
	close(p.readyc)
}

func (p *redisPeer) AddState(key string, state alertingCluster.State, _ prometheus.Registerer, opts ...alertingCluster.ChannelOption) alertingCluster.ClusterChannel {
	p.statesMtx.Lock()
	defer p.statesMtx.Unlock()
	p.states[key] = state
	// As we also want to get the state from other nodes, we subscribe to the key.
	sub := p.redis.Subscribe(context.Background(), p.withPrefix(key))
	go p.receiveLoop(sub)
	p.subsMtx.Lock()
	p.subs[key] = sub
	p.subsMtx.Unlock()
	resolved := alertingCluster.ResolveOptions(opts...)
	return newRedisChannel(p, key, p.withPrefix(key), update, resolved.QueueSize)
}

func (p *redisPeer) receiveLoop(channel *redis.PubSub) {
	for {
		select {
		case <-p.shutdownc:
			return
		case data := <-channel.Channel():
			p.mergePartialState([]byte(data.Payload))
		default:
			time.Sleep(waitForMsgIdle)
		}
	}
}

func (p *redisPeer) mergePartialState(buf []byte) {
	p.messagesReceived.WithLabelValues(update).Inc()
	p.messagesReceivedSize.WithLabelValues(update).Add(float64(len(buf)))

	var part alertingClusterPB.Part
	if err := proto.Unmarshal(buf, &part); err != nil {
		p.logger.Warn("Error decoding the received broadcast message", "err", err)
		return
	}

	p.statesMtx.RLock()
	s, ok := p.states[part.Key]
	p.statesMtx.RUnlock()

	if !ok {
		return
	}
	if err := s.Merge(part.Data); err != nil {
		p.logger.Warn("Error merging the received broadcast message", "err", err, "key", part.Key)
		return
	}
	p.logger.Debug("Partial state was successfully merged", "key", part.Key)
}

func (p *redisPeer) fullStateReqReceiveLoop() {
	for {
		select {
		case <-p.shutdownc:
			return
		default:
			p.subsMtx.RLock()
			sub, ok := p.subs[fullStateChannelReq]
			p.subsMtx.RUnlock()

			if !ok {
				time.Sleep(waitForMsgIdle)
				continue
			}

			select {
			case data := <-sub.Channel():
				// The payload of a full state request is the name of the peer that is
				// requesting the full state. In case we received our own request, we
				// can just ignore it. Redis pub/sub fanouts to all clients, regardless
				// if a client was also the publisher.
				if data.Payload == p.name {
					continue
				}
				p.fullStateSyncPublish()
			default:
				time.Sleep(waitForMsgIdle)
			}
		}
	}
}

func (p *redisPeer) fullStateSyncReceiveLoop() {
	for {
		select {
		case <-p.shutdownc:
			return
		default:
			p.subsMtx.RLock()
			sub, ok := p.subs[fullStateChannel]
			p.subsMtx.RUnlock()

			if !ok {
				time.Sleep(waitForMsgIdle)
				continue
			}

			select {
			case data := <-sub.Channel():
				p.mergeFullState([]byte(data.Payload))
			default:
				time.Sleep(waitForMsgIdle)
			}
		}
	}
}

func (p *redisPeer) mergeFullState(buf []byte) {
	p.messagesReceived.WithLabelValues(fullState).Inc()
	p.messagesReceivedSize.WithLabelValues(fullState).Add(float64(len(buf)))

	var fs alertingClusterPB.FullState
	if err := proto.Unmarshal(buf, &fs); err != nil {
		p.logger.Warn("Error unmarshaling the received remote state", "err", err)
		return
	}

	p.statesMtx.RLock()
	defer p.statesMtx.RUnlock()
	for _, part := range fs.Parts {
		s, ok := p.states[part.Key]
		if !ok {
			p.logger.Warn("Received", "unknown state key", "len", len(buf), "key", part.Key)
			continue
		}
		if err := s.Merge(part.Data); err != nil {
			p.logger.Warn("Error merging the received remote state", "err", err, "key", part.Key)
			return
		}
	}
	p.logger.Debug("Full state was successfully merged")
}

func (p *redisPeer) fullStateSyncPublish() {
	pub := p.redis.Publish(context.Background(), p.withPrefix(fullStateChannel), p.LocalState())
	if pub.Err() != nil {
		p.messagesPublishFailures.WithLabelValues(fullState, reasonRedisIssue).Inc()
		p.logger.Error("Error publishing a message to redis", "err", pub.Err(), "channel", p.withPrefix(fullStateChannel))
	}
}

func (p *redisPeer) fullStateSyncPublishLoop() {
	ticker := time.NewTicker(p.pushPullInterval)
	for {
		select {
		case <-ticker.C:
			p.fullStateSyncPublish()
		case <-p.shutdownc:
			ticker.Stop()
			return
		}
	}
}

func (p *redisPeer) requestFullState() {
	pub := p.redis.Publish(context.Background(), p.withPrefix(fullStateChannelReq), p.name)
	if pub.Err() != nil {
		p.messagesPublishFailures.WithLabelValues(fullState, reasonRedisIssue).Inc()
		p.logger.Error("Error publishing a message to redis", "err", pub.Err(), "channel", p.withPrefix(fullStateChannelReq))
	}
}

func (p *redisPeer) LocalState() []byte {
	p.statesMtx.RLock()
	defer p.statesMtx.RUnlock()
	all := &alertingClusterPB.FullState{
		Parts: make([]alertingClusterPB.Part, 0, len(p.states)),
	}

	for key, s := range p.states {
		b, err := s.MarshalBinary()
		if err != nil {
			p.logger.Warn("Error encoding the local state", "err", err, "key", key)
		}
		all.Parts = append(all.Parts, alertingClusterPB.Part{Key: key, Data: b})
	}
	b, err := proto.Marshal(all)
	if err != nil {
		p.logger.Warn("Error encoding the local state to proto", "err", err)
	}
	p.messagesSent.WithLabelValues(fullState).Inc()
	p.messagesSentSize.WithLabelValues(fullState).Add(float64(len(b)))
	return b
}

func (p *redisPeer) Shutdown() {
	p.logger.Info("Stopping redis peer...")
	close(p.shutdownc)
	p.fullStateSyncPublish()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	del := p.redis.Del(ctx, p.withPrefix(p.name))
	if del.Err() != nil {
		p.logger.Error("Error deleting the redis key on shutdown", "err", del.Err(), "key", p.withPrefix(p.name))
	}
}
