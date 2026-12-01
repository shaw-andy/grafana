package notifier

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	"github.com/grafana/grafana/pkg/setting"
)

// maxRedisMembershipKeys is the most keys one membership sync or cluster-size
// read may materialize. membersScan passes 100 as the SCAN COUNT hint and
// treats that as enough for peers; COUNT is only a hint, and the server may
// return every matching key in one reply, so the limit has to be applied to
// the keys Grafana keeps and fetches.
const maxRedisMembershipKeys = 100

const attackerKeyCount = 250

func TestRedisPeerKeyspaceShippedConfig(t *testing.T) {
	mr, rec := startRecordingRedis(t)
	seedAttackerKeys(t, mr, "otherapp:", attackerKeyCount)

	cfg := loadShippedAlertingConfig(t)
	section := cfg.Raw.Section("unified_alerting")
	section.Key("ha_redis_address").SetValue(mr.Addr())
	require.NoError(t, cfg.ReadUnifiedAlertingSettings(cfg.Raw))
	require.Equal(t, mr.Addr(), cfg.UnifiedAlerting.HARedisAddr)

	reg := prometheus.NewRegistry()
	moa, err := startClustering(t, cfg, reg)

	// setupClustering is the production entry point alerting init uses once
	// ha_redis_address is set. A peer that does start must not scan the
	// caller's keyspace; an empty shipped prefix must not start one at all.
	if err == nil && redisPeerStarted(moa) {
		exerciseRunningPeer(t, reg, rec)
	}
	if cfg.UnifiedAlerting.HARedisPrefix == "" {
		require.Error(t, err, "empty ha_redis_prefix must refuse to start the redis peer")
		require.Falsef(t, redisPeerStarted(moa), "empty ha_redis_prefix started a redis peer")
		assertNoKeyspaceRead(t, rec)
		time.Sleep(membersSyncInterval + time.Second)
		assertNoKeyspaceRead(t, rec)
	}
}

func TestRedisPeerKeyspaceExplicitEmptyPrefix(t *testing.T) {
	mr, rec := startRecordingRedis(t)
	seedAttackerKeys(t, mr, "otherapp:", attackerKeyCount)

	cfg := loadShippedAlertingConfig(t)
	section := cfg.Raw.Section("unified_alerting")
	section.Key("ha_redis_address").SetValue(mr.Addr())
	section.Key("ha_redis_prefix").SetValue("")
	require.NoError(t, cfg.ReadUnifiedAlertingSettings(cfg.Raw))
	require.Empty(t, cfg.UnifiedAlerting.HARedisPrefix)

	reg := prometheus.NewRegistry()
	moa, err := startClustering(t, cfg, reg)
	require.Error(t, err, "explicit empty ha_redis_prefix must refuse to start the redis peer")
	require.Falsef(t, redisPeerStarted(moa), "explicit empty ha_redis_prefix started a redis peer")
	assertNoKeyspaceRead(t, rec)
	time.Sleep(membersSyncInterval + time.Second)
	assertNoKeyspaceRead(t, rec)
}

func TestRedisPeerKeyspaceMembersSync(t *testing.T) {
	mr, rec := startRecordingRedis(t)
	seedAttackerKeys(t, mr, "otherapp:", attackerKeyCount)
	peer := newBareRedisPeer(t, mr.Addr(), "")

	peer.membersSync()

	assertScanIsBounded(t, rec, attackerKeyCount)
	require.LessOrEqualf(t, len(mgetKeys(rec.snapshot())), maxRedisMembershipKeys,
		"membersSync requested values for %d keys", len(mgetKeys(rec.snapshot())))
	require.LessOrEqual(t, len(peer.Members()), maxRedisMembershipKeys)
	require.Less(t, len(peer.Members()), attackerKeyCount)
}

func TestRedisPeerKeyspaceClusterSize(t *testing.T) {
	mr, rec := startRecordingRedis(t)
	seedAttackerKeys(t, mr, "otherapp:", attackerKeyCount)
	peer := newBareRedisPeer(t, mr.Addr(), "")

	size := peer.ClusterSize()

	assertScanIsBounded(t, rec, attackerKeyCount)
	require.LessOrEqual(t, size, maxRedisMembershipKeys)
	require.Less(t, size, attackerKeyCount)
}

func TestRedisPeerKeyspaceHealthScore(t *testing.T) {
	mr, rec := startRecordingRedis(t)
	seedAttackerKeys(t, mr, "otherapp:", attackerKeyCount)
	peer := newBareRedisPeer(t, mr.Addr(), "")

	score := peer.GetHealthScore()

	assertScanIsBounded(t, rec, attackerKeyCount)
	require.LessOrEqual(t, score, maxRedisMembershipKeys)
	require.Less(t, score, attackerKeyCount)
}

func TestRedisPeerKeyspacePrefixCap(t *testing.T) {
	mr, rec := startRecordingRedis(t)
	const prefix = "ha:"
	seedAttackerKeys(t, mr, prefix, attackerKeyCount)
	// Keys outside the prefix must not be pulled in either.
	require.NoError(t, mr.Set("otherapp:kept", strconv.FormatInt(time.Now().Unix(), 10)))
	peer := newBareRedisPeer(t, mr.Addr(), prefix)

	peer.membersSync()
	size := peer.ClusterSize()
	score := peer.GetHealthScore()

	fetched := mgetKeys(rec.snapshot())
	require.LessOrEqual(t, len(fetched), maxRedisMembershipKeys)
	require.Less(t, len(fetched), attackerKeyCount)
	for _, key := range fetched {
		require.NotEqual(t, "otherapp:kept", key)
	}
	require.LessOrEqual(t, len(peer.Members()), maxRedisMembershipKeys)
	require.LessOrEqual(t, size, maxRedisMembershipKeys)
	require.Less(t, size, attackerKeyCount)
	require.LessOrEqual(t, score, maxRedisMembershipKeys)
	assertNoMatchAll(t, rec)
}

func TestRedisPeerKeyspaceCursor(t *testing.T) {
	// Pages of 10 force membersScan to follow a non-zero cursor. The keys are
	// the ones stored in miniredis; only the page split is applied here, using
	// the SCAN reply layout go-redis parses (array of cursor, then keys).
	mr, rec := startRecordingRedis(t)
	seedAttackerKeys(t, mr, "otherapp:", attackerKeyCount)
	rec.pageScan(mr, 10)
	peer := newBareRedisPeer(t, mr.Addr(), "")

	peer.membersSync()
	size := peer.ClusterSize()
	score := peer.GetHealthScore()

	assertScanIsBounded(t, rec, attackerKeyCount)
	require.LessOrEqual(t, len(mgetKeys(rec.snapshot())), maxRedisMembershipKeys)
	require.LessOrEqual(t, len(peer.Members()), maxRedisMembershipKeys)
	require.LessOrEqual(t, size, maxRedisMembershipKeys)
	require.Less(t, size, attackerKeyCount)
	require.LessOrEqual(t, score, maxRedisMembershipKeys)
}

func loadShippedAlertingConfig(t *testing.T) *setting.Cfg {
	t.Helper()
	root := filepath.Join("..", "..", "..", "..")
	cfg := setting.NewCfg()
	require.NoError(t, cfg.Load(setting.CommandLineArgs{
		HomePath: root,
		Config:   filepath.Join(root, "conf", "defaults.ini"),
	}))
	return cfg
}

func startClustering(t *testing.T, cfg *setting.Cfg, reg prometheus.Registerer) (*MultiOrgAlertmanager, error) {
	t.Helper()
	moa := &MultiOrgAlertmanager{
		logger: log.NewNopLogger(),
		metrics: &metrics.MultiOrgAlertmanager{
			Registerer: reg,
		},
	}
	err := moa.setupClustering(cfg)
	t.Cleanup(func() {
		if moa.settleCancel != nil {
			moa.settleCancel()
		}
		if peer, ok := moa.peer.(*redisPeer); ok && peer != nil {
			peer.Shutdown()
		}
	})
	return moa, err
}

func redisPeerStarted(moa *MultiOrgAlertmanager) bool {
	_, ok := moa.peer.(*redisPeer)
	return ok
}

func exerciseRunningPeer(t *testing.T, reg *prometheus.Registry, rec *redisRecorder) {
	t.Helper()
	// Gathering calls the cluster-size and health gauges, which call
	// ClusterSize and GetHealthScore. The sleep covers one membersSyncLoop tick.
	_, err := reg.Gather()
	require.NoError(t, err)
	time.Sleep(membersSyncInterval + time.Second)
	families, err := reg.Gather()
	require.NoError(t, err)
	assertScanIsBounded(t, rec, attackerKeyCount)
	require.LessOrEqual(t, metricValue(t, families, "alertmanager_cluster_members"), float64(maxRedisMembershipKeys))
	require.LessOrEqual(t, metricValue(t, families, "alertmanager_cluster_health_score"), float64(maxRedisMembershipKeys))
}

func metricValue(t *testing.T, families []*dto.MetricFamily, name string) float64 {
	t.Helper()
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		require.NotEmpty(t, family.GetMetric())
		return family.GetMetric()[0].GetGauge().GetValue()
	}
	t.Fatalf("metric %s was not registered", name)
	return 0
}

func newBareRedisPeer(t *testing.T, addr, prefix string) *redisPeer {
	t.Helper()
	client := redis.NewUniversalClient(&redis.UniversalOptions{Addrs: []string{addr}})
	t.Cleanup(func() {
		_ = client.Close()
	})
	return &redisPeer{
		name:    "peer-under-test",
		redis:   client,
		prefix:  prefix,
		logger:  log.NewNopLogger(),
		members: []string{},
	}
}

func seedAttackerKeys(t *testing.T, mr *miniredis.Miniredis, prefix string, n int) {
	t.Helper()
	now := strconv.FormatInt(time.Now().Unix(), 10)
	for i := 0; i < n; i++ {
		require.NoError(t, mr.Set(fmt.Sprintf("%s%04d", prefix, i), now))
	}
}

func assertNoKeyspaceRead(t *testing.T, rec *redisRecorder) {
	t.Helper()
	cmds := rec.snapshot()
	require.Emptyf(t, scanCommands(cmds), "SCAN ran before the redis peer was refused: %v", scanCommands(cmds))
	require.Emptyf(t, keysCommands(cmds), "KEYS ran before the redis peer was refused")
	require.Emptyf(t, mgetKeys(cmds), "MGET ran before the redis peer was refused (%d keys)", len(mgetKeys(cmds)))
}

func assertScanIsBounded(t *testing.T, rec *redisRecorder, planted int) {
	t.Helper()
	assertNoMatchAll(t, rec)
	fetched := mgetKeys(rec.snapshot())
	if len(fetched) > 0 {
		require.LessOrEqual(t, len(fetched), maxRedisMembershipKeys)
		require.Less(t, len(fetched), planted)
	}
}

func assertNoMatchAll(t *testing.T, rec *redisRecorder) {
	t.Helper()
	for _, cmd := range rec.snapshot() {
		switch strings.ToUpper(cmd.name) {
		case "KEYS":
			for _, arg := range cmd.args {
				require.NotEqual(t, "*", arg, "KEYS * reads the whole database")
			}
		case "SCAN":
			pattern, ok := matchPattern(cmd.args)
			if !ok {
				t.Fatalf("SCAN without MATCH lists the whole database: %v", cmd.args)
			}
			require.NotEqual(t, "*", pattern, "SCAN MATCH * reads the whole database")
		}
	}
}

type recordedCmd struct {
	name string
	args []string
}

type redisRecorder struct {
	mu       sync.Mutex
	cmds     []recordedCmd
	pageSize int
	mr       *miniredis.Miniredis
}

func startRecordingRedis(t *testing.T) (*miniredis.Miniredis, *redisRecorder) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	rec := &redisRecorder{}
	mr.Server().SetPreHook(rec.hook)
	t.Cleanup(mr.Close)
	return mr, rec
}

func (r *redisRecorder) pageScan(mr *miniredis.Miniredis, pageSize int) {
	r.mu.Lock()
	r.mr = mr
	r.pageSize = pageSize
	r.mu.Unlock()
}

func (r *redisRecorder) hook(c *server.Peer, cmd string, args ...string) bool {
	copied := append([]string(nil), args...)
	r.mu.Lock()
	r.cmds = append(r.cmds, recordedCmd{name: cmd, args: copied})
	pageSize := r.pageSize
	mr := r.mr
	r.mu.Unlock()
	if pageSize <= 0 || !strings.EqualFold(cmd, "SCAN") || mr == nil {
		return false
	}
	writeScanPage(c, mr, copied, pageSize)
	return true
}

func (r *redisRecorder) snapshot() []recordedCmd {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedCmd, len(r.cmds))
	copy(out, r.cmds)
	return out
}

func writeScanPage(c *server.Peer, mr *miniredis.Miniredis, args []string, pageSize int) {
	cursor := 0
	if len(args) > 0 {
		parsed, err := strconv.Atoi(args[0])
		if err == nil && parsed > 0 {
			cursor = parsed
		}
	}
	pattern, ok := matchPattern(args)
	if !ok {
		pattern = "*"
	}
	var matched []string
	for _, key := range mr.Keys() {
		if redisGlobMatch(pattern, key) {
			matched = append(matched, key)
		}
	}
	if cursor > len(matched) {
		cursor = len(matched)
	}
	end := cursor + pageSize
	next := end
	if end >= len(matched) {
		end = len(matched)
		next = 0
	}
	page := matched[cursor:end]
	c.WriteLen(2)
	c.WriteBulk(strconv.Itoa(next))
	c.WriteLen(len(page))
	for _, key := range page {
		c.WriteBulk(key)
	}
}

func matchPattern(args []string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if strings.EqualFold(args[i], "MATCH") {
			return args[i+1], true
		}
	}
	return "", false
}

// redisGlobMatch is the '*' and literal subset of miniredis patternRE. Grafana
// sends prefix+"*", which is only literals plus a trailing star.
func redisGlobMatch(pattern, key string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == key
	}
	rest := key
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(rest, part)
		if idx < 0 {
			return false
		}
		if i == 0 && idx != 0 {
			return false
		}
		rest = rest[idx+len(part):]
	}
	last := parts[len(parts)-1]
	return last == "" || strings.HasSuffix(key, last)
}

func scanCommands(cmds []recordedCmd) []recordedCmd {
	return commandsNamed(cmds, "SCAN")
}

func keysCommands(cmds []recordedCmd) []recordedCmd {
	return commandsNamed(cmds, "KEYS")
}

func commandsNamed(cmds []recordedCmd, name string) []recordedCmd {
	var out []recordedCmd
	for _, cmd := range cmds {
		if strings.EqualFold(cmd.name, name) {
			out = append(out, cmd)
		}
	}
	return out
}

func mgetKeys(cmds []recordedCmd) []string {
	var keys []string
	for _, cmd := range commandsNamed(cmds, "MGET") {
		keys = append(keys, cmd.args...)
	}
	return keys
}
