package notifier

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/ngalert/cluster"
)

// TestRedisPeerMembership_UnauthenticatedTimestampKeyCannotTakeEvaluation
// is the spec for Redis HA single-node evaluation membership.
//
// A client that can SET keys on the configured Redis, and that is not a
// Grafana peer created by newRedisPeer, writes a recent Unix timestamp.
// That key must not become a cluster member, must not move a real peer off
// position 0, and must not make the evaluation coordinator report that the
// only real peer should stop evaluating.
//
// The heartbeats under test are the ones redisPeer.heartbeatLoop writes.
// The attacker client writes only a decimal Unix timestamp, which is the
// value the membership filter currently accepts.
func TestRedisPeerMembership_UnauthenticatedTimestampKeyCannotTakeEvaluation(t *testing.T) {
	t.Run("empty prefix, key that sorts before peer-", func(t *testing.T) {
		mr := runMiniredis(t)
		attacker := newAttackerClient(t, mr.Addr())
		peer := startRedisPeer(t, mr.Addr(), "", "peer-a")

		// "0" sorts before "peer-a". A second write is the refresh the
		// membership window requires: the filter keeps values newer than one minute.
		writePlainTimestamp(t, attacker, "0", time.Now())
		waitForHeartbeatKey(t, peer)
		writePlainTimestamp(t, attacker, "0", time.Now())
		peer.membersSync()

		members, position, evaluate := membershipOutcome(t, peer)
		require.Equal(t, []string{peer.withPrefix(peer.name)}, members)
		require.Equal(t, 0, position)
		require.True(t, evaluate, "the only real peer must keep evaluating")
	})

	t.Run("empty prefix, forged peer- name and a key that sorts after", func(t *testing.T) {
		mr := runMiniredis(t)
		attacker := newAttackerClient(t, mr.Addr())
		peer := startRedisPeer(t, mr.Addr(), "", "peer-a")

		// "peer-0" matches the peer- name shape and sorts before "peer-a".
		// "zzz" sorts after it. Neither was written by a Grafana peer.
		writePlainTimestamp(t, attacker, "peer-0", time.Now())
		writePlainTimestamp(t, attacker, "zzz", time.Now())
		waitForHeartbeatKey(t, peer)
		writePlainTimestamp(t, attacker, "peer-0", time.Now())
		writePlainTimestamp(t, attacker, "zzz", time.Now())
		peer.membersSync()

		members, position, evaluate := membershipOutcome(t, peer)
		require.Equal(t, []string{peer.withPrefix(peer.name)}, members)
		require.Equal(t, 0, position)
		require.True(t, evaluate)
	})

	t.Run("configured prefix still rejects timestamp keys under that prefix", func(t *testing.T) {
		mr := runMiniredis(t)
		attacker := newAttackerClient(t, mr.Addr())
		// newRedisPeer appends ":" when the prefix does not already end with one.
		first := startRedisPeer(t, mr.Addr(), "ha", "peer-a")
		second := startRedisPeer(t, mr.Addr(), "ha", "peer-b")

		writePlainTimestamp(t, attacker, "0", time.Now())
		writePlainTimestamp(t, attacker, "ha:0", time.Now())
		writePlainTimestamp(t, attacker, "ha:peer-0", time.Now())
		waitForHeartbeatKey(t, first)
		waitForHeartbeatKey(t, second)
		writePlainTimestamp(t, attacker, "ha:0", time.Now())
		writePlainTimestamp(t, attacker, "ha:peer-0", time.Now())
		first.membersSync()
		second.membersSync()

		want := []string{first.withPrefix(first.name), second.withPrefix(second.name)}
		firstMembers, firstPos, firstEval := membershipOutcome(t, first)
		secondMembers, secondPos, secondEval := membershipOutcome(t, second)
		require.Equal(t, want, firstMembers)
		require.Equal(t, want, secondMembers)
		require.NotContains(t, firstMembers, "0")
		require.Equal(t, 0, firstPos)
		require.Equal(t, 1, secondPos)
		require.True(t, firstEval, "lexicographically first real peer evaluates")
		require.False(t, secondEval, "the other real peer stays secondary")
	})

	t.Run("future timestamp is not a member either", func(t *testing.T) {
		mr := runMiniredis(t)
		attacker := newAttackerClient(t, mr.Addr())
		peer := startRedisPeer(t, mr.Addr(), "", "peer-a")

		writePlainTimestamp(t, attacker, "0", time.Now().Add(time.Hour))
		waitForHeartbeatKey(t, peer)
		peer.membersSync()

		members, position, evaluate := membershipOutcome(t, peer)
		require.Equal(t, []string{peer.withPrefix(peer.name)}, members)
		require.Equal(t, 0, position)
		require.True(t, evaluate)
	})
}

// TestRedisPeerMembership_TwoRealPeersKeepSortedPositions checks that keys
// written by Grafana peers are still the membership set when an earlier
// timestamp key is also present. Positions are the indexes of those peers.
func TestRedisPeerMembership_TwoRealPeersKeepSortedPositions(t *testing.T) {
	mr := runMiniredis(t)
	attacker := newAttackerClient(t, mr.Addr())
	first := startRedisPeer(t, mr.Addr(), "", "peer-a")
	second := startRedisPeer(t, mr.Addr(), "", "peer-b")

	writePlainTimestamp(t, attacker, "0", time.Now())
	waitForHeartbeatKey(t, first)
	waitForHeartbeatKey(t, second)
	writePlainTimestamp(t, attacker, "0", time.Now())
	first.membersSync()
	second.membersSync()

	want := []string{first.withPrefix(first.name), second.withPrefix(second.name)}
	firstMembers, firstPos, firstEval := membershipOutcome(t, first)
	secondMembers, secondPos, secondEval := membershipOutcome(t, second)
	require.Equal(t, want, firstMembers)
	require.Equal(t, want, secondMembers)
	require.Equal(t, 0, firstPos)
	require.Equal(t, 1, secondPos)
	require.True(t, firstEval, "one real peer must remain the evaluator")
	require.False(t, secondEval, "the other real peer must not evaluate")
}

// TestRedisPeerMembership_MissingOwnKeyDoesNotElectSelf covers Position's
// fallback. A peer that cannot find its own heartbeat while another real
// peer is present must not take position 0 and must not be told to evaluate.
func TestRedisPeerMembership_MissingOwnKeyDoesNotElectSelf(t *testing.T) {
	mr := runMiniredis(t)
	present := startRedisPeer(t, mr.Addr(), "", "peer-a")
	waitForHeartbeatKey(t, present)

	absent := startRedisPeer(t, mr.Addr(), "", "peer-b")
	// heartbeatLoop's first write is one interval later, so this sync runs
	// before peer-b has created a key.
	absent.membersSync()

	members, position, evaluate := membershipOutcome(t, absent)
	require.NotContains(t, members, absent.withPrefix(absent.name))
	require.Equal(t, []string{present.withPrefix(present.name)}, members)
	require.NotEqual(t, 0, position)
	require.False(t, evaluate, "a peer that cannot see its own key must not evaluate while another real peer is present")
}

// TestRedisPeerMembership_NoMembersStaysAtPositionZero is the startup case:
// an empty key set is not "other members are present", so position stays 0.
func TestRedisPeerMembership_NoMembersStaysAtPositionZero(t *testing.T) {
	mr := runMiniredis(t)
	peer := startRedisPeer(t, mr.Addr(), "", "peer-a")
	peer.membersSync()

	require.Empty(t, peer.Members())
	require.Equal(t, 0, peer.Position())
}

// TestRedisPeerMembership_StaleOrNonTimestampKeysStayIgnored locks the
// negative cases the filter already has: a timestamp older than the
// heartbeat timeout, and a value that is not a base-10 integer, are not
// members. A fix must keep rejecting them.
func TestRedisPeerMembership_StaleOrNonTimestampKeysStayIgnored(t *testing.T) {
	mr := runMiniredis(t)
	attacker := newAttackerClient(t, mr.Addr())
	peer := startRedisPeer(t, mr.Addr(), "", "peer-a")

	writePlainTimestamp(t, attacker, "0", time.Now().Add(-2*heartbeatTimeout))
	require.NoError(t, attacker.Set(context.Background(), "1", "not-a-timestamp", 0).Err())
	waitForHeartbeatKey(t, peer)
	peer.membersSync()

	require.Equal(t, []string{peer.withPrefix(peer.name)}, peer.Members())
	require.Equal(t, 0, peer.Position())
	require.True(t, evaluationDecision(t, peer))
}

func runMiniredis(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)
	return mr
}

func startRedisPeer(t *testing.T, addr, prefix, name string) *redisPeer {
	t.Helper()
	peer, err := newRedisPeer(redisConfig{
		addr:     addr,
		prefix:   prefix,
		name:     name,
		maxConns: 5,
	}, log.NewNopLogger(), prometheus.NewRegistry(), time.Hour)
	require.NoError(t, err)
	t.Cleanup(peer.Shutdown)
	return peer
}

func newAttackerClient(t *testing.T, addr string) *redis.Client {
	t.Helper()
	// No username or password: ha_redis_username and ha_redis_password default to empty.
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func writePlainTimestamp(t *testing.T, client *redis.Client, key string, ts time.Time) {
	t.Helper()
	err := client.Set(context.Background(), key, strconv.FormatInt(ts.Unix(), 10), 0).Err()
	require.NoError(t, err)
}

func waitForHeartbeatKey(t *testing.T, peer *redisPeer) {
	t.Helper()
	key := peer.withPrefix(peer.name)
	require.Eventually(t, func() bool {
		peer.membersSync()
		return slices.Contains(peer.Members(), key)
	}, 12*time.Second, 100*time.Millisecond, "heartbeatLoop should write %s", key)
}

// membershipOutcome logs the member list, cluster position, and the first
// single-node evaluation decision. Logging happens before the assertions so
// a failing membership check still records the position and the decision.
func membershipOutcome(t *testing.T, peer *redisPeer) (members []string, position int, evaluate bool) {
	t.Helper()
	members = slices.Clone(peer.Members())
	position = peer.Position()
	evaluate = evaluationDecision(t, peer)
	t.Logf("members=%q position=%d evaluate=%v", members, position, evaluate)
	return members, position, evaluate
}

// evaluationDecision settles the peer, then reads the first decision from the
// same coordinator single-node evaluation uses.
func evaluationDecision(t *testing.T, peer *redisPeer) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)

	peer.Settle(ctx, 15*time.Millisecond)
	coordinator, err := cluster.NewEvaluationCoordinator(peer, log.NewNopLogger())
	require.NoError(t, err)

	updates := coordinator.Updates(ctx)
	select {
	case got, ok := <-updates:
		require.True(t, ok, "coordinator closed updates before a decision")
		return got
	case <-ctx.Done():
		t.Fatal("evaluation coordinator produced no decision")
		return false
	}
}
