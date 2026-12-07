package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gogo/protobuf/proto"
	"github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	alertingCluster "github.com/grafana/alerting/cluster"
	alertingClusterPB "github.com/grafana/alerting/cluster/clusterpb"

	"github.com/grafana/grafana/pkg/infra/log"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/alertmanager_mock"
)

// maxAlertingRedisClusterPayloadBytes is the largest Redis pub/sub payload
// alerting high availability may decode. Partial updates, full-state snapshots,
// and alert-broadcast bodies larger than this must be dropped before protobuf
// or JSON decoding and must not be merged. 8 MiB is far below Redis's default
// proto-max-bulk-len of 512 MiB, so one publish cannot force every replica to
// allocate hundreds of megabytes.
const maxAlertingRedisClusterPayloadBytes = 8 << 20

// maxDecodedAlloc is the most memory decoding may allocate while rejecting an
// oversized payload. A length check stays under this. Protobuf and JSON
// decoding of an 8 MiB payload do not.
const maxDecodedAlloc = 1 << 20

func TestRedisClusterPayloadLimit(t *testing.T) {
	const key = "nflog"

	t.Run("partial update at the limit is merged", func(t *testing.T) {
		payload, data := mustPartOfSize(t, key, maxAlertingRedisClusterPayloadBytes)
		state := &recordingState{}
		peer := newPayloadLimitPeer(map[string]alertingCluster.State{key: state})

		peer.mergePartialState(payload)

		merged := state.snapshot()
		require.Len(t, merged, 1)
		if !bytes.Equal(merged[0], data) {
			t.Fatalf("merged partial update length = %d, want %d", len(merged[0]), len(data))
		}
	})

	t.Run("partial update above the limit is dropped before decode", func(t *testing.T) {
		state := &recordingState{}
		peer := newPayloadLimitPeer(map[string]alertingCluster.State{key: state})
		warm, err := proto.Marshal(&alertingClusterPB.Part{Key: key, Data: []byte("warm")})
		require.NoError(t, err)
		peer.mergePartialState(warm)
		state.reset()

		payload, _ := mustPartOfSize(t, key, maxAlertingRedisClusterPayloadBytes+1)
		allocated := allocDuring(func() {
			peer.mergePartialState(payload)
		})

		if merged := state.snapshot(); len(merged) != 0 {
			t.Fatalf("oversized partial update was merged (%d bytes)", len(merged[0]))
		}
		require.Less(t, allocated, uint64(maxDecodedAlloc), "oversized partial update was decoded")
	})

	t.Run("full state at the limit is merged", func(t *testing.T) {
		payload, data := mustFullStateOfSize(t, key, maxAlertingRedisClusterPayloadBytes)
		state := &recordingState{}
		peer := newPayloadLimitPeer(map[string]alertingCluster.State{key: state})

		peer.mergeFullState(payload)

		merged := state.snapshot()
		require.Len(t, merged, 1)
		if !bytes.Equal(merged[0], data) {
			t.Fatalf("merged full state length = %d, want %d", len(merged[0]), len(data))
		}
	})

	t.Run("full state above the limit is dropped before decode", func(t *testing.T) {
		state := &recordingState{}
		peer := newPayloadLimitPeer(map[string]alertingCluster.State{key: state})
		warm, err := proto.Marshal(&alertingClusterPB.FullState{
			Parts: []alertingClusterPB.Part{{Key: key, Data: []byte("warm")}},
		})
		require.NoError(t, err)
		peer.mergeFullState(warm)
		state.reset()

		payload, _ := mustFullStateOfSize(t, key, maxAlertingRedisClusterPayloadBytes+1)
		allocated := allocDuring(func() {
			peer.mergeFullState(payload)
		})

		if merged := state.snapshot(); len(merged) != 0 {
			t.Fatalf("oversized full state was merged (%d bytes)", len(merged[0]))
		}
		require.Less(t, allocated, uint64(maxDecodedAlloc), "oversized full state was decoded")
	})

	t.Run("alert broadcast at the limit is inserted", func(t *testing.T) {
		body := mustBroadcastJSONOfSize(t, maxAlertingRedisClusterPayloadBytes)
		capture := newAlertCapture()
		state := newAlertBroadcastState(log.NewNopLogger(), capture.moa)

		require.NoError(t, state.Merge(body))

		summaries := capture.summaries()
		require.Len(t, summaries, 1)
		if summaries[0] != broadcastSummary(body) {
			t.Fatalf("inserted broadcast summary length = %d, want %d", len(summaries[0]), len(broadcastSummary(body)))
		}
	})

	t.Run("alert broadcast above the limit is dropped before decode", func(t *testing.T) {
		capture := newAlertCapture()
		state := newAlertBroadcastState(log.NewNopLogger(), capture.moa)
		warm, err := json.Marshal(broadcastPayload("warm"))
		require.NoError(t, err)
		require.NoError(t, state.Merge(warm))
		capture.reset()

		body := mustBroadcastJSONOfSize(t, maxAlertingRedisClusterPayloadBytes+1)
		allocated := allocDuring(func() {
			require.NoError(t, state.Merge(body))
		})

		if summaries := capture.summaries(); len(summaries) != 0 {
			t.Fatalf("oversized alert broadcast was inserted (%d alerts)", len(summaries))
		}
		require.Less(t, allocated, uint64(maxDecodedAlloc), "oversized alert broadcast was decoded")
	})
}

func TestRedisPeerDropsOversizedPublishedClusterMessages(t *testing.T) {
	mr := miniredis.RunT(t)
	// Password is left empty, which is the shipped ha_redis_password default.
	peer, err := newRedisPeer(redisConfig{addr: mr.Addr()}, log.NewNopLogger(), prometheus.NewRegistry(), time.Hour)
	require.NoError(t, err)
	t.Cleanup(peer.Shutdown)

	const stateKey = "nflog"
	state := &recordingState{}
	peer.AddState(stateKey, state, nil)

	capture := newAlertCapture()
	broadcast := newAlertBroadcastState(log.NewNopLogger(), capture.moa)
	peer.AddState(alertBroadcastKey, broadcast, nil)

	publisher := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = publisher.Close() })
	ctx := context.Background()

	partialPing, err := proto.Marshal(&alertingClusterPB.Part{Key: stateKey, Data: []byte("partial-ping")})
	require.NoError(t, err)
	partialPong, err := proto.Marshal(&alertingClusterPB.Part{Key: stateKey, Data: []byte("partial-pong")})
	require.NoError(t, err)
	_, partialHugeData := mustPartOfSize(t, stateKey, maxAlertingRedisClusterPayloadBytes+1)

	publishUntilMerged(t, publisher, peer.withPrefix(stateKey), partialPing, state, []byte("partial-ping"))
	partialHuge, err := proto.Marshal(&alertingClusterPB.Part{Key: stateKey, Data: partialHugeData})
	require.NoError(t, err)
	require.NoError(t, publisher.Publish(ctx, peer.withPrefix(stateKey), string(partialHuge)).Err())
	require.NoError(t, publisher.Publish(ctx, peer.withPrefix(stateKey), string(partialPong)).Err())
	waitForMerged(t, state, []byte("partial-pong"))

	fullPing, err := proto.Marshal(&alertingClusterPB.FullState{
		Parts: []alertingClusterPB.Part{{Key: stateKey, Data: []byte("full-ping")}},
	})
	require.NoError(t, err)
	fullPong, err := proto.Marshal(&alertingClusterPB.FullState{
		Parts: []alertingClusterPB.Part{{Key: stateKey, Data: []byte("full-pong")}},
	})
	require.NoError(t, err)
	_, fullHugeData := mustFullStateOfSize(t, stateKey, maxAlertingRedisClusterPayloadBytes+1)

	publishUntilMerged(t, publisher, peer.withPrefix(fullStateChannel), fullPing, state, []byte("full-ping"))
	fullHuge, err := proto.Marshal(&alertingClusterPB.FullState{
		Parts: []alertingClusterPB.Part{{Key: stateKey, Data: fullHugeData}},
	})
	require.NoError(t, err)
	require.NoError(t, publisher.Publish(ctx, peer.withPrefix(fullStateChannel), string(fullHuge)).Err())
	require.NoError(t, publisher.Publish(ctx, peer.withPrefix(fullStateChannel), string(fullPong)).Err())
	waitForMerged(t, state, []byte("full-pong"))

	for _, merged := range state.snapshot() {
		if bytes.Equal(merged, partialHugeData) || bytes.Equal(merged, fullHugeData) {
			t.Errorf("published cluster payload was merged (%d bytes)", len(merged))
		}
	}

	broadcastPing := mustBroadcastPart(t, "broadcast-ping")
	broadcastPong := mustBroadcastPart(t, "broadcast-pong")
	broadcastHuge := mustBroadcastPartOfSize(t, maxAlertingRedisClusterPayloadBytes+1)

	publishUntilBroadcast(t, publisher, peer.withPrefix(alertBroadcastKey), broadcastPing, capture, "broadcast-ping")
	require.NoError(t, publisher.Publish(ctx, peer.withPrefix(alertBroadcastKey), string(broadcastHuge)).Err())
	require.NoError(t, publisher.Publish(ctx, peer.withPrefix(alertBroadcastKey), string(broadcastPong)).Err())
	waitForBroadcast(t, capture, "broadcast-pong")

	for _, summary := range capture.summaries() {
		if summary != "broadcast-ping" && summary != "broadcast-pong" {
			t.Errorf("published alert broadcast was inserted (%d bytes)", len(summary))
		}
	}
}

func newPayloadLimitPeer(states map[string]alertingCluster.State) *redisPeer {
	return &redisPeer{
		logger:               log.NewNopLogger(),
		states:               states,
		messagesReceived:     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "test_messages_received"}, []string{"msg_type"}),
		messagesReceivedSize: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "test_messages_received_size"}, []string{"msg_type"}),
	}
}

func mustPartOfSize(t *testing.T, key string, size int) (payload, data []byte) {
	t.Helper()
	dataLen := size
	var err error
	for range 8 {
		if dataLen < 0 {
			t.Fatalf("cannot build partial update of %d bytes", size)
		}
		data = bytes.Repeat([]byte{'A'}, dataLen)
		payload, err = proto.Marshal(&alertingClusterPB.Part{Key: key, Data: data})
		require.NoError(t, err)
		delta := size - len(payload)
		if delta == 0 {
			return payload, data
		}
		dataLen += delta
	}
	t.Fatalf("cannot build partial update of %d bytes, last size %d", size, len(payload))
	return nil, nil
}

func mustFullStateOfSize(t *testing.T, key string, size int) (payload, data []byte) {
	t.Helper()
	dataLen := size
	var err error
	for range 8 {
		if dataLen < 0 {
			t.Fatalf("cannot build full state of %d bytes", size)
		}
		data = bytes.Repeat([]byte{'B'}, dataLen)
		payload, err = proto.Marshal(&alertingClusterPB.FullState{
			Parts: []alertingClusterPB.Part{{Key: key, Data: data}},
		})
		require.NoError(t, err)
		delta := size - len(payload)
		if delta == 0 {
			return payload, data
		}
		dataLen += delta
	}
	t.Fatalf("cannot build full state of %d bytes, last size %d", size, len(payload))
	return nil, nil
}

func mustBroadcastJSONOfSize(t *testing.T, size int) []byte {
	t.Helper()
	empty, err := json.Marshal(broadcastPayload(""))
	require.NoError(t, err)
	padding := size - len(empty)
	if padding < 0 {
		t.Fatalf("broadcast envelope is %d bytes, larger than %d", len(empty), size)
	}
	payload, err := json.Marshal(broadcastPayload(bytes.Repeat([]byte{'C'}, padding)))
	require.NoError(t, err)
	require.Equal(t, size, len(payload))
	return payload
}

func mustBroadcastPart(t *testing.T, summary string) []byte {
	t.Helper()
	body, err := json.Marshal(broadcastPayload(summary))
	require.NoError(t, err)
	payload, err := proto.Marshal(&alertingClusterPB.Part{Key: alertBroadcastKey, Data: body})
	require.NoError(t, err)
	return payload
}

func mustBroadcastPartOfSize(t *testing.T, size int) []byte {
	t.Helper()
	// The Redis payload is the protobuf. Its data is the JSON body, which is
	// itself over the limit so either missing check accepts the message.
	body := mustBroadcastJSONOfSize(t, size)
	payload, err := proto.Marshal(&alertingClusterPB.Part{Key: alertBroadcastKey, Data: body})
	require.NoError(t, err)
	if len(payload) <= maxAlertingRedisClusterPayloadBytes {
		t.Fatalf("broadcast protobuf length = %d, want > %d", len(payload), maxAlertingRedisClusterPayloadBytes)
	}
	return payload
}

func broadcastPayload(summary any) AlertBroadcastPayload {
	var text string
	switch s := summary.(type) {
	case string:
		text = s
	case []byte:
		text = string(s)
	default:
		panic("broadcast summary must be a string or bytes")
	}
	return AlertBroadcastPayload{
		OrgID: 1,
		Alerts: apimodels.PostableAlerts{
			PostableAlerts: []models.PostableAlert{
				{Annotations: models.LabelSet{"summary": text}},
			},
		},
	}
}

func broadcastSummary(body []byte) string {
	var payload AlertBroadcastPayload
	if err := json.Unmarshal(body, &payload); err != nil || len(payload.Alerts.PostableAlerts) == 0 {
		return ""
	}
	return payload.Alerts.PostableAlerts[0].Annotations["summary"]
}

func publishUntilMerged(t *testing.T, publisher redis.UniversalClient, channel string, payload []byte, state *recordingState, want []byte) {
	t.Helper()
	require.Eventually(t, func() bool {
		if containsMerged(state, want) {
			return true
		}
		_ = publisher.Publish(context.Background(), channel, string(payload)).Err()
		return false
	}, 10*time.Second, 25*time.Millisecond)
}

func waitForMerged(t *testing.T, state *recordingState, want []byte) {
	t.Helper()
	require.Eventually(t, func() bool {
		return containsMerged(state, want)
	}, 10*time.Second, 25*time.Millisecond)
}

func containsMerged(state *recordingState, want []byte) bool {
	for _, merged := range state.snapshot() {
		if bytes.Equal(merged, want) {
			return true
		}
	}
	return false
}

func publishUntilBroadcast(t *testing.T, publisher redis.UniversalClient, channel string, payload []byte, capture *alertCapture, summary string) {
	t.Helper()
	require.Eventually(t, func() bool {
		if capture.hasSummary(summary) {
			return true
		}
		_ = publisher.Publish(context.Background(), channel, string(payload)).Err()
		return false
	}, 10*time.Second, 25*time.Millisecond)
}

func waitForBroadcast(t *testing.T, capture *alertCapture, summary string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return capture.hasSummary(summary)
	}, 10*time.Second, 25*time.Millisecond)
}

func allocDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

type recordingState struct {
	mu     sync.Mutex
	merged [][]byte
}

func (s *recordingState) MarshalBinary() ([]byte, error) {
	return nil, nil
}

func (s *recordingState) Merge(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.merged = append(s.merged, bytes.Clone(b))
	return nil
}

func (s *recordingState) snapshot() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.merged))
	copy(out, s.merged)
	return out
}

func (s *recordingState) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.merged = nil
}

type alertCapture struct {
	moa  *MultiOrgAlertmanager
	mu   sync.Mutex
	seen []string
}

func newAlertCapture() *alertCapture {
	am := &alertmanager_mock.AlertmanagerMock{}
	capture := &alertCapture{
		moa: &MultiOrgAlertmanager{
			logger:        log.NewNopLogger(),
			alertmanagers: map[int64]Alertmanager{},
		},
	}
	am.On("Ready").Return(true)
	am.On("PutAlerts", mock.Anything, mock.Anything).Return(nil).Run(func(args mock.Arguments) {
		alerts := args.Get(1).(apimodels.PostableAlerts)
		capture.mu.Lock()
		defer capture.mu.Unlock()
		for _, alert := range alerts.PostableAlerts {
			capture.seen = append(capture.seen, alert.Annotations["summary"])
		}
	})
	capture.moa.alertmanagers[1] = am
	return capture
}

func (c *alertCapture) summaries() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.seen))
	copy(out, c.seen)
	return out
}

func (c *alertCapture) hasSummary(summary string) bool {
	for _, seen := range c.summaries() {
		if seen == summary {
			return true
		}
	}
	return false
}

func (c *alertCapture) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = nil
}
