package managedstream

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newTestRedisFrameCache(t *testing.T) (*RedisFrameCache, *miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return NewRedisFrameCache(client, "test"), mini, client
}

func testFrameJSON(t *testing.T) data.FrameJSONCache {
	t.Helper()
	frameJSON, err := data.FrameToJSONCache(data.NewFrame("hello", data.NewField("value", nil, []float64{1})))
	require.NoError(t, err)
	return frameJSON
}

func TestRedisFrameCache_Miniredis(t *testing.T) {
	c, _, _ := newTestRedisFrameCache(t)
	testFrameCache(t, c)
}

func TestRedisFrameCache_LimitsChannelsPerNamespace(t *testing.T) {
	c, _, client := newTestRedisFrameCache(t)
	ctx := context.Background()
	frame := testFrameJSON(t)

	for i := 0; i < maxChannelsPerNamespace; i++ {
		_, err := c.Update(ctx, "default", fmt.Sprintf("stream/test/m%d", i), frame)
		require.NoError(t, err)
	}

	_, err := c.Update(ctx, "default", "stream/test/overflow", frame)
	require.ErrorIs(t, err, ErrTooManyChannels)

	keys, err := client.Keys(ctx, "test.managed_stream.*").Result()
	require.NoError(t, err)
	require.Len(t, keys, maxChannelsPerNamespace)

	channels, err := c.GetActiveChannels("default")
	require.NoError(t, err)
	require.Len(t, channels, maxChannelsPerNamespace)
	require.NotContains(t, channels, "stream/test/overflow")

	_, err = c.Update(ctx, "default", "stream/test/m0", frame)
	require.NoError(t, err, "existing channels keep updating at the limit")

	_, err = c.Update(ctx, "org-2", "stream/test/overflow", frame)
	require.NoError(t, err, "the limit is per namespace")
}

func TestRedisFrameCache_AcceptsNewChannelsAfterOldOnesExpire(t *testing.T) {
	c, _, _ := newTestRedisFrameCache(t)
	ctx := context.Background()
	frame := testFrameJSON(t)
	now := time.Now()
	c.now = func() time.Time { return now }

	for i := 0; i < maxChannelsPerNamespace; i++ {
		_, err := c.Update(ctx, "default", fmt.Sprintf("stream/test/m%d", i), frame)
		require.NoError(t, err)
	}
	_, err := c.Update(ctx, "default", "stream/test/new", frame)
	require.ErrorIs(t, err, ErrTooManyChannels)

	now = now.Add(frameCacheTTL + time.Second)
	_, err = c.Update(ctx, "default", "stream/test/new", frame)
	require.NoError(t, err)

	c.mu.RLock()
	defer c.mu.RUnlock()
	require.Len(t, c.frames["default"], 1)
}

func TestRedisFrameCache_DropsChannelsWhoseRedisKeyIsGone(t *testing.T) {
	c, mini, _ := newTestRedisFrameCache(t)
	ctx := context.Background()
	frame := testFrameJSON(t)

	_, err := c.Update(ctx, "default", "stream/test/cpu", frame)
	require.NoError(t, err)

	channels, err := c.GetActiveChannels("default")
	require.NoError(t, err)
	require.Contains(t, channels, "stream/test/cpu")

	mini.FastForward(frameCacheTTL + time.Second)

	channels, err = c.GetActiveChannels("default")
	require.NoError(t, err)
	require.Empty(t, channels)

	c.mu.RLock()
	defer c.mu.RUnlock()
	require.NotContains(t, c.frames, "default")
}
