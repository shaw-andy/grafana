package managedstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/grafana/grafana-plugin-sdk-go/data"

	"github.com/grafana/grafana/pkg/services/live/orgchannel"
)

// ErrTooManyChannels is returned when a namespace already holds the maximum
// number of managed stream channels and a frame arrives for a new one.
var ErrTooManyChannels = errors.New("too many managed stream channels")

// maxChannelsPerNamespace bounds the channels one namespace can keep in the
// process-local map and, through it, the Redis keys this node writes.
const maxChannelsPerNamespace = 100

type redisCachedFrame struct {
	frame     data.FrameJSONCache
	expiresAt time.Time
	// version identifies the write so a concurrent Update is not undone by pruning.
	version uint64
}

// RedisFrameCache ...
type RedisFrameCache struct {
	mu          sync.RWMutex
	redisClient *redis.Client
	frames      map[string]map[string]redisCachedFrame
	keyPrefix   string
	version     uint64
	now         func() time.Time
}

// NewRedisFrameCache ...
func NewRedisFrameCache(redisClient *redis.Client, keyPrefix string) *RedisFrameCache {
	return &RedisFrameCache{
		keyPrefix:   keyPrefix,
		frames:      map[string]map[string]redisCachedFrame{},
		redisClient: redisClient,
		now:         time.Now,
	}
}

// GetActiveChannels returns the channels whose frame is still present in Redis.
// Channels whose Redis key has expired or been evicted are dropped from the
// process-local map.
func (c *RedisFrameCache) GetActiveChannels(ns string) (map[string]json.RawMessage, error) {
	now := c.now()
	c.mu.RLock()
	snapshot := make(map[string]redisCachedFrame, len(c.frames[ns]))
	for ch, f := range c.frames[ns] {
		snapshot[ch] = f
	}
	c.mu.RUnlock()
	if len(snapshot) == 0 {
		return nil, nil
	}

	ctx := context.Background()
	stale := make(map[string]uint64)
	existsReplies := make(map[string]*redis.IntCmd, len(snapshot))
	_, err := c.redisClient.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for ch, f := range snapshot {
			if !now.Before(f.expiresAt) {
				stale[ch] = f.version
				continue
			}
			existsReplies[ch] = pipe.Exists(ctx, c.getCacheKey(orgchannel.PrependK8sNamespace(ns, ch)))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("error checking frame cache keys in redis: %w", err)
	}

	info := make(map[string]json.RawMessage, len(existsReplies))
	for ch, reply := range existsReplies {
		if reply.Val() == 0 {
			stale[ch] = snapshot[ch].version
			continue
		}
		frame := snapshot[ch].frame
		info[ch] = frame.Bytes(data.IncludeSchemaOnly)
	}

	if len(stale) > 0 {
		c.mu.Lock()
		for ch, version := range stale {
			if cur, ok := c.frames[ns][ch]; ok && cur.version == version {
				delete(c.frames[ns], ch)
			}
		}
		if len(c.frames[ns]) == 0 {
			delete(c.frames, ns)
		}
		c.mu.Unlock()
	}
	return info, nil
}

func (c *RedisFrameCache) GetFrame(ctx context.Context, ns string, channel string) (json.RawMessage, bool, error) {
	key := c.getCacheKey(orgchannel.PrependK8sNamespace(ns, channel))
	cmd := c.redisClient.HGetAll(ctx, key)
	result, err := cmd.Result()
	if err != nil {
		return nil, false, err
	}
	if len(result) == 0 {
		return nil, false, nil
	}
	return json.RawMessage(result["frame"]), true, nil
}

const (
	frameCacheTTL = 7 * 24 * time.Hour
)

func (c *RedisFrameCache) Update(ctx context.Context, ns string, channel string, jsonFrame data.FrameJSONCache) (bool, error) {
	now := c.now()
	c.mu.Lock()
	nsFrames, ok := c.frames[ns]
	if !ok {
		nsFrames = map[string]redisCachedFrame{}
		c.frames[ns] = nsFrames
	}
	if _, exists := nsFrames[channel]; !exists && len(nsFrames) >= maxChannelsPerNamespace {
		for ch, f := range nsFrames {
			if !now.Before(f.expiresAt) {
				delete(nsFrames, ch)
			}
		}
		if len(nsFrames) >= maxChannelsPerNamespace {
			c.mu.Unlock()
			return false, ErrTooManyChannels
		}
	}
	c.version++
	nsFrames[channel] = redisCachedFrame{
		frame:     jsonFrame,
		expiresAt: now.Add(frameCacheTTL),
		version:   c.version,
	}
	c.mu.Unlock()

	stringSchema := string(jsonFrame.Bytes(data.IncludeSchemaOnly))

	key := c.getCacheKey(orgchannel.PrependK8sNamespace(ns, channel))

	var mapReply *redis.MapStringStringCmd
	replies, err := c.redisClient.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		mapReply = pipe.HGetAll(ctx, key)
		pipe.HMSet(ctx, key, map[string]string{
			"schema": stringSchema,
			"frame":  string(jsonFrame.Bytes(data.IncludeAll)),
		})
		pipe.Expire(ctx, key, frameCacheTTL)
		return nil
	})
	if err != nil {
		return false, err
	}
	if len(replies) == 0 {
		return false, errors.New("no replies in response")
	}
	if mapReply.Err() != nil {
		return false, fmt.Errorf("error getting existing frame from redis: %w", mapReply.Err())
	}

	result, err := mapReply.Result()
	if err != nil {
		return false, err
	}
	if len(result) == 0 {
		return true, nil
	}
	return result["schema"] != stringSchema, nil
}

func (c *RedisFrameCache) getCacheKey(channelID string) string {
	return c.keyPrefix + ".managed_stream." + channelID
}
