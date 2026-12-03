package schemaversion

import (
	"context"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
)

const defaultCacheSize = 1000

// CacheProvider is a generic cache interface for schema version providers.
type CacheProvider[T any] interface {
	// Get returns the cached value if it's still valid, otherwise calls fetch and caches the result.
	Get(ctx context.Context) T
}

// PreloadableCache is an interface for providers that support preloading the cache.
type PreloadableCache interface {
	// Preload loads data into the cache for the given namespaces.
	Preload(ctx context.Context, nsInfos []types.NamespaceInfo)
}

// ttlCache is a thread-safe, size-bounded TTL cache that fetches at most once per key at a time.
type ttlCache[T any] struct {
	cache    *expirable.LRU[string, T] // LRU cache: key to cache entry
	inFlight sync.Map                  // map[string]*sync.Mutex - per-key fetch locks
}

// newTTLCache creates a new ttlCache.
// A non-positive size turns LRU mechanism off (cache of unlimited size).
// A non-positive cacheTTL disables TTL expiration.
func newTTLCache[T any](size int, cacheTTL time.Duration) *ttlCache[T] {
	c := &ttlCache[T]{}
	c.cache = expirable.NewLRU(size, func(key string, value T) {
		c.inFlight.Delete(key)
	}, cacheTTL)
	return c
}

// getOrFetch returns the cached value for key if it's still valid, otherwise calls fetch and caches the result.
func (c *ttlCache[T]) getOrFetch(ctx context.Context, key string, fetch func(context.Context) T) T {
	// Fast path: check if cache is still valid
	if entry, ok := c.cache.Get(key); ok {
		return entry
	}

	// Get or create a per-key lock for this fetch operation
	// This ensures only one fetch happens per key at a time
	lockInterface, _ := c.inFlight.LoadOrStore(key, &sync.Mutex{})
	keyMutex := lockInterface.(*sync.Mutex)

	// Lock this specific key - other keys can still proceed
	keyMutex.Lock()
	defer keyMutex.Unlock()

	// Double-check: another goroutine might have already fetched while we waited
	if entry, ok := c.cache.Get(key); ok {
		return entry
	}

	logging.FromContext(ctx).Debug("cache miss or expired, fetching new value", "key", key)
	value := fetch(ctx)

	c.cache.Add(key, value)

	return value
}

// cachedProvider is a thread-safe TTL cache that wraps any fetch function, keyed by namespace.
type cachedProvider[T any] struct {
	fetch func(context.Context) T
	cache *ttlCache[T]
}

// newCachedProvider creates a new cachedProvider.
// The fetch function should be able to handle context with different namespaces.
// A non-positive size turns LRU mechanism off (cache of unlimited size).
// A non-positive cacheTTL disables TTL expiration.
func newCachedProvider[T any](fetch func(context.Context) T, size int, cacheTTL time.Duration) *cachedProvider[T] {
	return &cachedProvider[T]{
		fetch: fetch,
		cache: newTTLCache[T](size, cacheTTL),
	}
}

// Get returns the cached value if it's still valid, otherwise calls fetch and caches the result.
func (p *cachedProvider[T]) Get(ctx context.Context) T {
	// Get namespace info from ctx
	namespace, ok := request.NamespaceFrom(ctx)
	if !ok {
		// No namespace, fall back to direct fetch call without caching
		logging.FromContext(ctx).Warn("Unable to get namespace info from context, skipping cache")
		return p.fetch(ctx)
	}

	return p.cache.getOrFetch(ctx, namespace, p.fetch)
}

// Preload loads data into the cache for the given namespaces.
func (p *cachedProvider[T]) Preload(ctx context.Context, nsInfos []types.NamespaceInfo) {
	// Build the cache using a context with the namespace
	logging.FromContext(ctx).Info("preloading cache", "nsInfos", len(nsInfos))
	startedAt := time.Now()
	defer func() {
		logging.FromContext(ctx).Info("finished preloading cache", "nsInfos", len(nsInfos), "elapsed", time.Since(startedAt))
	}()
	for _, nsInfo := range nsInfos {
		p.cache.cache.Add(nsInfo.Value, p.fetch(request.WithNamespace(ctx, nsInfo.Value)))
	}
}
