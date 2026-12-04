package features

import (
	"bytes"
	"container/list"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/cespare/xxhash/v2"
	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
)

// The cache key includes the evaluation context, which callers such as the
// frontend server build from request data (Host header, baggage). These limits
// keep the memory held by the cache bounded no matter how many distinct
// contexts are evaluated.
const (
	maxCachedResponses = 32
	maxCachedBodyBytes = 64 << 10
)

type cachedEntry struct {
	key     uint64
	body    []byte
	status  int
	headers http.Header
	expiry  time.Time
}

// responseCache is a size-bounded LRU whose entries are also removed once their
// lifetime has passed, without waiting for the same key to be requested again.
type responseCache struct {
	ttl        time.Duration
	maxEntries int

	mu      sync.Mutex
	entries map[uint64]*list.Element
	order   *list.List // front is most recently used
	sweep   *time.Timer
}

func newResponseCache(ttl time.Duration, maxEntries int) *responseCache {
	return &responseCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		entries:    make(map[uint64]*list.Element),
		order:      list.New(),
	}
}

func (c *responseCache) Load(key uint64) (*cachedEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*cachedEntry)
	if !time.Now().Before(entry.expiry) {
		c.removeLocked(el)
		return nil, false
	}
	c.order.MoveToFront(el)
	return entry, true
}

func (c *responseCache) Store(entry *cachedEntry) {
	if c.maxEntries <= 0 || !time.Now().Before(entry.expiry) {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[entry.key]; ok {
		el.Value = entry
		c.order.MoveToFront(el)
	} else {
		c.entries[entry.key] = c.order.PushFront(entry)
	}
	for c.order.Len() > c.maxEntries {
		c.removeLocked(c.order.Back())
	}

	if c.sweep == nil {
		c.sweep = time.AfterFunc(time.Until(entry.expiry), c.evictExpired)
	}
}

// Range calls f for each entry while holding the cache lock; f must not call
// back into the cache.
func (c *responseCache) Range(f func(key uint64, entry *cachedEntry) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for el := c.order.Front(); el != nil; el = el.Next() {
		entry := el.Value.(*cachedEntry)
		if !f(entry.key, entry) {
			return
		}
	}
}

func (c *responseCache) evictExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	var next time.Time
	for el := c.order.Front(); el != nil; {
		entry := el.Value.(*cachedEntry)
		following := el.Next()
		if !now.Before(entry.expiry) {
			c.removeLocked(el)
		} else if next.IsZero() || entry.expiry.Before(next) {
			next = entry.expiry
		}
		el = following
	}

	if next.IsZero() {
		c.sweep = nil
		return
	}
	c.sweep = time.AfterFunc(time.Until(next), c.evictExpired)
}

func (c *responseCache) removeLocked(el *list.Element) {
	entry := c.order.Remove(el).(*cachedEntry)
	delete(c.entries, entry.key)
}

type cachedRoundTripper struct {
	next  http.RoundTripper
	cache *responseCache
	ttl   time.Duration
}

func (c *cachedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var bodyBytes []byte
	if req.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}

	key := xxhash.Sum64String(req.URL.String() + string(bodyBytes))

	if entry, ok := c.cache.Load(key); ok {
		return entryToResponse(entry), nil
	}

	// TODO: concurrent requests with the same key all miss the cache and hit the backend. Add singleflight if this becomes a problem.
	resp, err := c.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxCachedBodyBytes+1))
		if err != nil {
			_ = resp.Body.Close()
			return nil, err
		}

		if len(respBody) > maxCachedBodyBytes {
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(respBody), resp.Body), resp.Body}
			return resp, nil
		}
		_ = resp.Body.Close()

		entry := &cachedEntry{
			key:     key,
			body:    respBody,
			status:  resp.StatusCode,
			headers: resp.Header.Clone(),
			expiry:  time.Now().Add(c.ttl),
		}
		c.cache.Store(entry)

		return entryToResponse(entry), nil
	}

	return resp, nil
}

func entryToResponse(e *cachedEntry) *http.Response {
	return &http.Response{
		StatusCode: e.status,
		Status:     fmt.Sprintf("%d %s", e.status, http.StatusText(e.status)),
		Header:     e.headers.Clone(),
		Body:       io.NopCloser(bytes.NewReader(e.body)),
	}
}

func newCacheMiddleware(ttl time.Duration) sdkhttpclient.Middleware {
	cache := newResponseCache(ttl, maxCachedResponses)

	return sdkhttpclient.MiddlewareFunc(func(_ sdkhttpclient.Options, next http.RoundTripper) http.RoundTripper {
		return &cachedRoundTripper{next: next, cache: cache, ttl: ttl}
	})
}
