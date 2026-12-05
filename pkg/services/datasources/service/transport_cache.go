package service

import (
	"container/list"
	"net/http"
	"sync"
	"time"
)

const (
	// maxCachedTransports bounds the number of datasource transports kept in
	// memory. Each cached transport holds decrypted datasource credentials.
	maxCachedTransports = 1000
	// cachedTransportIdleTTL drops transports that have not been used for a
	// while so credentials of removed datasources are not kept indefinitely.
	cachedTransportIdleTTL = time.Hour
	// maxDeletedDatasources bounds how many recently deleted datasource ids are
	// remembered to stop in-flight copies of them from being cached again.
	maxDeletedDatasources = 10000
)

type proxyTransportCache struct {
	sync.Mutex
	cache map[int64]*cachedRoundTripper
	// lru orders cache entries by last use, most recent at the front.
	lru *list.List
	// deleted records recently deleted datasource ids and when they were
	// deleted, oldest at the front of deletedOrder.
	deleted      map[int64]*list.Element
	deletedOrder *list.List
	now          func() time.Time
}

type cachedRoundTripper struct {
	id           int64
	updated      time.Time
	roundTripper http.RoundTripper
	// transport is the base transport wrapped by roundTripper, when known.
	transport *http.Transport
	lastUsed  time.Time
	elem      *list.Element
}

type deletedDatasource struct {
	id        int64
	deletedAt time.Time
}

func newProxyTransportCache() proxyTransportCache {
	return proxyTransportCache{
		cache:        make(map[int64]*cachedRoundTripper),
		lru:          list.New(),
		deleted:      make(map[int64]*list.Element),
		deletedOrder: list.New(),
		now:          time.Now,
	}
}

func (c *cachedRoundTripper) closeIdleConnections() {
	if closer, ok := c.roundTripper.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func closeAll(entries []*cachedRoundTripper) {
	for _, e := range entries {
		e.closeIdleConnections()
	}
}

// get returns the cached round tripper for id if it was built for the given
// datasource version.
func (c *proxyTransportCache) get(id int64, updated time.Time) (http.RoundTripper, bool) {
	c.Lock()
	evicted := c.evictExpiredLocked()
	var rt http.RoundTripper
	e, ok := c.cache[id]
	if ok && e.updated.Equal(updated) {
		e.lastUsed = c.now()
		c.lru.MoveToFront(e.elem)
		rt = e.roundTripper
	}
	c.Unlock()

	closeAll(evicted)
	return rt, rt != nil
}

// put stores a newly built round tripper for id and returns the round tripper
// the caller should use.
func (c *proxyTransportCache) put(id int64, updated time.Time, rt http.RoundTripper, transport *http.Transport) http.RoundTripper {
	entry := &cachedRoundTripper{
		id:           id,
		updated:      updated,
		roundTripper: rt,
		transport:    transport,
	}

	c.Lock()
	evicted := c.evictExpiredLocked()
	result := rt
	if c.isDeletedLocked(id, updated) {
		entry = nil
	} else if existing, ok := c.cache[id]; ok {
		switch {
		case existing.updated.Equal(updated):
			// Another caller built the same version concurrently; share it.
			existing.lastUsed = c.now()
			c.lru.MoveToFront(existing.elem)
			result = existing.roundTripper
			evicted = append(evicted, entry)
			entry = nil
		case existing.updated.After(updated):
			// The caller holds an older version of the datasource; don't let it
			// replace the newer cached transport.
			entry = nil
		default:
			c.removeLocked(existing)
			evicted = append(evicted, existing)
		}
	}
	if entry != nil {
		entry.lastUsed = c.now()
		entry.elem = c.lru.PushFront(entry)
		c.cache[id] = entry
		for c.lru.Len() > maxCachedTransports {
			oldest, _ := c.lru.Back().Value.(*cachedRoundTripper)
			c.removeLocked(oldest)
			evicted = append(evicted, oldest)
		}
	}
	c.Unlock()

	closeAll(evicted)
	return result
}

// remove drops the cached round tripper for id and closes its idle connections.
func (c *proxyTransportCache) remove(id int64) {
	c.Lock()
	evicted := c.evictExpiredLocked()
	if e, ok := c.cache[id]; ok {
		c.removeLocked(e)
		evicted = append(evicted, e)
	}
	c.Unlock()

	closeAll(evicted)
}

// markDeleted drops the cached round tripper for a deleted datasource and
// refuses to cache one built from a copy of that datasource loaded before the
// deletion.
func (c *proxyTransportCache) markDeleted(id int64) {
	c.Lock()
	evicted := c.evictExpiredLocked()
	if e, ok := c.cache[id]; ok {
		c.removeLocked(e)
		evicted = append(evicted, e)
	}
	if elem, ok := c.deleted[id]; ok {
		c.deletedOrder.Remove(elem)
	}
	c.deleted[id] = c.deletedOrder.PushBack(deletedDatasource{id: id, deletedAt: c.now()})
	for c.deletedOrder.Len() > maxDeletedDatasources {
		c.removeDeletedLocked(c.deletedOrder.Front())
	}
	c.Unlock()

	closeAll(evicted)
}

// isDeleted reports whether the datasource version identified by id and
// updated was deleted.
func (c *proxyTransportCache) isDeleted(id int64, updated time.Time) bool {
	c.Lock()
	defer c.Unlock()
	return c.isDeletedLocked(id, updated)
}

func (c *proxyTransportCache) isDeletedLocked(id int64, updated time.Time) bool {
	elem, ok := c.deleted[id]
	if !ok {
		return false
	}
	d, _ := elem.Value.(deletedDatasource)
	return !updated.After(d.deletedAt)
}

func (c *proxyTransportCache) removeLocked(e *cachedRoundTripper) {
	c.lru.Remove(e.elem)
	delete(c.cache, e.id)
}

func (c *proxyTransportCache) removeDeletedLocked(elem *list.Element) {
	d, _ := elem.Value.(deletedDatasource)
	c.deletedOrder.Remove(elem)
	delete(c.deleted, d.id)
}

func (c *proxyTransportCache) evictExpiredLocked() []*cachedRoundTripper {
	var evicted []*cachedRoundTripper
	cutoff := c.now().Add(-cachedTransportIdleTTL)
	for back := c.lru.Back(); back != nil; back = c.lru.Back() {
		e, _ := back.Value.(*cachedRoundTripper)
		if e.lastUsed.After(cutoff) {
			break
		}
		c.removeLocked(e)
		evicted = append(evicted, e)
	}
	for front := c.deletedOrder.Front(); front != nil; front = c.deletedOrder.Front() {
		d, _ := front.Value.(deletedDatasource)
		if d.deletedAt.After(cutoff) {
			break
		}
		c.removeDeletedLocked(front)
	}
	return evicted
}
