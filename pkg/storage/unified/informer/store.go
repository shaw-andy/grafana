package informer

import (
	"context"
	"maps"
	"sync"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"
)

// Cache is the read + write-through surface of a Store: read the current
// snapshot and write individual objects through between re-lists. A reader that
// keeps a count warm (e.g. a controller getter) takes this rather than the full
// Store.
type Cache interface {
	List(ctx context.Context) []runtime.Object
	Update(ctx context.Context, obj runtime.Object)
	Delete(ctx context.Context, namespace, name string)
}

// Store is the informer's snapshot of a resource kind, keyed by namespace/name.
// It is refreshed wholesale on each re-list (Replace) and can be written through
// between re-lists (Update/Delete) by a reader that has just read the object
// from the API. It is a staleness-tolerant view — never a source of truth for a
// read a reconcile depends on — meant for counts and other cheap, resync-cadence
// reads.
//
// Only API reads change the snapshot. Live notifications carry nothing but an
// identity and a resource version that the publisher chose, so the informer
// records them with ObserveLiveAdd/ObserveLiveDelete purely to avoid
// re-dispatching on the next re-list a change it already delivered live; they
// never add, remove, or retain an object in List.
//
// The informer owns a Store (it refreshes it via Replace); a reader shares it as
// a Cache. Construct one with NewStore.
type Store interface {
	Cache
	// Replace swaps the store's contents for objs — the snapshot a LIST read at
	// listRV — and reports the diff against the previous snapshot as three sets:
	// added (keys not present before), updated (keys present before and now), and
	// removed (keys present before but absent now, carrying their last-known
	// state). The informer dispatches added as OnAdd — so add-only handlers still
	// wake for an object first seen by a re-list — updated as OnUpdate, and removed
	// as OnDelete.
	//
	// A key the informer already delivered live is not re-dispatched as new: a
	// listed key with a pending live add is reported as updated, and a vanished
	// key with a pending live delete is not reported as removed.
	//
	// listRV reconciles the snapshot against reader write-throughs that raced it:
	// an object a reader wrote after the previous Replace, at a resource version
	// newer than listRV, is carried forward once rather than reported removed.
	// Pass 0 to disable this (a plain wholesale swap).
	Replace(objs []runtime.Object, listRV int64) (added, updated, removed []runtime.Object)
	// ObserveLiveAdd records that the informer delivered a live add for the key.
	ObserveLiveAdd(ctx context.Context, namespace, name string)
	// ObserveLiveDelete records that the informer delivered a live delete for the
	// key.
	ObserveLiveDelete(ctx context.Context, namespace, name string)
}

// entry is a stored object tagged with the resource version it was read at.
// wroteThrough marks an object a reader wrote after the last Replace, the only
// kind Replace may carry forward when the next snapshot omits it.
type entry struct {
	obj          runtime.Object
	rv           int64
	wroteThrough bool
}

// liveMark records the last live notification seen for a key. It is kept for
// at most two Replaces: the LIST that follows the notification may have been
// read before it, so the one after that is the first that must reflect it.
type liveMark struct {
	deleted bool
	aged    bool // survived one Replace already
}

// store is the in-memory Store implementation.
type store struct {
	mu    sync.Mutex
	items map[string]entry
	live  map[string]liveMark
}

var (
	_ Store = (*store)(nil)
	_ Cache = (*store)(nil)
)

// NewStore returns an empty Store, ready to be shared between an Informer (which
// refreshes it on each re-list) and a reader such as a getter (which reads it,
// and may write through fresh reads to keep it warm).
func NewStore() Store {
	return &store{items: map[string]entry{}, live: map[string]liveMark{}}
}

// List returns a snapshot of the objects in the store. It returns an empty
// (non-nil) slice before the first Replace. The context is accepted for signature
// parity with API-backed readers; the read itself is in-memory.
func (s *store) List(_ context.Context) []runtime.Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]runtime.Object, 0, len(s.items))
	for _, e := range s.items {
		out = append(out, e.obj)
	}
	return out
}

// Update writes obj into the store, keyed by namespace/name and tagged with its
// resource version — the write-through a reader uses to keep the store warm
// between re-lists with an object it just read from the API.
func (s *store) Update(_ context.Context, obj runtime.Object) {
	key, err := cache.MetaNamespaceKeyFunc(obj)
	if err != nil {
		return
	}
	rv := objectResourceVersion(obj)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[key] = entry{obj: obj, rv: rv, wroteThrough: true}
}

// Delete removes an object from the store, the write-through counterpart to
// Update for a reader that has just observed the object is gone (a NotFound).
func (s *store) Delete(_ context.Context, namespace, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, keyFor(namespace, name))
}

// ObserveLiveAdd records a delivered live add; see Store.
func (s *store) ObserveLiveAdd(_ context.Context, namespace, name string) {
	s.observeLive(keyFor(namespace, name), false)
}

// ObserveLiveDelete records a delivered live delete; see Store.
func (s *store) ObserveLiveDelete(_ context.Context, namespace, name string) {
	s.observeLive(keyFor(namespace, name), true)
}

func (s *store) observeLive(key string, deleted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live[key] = liveMark{deleted: deleted}
}

// Replace swaps the store's contents for objs and returns the add/update/remove
// diff against the previous snapshot. See Store.Replace.
func (s *store) Replace(objs []runtime.Object, listRV int64) (added, updated, removed []runtime.Object) {
	next := make(map[string]entry, len(objs))
	for _, obj := range objs {
		if key, err := cache.MetaNamespaceKeyFunc(obj); err == nil {
			next[key] = entry{obj: obj, rv: objectResourceVersion(obj)}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.items

	// A non-positive listRV means the caller could not date the snapshot (an
	// older server, or unparseable list metadata); do a plain wholesale swap
	// rather than compare against it — every positive object RV would otherwise
	// read as newer than a zero snapshot.
	reconcile := listRV > 0

	result := make(map[string]entry, len(next))
	maps.Copy(result, next)

	// Classify snapshot objects in objs order (not map order) so added/updated
	// are deterministic. A LIST carries no duplicate keys, but guard anyway.
	seen := make(map[string]struct{}, len(objs))
	for _, obj := range objs {
		key, err := cache.MetaNamespaceKeyFunc(obj)
		if err != nil {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		e := next[key]
		if _, ok := prev[key]; ok {
			updated = append(updated, e.obj)
			continue
		}
		if m, ok := s.live[key]; ok && !m.deleted {
			// Already delivered as a live add; re-list it as an update.
			updated = append(updated, e.obj)
			continue
		}
		added = append(added, e.obj)
	}

	for key, e := range prev {
		if _, ok := next[key]; ok {
			continue
		}
		// A reader read this object from the API after the previous Replace, at a
		// version newer than this snapshot, so the snapshot predates it. Carry it
		// forward once; if the next snapshot still omits it, it is removed.
		if reconcile && e.wroteThrough && e.rv > listRV {
			result[key] = entry{obj: e.obj, rv: e.rv}
			continue
		}
		if m, ok := s.live[key]; ok && m.deleted {
			continue // already delivered as a live delete
		}
		removed = append(removed, e.obj)
	}

	nextLive := make(map[string]liveMark, len(s.live))
	for key, m := range s.live {
		if m.aged {
			continue
		}
		m.aged = true
		nextLive[key] = m
	}

	s.items = result
	s.live = nextLive
	return added, updated, removed
}

// keyFor builds the namespace/name store key, matching cache.MetaNamespaceKeyFunc
// for the cluster-scoped (empty namespace) and namespaced cases.
func keyFor(namespace, name string) string {
	if namespace == "" {
		return name
	}
	return namespace + "/" + name
}
