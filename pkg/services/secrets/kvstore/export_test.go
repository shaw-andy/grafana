package kvstore

import (
	"reflect"
	"unsafe"

	gocache "github.com/patrickmn/go-cache"
)

// RetainedPlaintext reports plaintext still held for store.
// innerEntries and innerBytes are the SQL decryption cache.
// outerItems counts the wrapper cache, including entries that have
// expired but have not been removed.
func RetainedPlaintext(store SecretsKVStore) (innerEntries, innerBytes, outerItems int) {
	sql := unwrapSQL(store)
	sql.decryptionCache.Lock()
	defer sql.decryptionCache.Unlock()
	innerEntries = len(sql.decryptionCache.cache)
	for _, item := range sql.decryptionCache.cache {
		innerBytes += len(item.value)
	}
	if cached, ok := store.(*CachedKVStore); ok {
		outerItems = cached.cache.ItemCount()
	}
	return innerEntries, innerBytes, outerItems
}

// PlaintextCached reports whether plaintext is still stored in either cache,
// including outer-cache entries that are expired but not yet freed.
func PlaintextCached(store SecretsKVStore, plaintext string) bool {
	sql := unwrapSQL(store)
	sql.decryptionCache.Lock()
	for _, item := range sql.decryptionCache.cache {
		if item.value == plaintext {
			sql.decryptionCache.Unlock()
			return true
		}
	}
	sql.decryptionCache.Unlock()
	cached, ok := store.(*CachedKVStore)
	if !ok {
		return false
	}
	return outerCacheContains(cached, plaintext)
}

func unwrapSQL(store SecretsKVStore) *SecretsKVStoreSQL {
	switch s := store.(type) {
	case *SecretsKVStoreSQL:
		return s
	case *CachedKVStore:
		inner, err := GetUnwrappedStoreFromCache(s)
		if err != nil {
			panic(err)
		}
		return inner.(*SecretsKVStoreSQL)
	default:
		panic("unsupported secrets store")
	}
}

func outerCacheContains(cached *CachedKVStore, plaintext string) bool {
	svc := reflect.ValueOf(cached.cache).Elem()
	embedded := svc.FieldByName("Cache")
	if !embedded.IsValid() || embedded.IsNil() {
		return false
	}
	innerCache := embedded.Elem().FieldByName("cache")
	if !innerCache.IsValid() || innerCache.IsNil() {
		return false
	}
	itemsField := innerCache.Elem().FieldByName("items")
	items := reflect.NewAt(itemsField.Type(), unsafe.Pointer(itemsField.UnsafeAddr())).Elem()
	for _, key := range items.MapKeys() {
		object := items.MapIndex(key).FieldByName("Object")
		if !object.IsValid() || !object.CanInterface() {
			continue
		}
		value, ok := object.Interface().(string)
		if ok && value == plaintext {
			return true
		}
		// go-cache stores the value as interface{}; a copied Item from Items()
		// uses gocache.Item. Accept that concrete type as well.
		if item, ok := object.Interface().(gocache.Item); ok {
			if value, ok := item.Object.(string); ok && value == plaintext {
				return true
			}
		}
	}
	return false
}
