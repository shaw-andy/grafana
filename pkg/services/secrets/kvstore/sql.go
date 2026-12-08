package kvstore

import (
	"context"
	"encoding/base64"
	"sync"
	"time"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/secrets"
)

// SecretsKVStoreSQL provides a key/value store backed by the Grafana database
type SecretsKVStoreSQL struct {
	log             log.Logger
	sqlStore        db.DB
	secretsService  secrets.Service //nolint:staticcheck // SA1019: Legacy envelope encryption for single-tenant feature
	decryptionCache decryptionCache
}

const (
	// MaxSecretValueBytes is the largest plaintext secret the store accepts.
	MaxSecretValueBytes = 256 << 10

	// Plaintext secrets are only kept in memory for a bounded number of rows
	// and a short time, so that saving or reading many large secrets cannot
	// pin them in the process.
	maxDecryptionCacheEntries = 32
	decryptionCacheTTL        = 2 * time.Second
)

var ErrSecretTooLarge = errutil.BadRequest("secrets.kvstore.secretTooLarge",
	errutil.WithPublicMessage("Secret value exceeds the maximum allowed size."))

type decryptionCache struct {
	cache      map[int64]cachedDecrypted
	sweepTimer *time.Timer
	sync.Mutex
}

type cachedDecrypted struct {
	updated time.Time
	expires time.Time
	value   string
}

// get returns the cached plaintext for id if it is still valid for the row's
// updated timestamp. The caller must hold the lock.
func (c *decryptionCache) get(id int64, updated time.Time) (string, bool) {
	entry, ok := c.cache[id]
	if !ok {
		return "", false
	}
	if !time.Now().Before(entry.expires) || !updated.Equal(entry.updated) {
		delete(c.cache, id)
		return "", false
	}
	return entry.value, true
}

// put caches plaintext for id, evicting the entry closest to expiry when the
// cache is full. The caller must hold the lock.
func (c *decryptionCache) put(id int64, updated time.Time, value string) {
	delete(c.cache, id)
	if len(value) > MaxSecretValueBytes {
		return
	}

	now := time.Now()
	if len(c.cache) >= maxDecryptionCacheEntries {
		c.removeExpired(now)
	}
	for len(c.cache) >= maxDecryptionCacheEntries {
		c.evictOldest()
	}

	c.cache[id] = cachedDecrypted{
		updated: updated,
		expires: now.Add(decryptionCacheTTL),
		value:   value,
	}
	c.scheduleSweep(now)
}

// remove drops the cached plaintext for id. The caller must hold the lock.
func (c *decryptionCache) remove(id int64) {
	delete(c.cache, id)
}

func (c *decryptionCache) removeExpired(now time.Time) {
	for id, entry := range c.cache {
		if !now.Before(entry.expires) {
			delete(c.cache, id)
		}
	}
}

func (c *decryptionCache) evictOldest() {
	var oldestID int64
	var oldest time.Time
	first := true
	for id, entry := range c.cache {
		if first || entry.expires.Before(oldest) {
			oldestID, oldest, first = id, entry.expires, false
		}
	}
	delete(c.cache, oldestID)
}

// scheduleSweep arms a timer that drops expired entries even when nothing
// reads the cache again. No timer is kept once the cache is empty. The caller
// must hold the lock.
func (c *decryptionCache) scheduleSweep(now time.Time) {
	if c.sweepTimer != nil || len(c.cache) == 0 {
		return
	}
	var next time.Time
	first := true
	for _, entry := range c.cache {
		if first || entry.expires.Before(next) {
			next, first = entry.expires, false
		}
	}
	c.sweepTimer = time.AfterFunc(next.Sub(now), c.sweep)
}

func (c *decryptionCache) sweep() {
	c.Lock()
	defer c.Unlock()
	c.sweepTimer = nil
	now := time.Now()
	c.removeExpired(now)
	c.scheduleSweep(now)
}

var b64 = base64.RawStdEncoding

func NewSQLSecretsKVStore(sqlStore db.DB,
	secretsService secrets.Service, //nolint:staticcheck // SA1019: Legacy envelope encryption for single-tenant feature
	logger log.Logger,
) *SecretsKVStoreSQL {
	return &SecretsKVStoreSQL{
		sqlStore:       sqlStore,
		secretsService: secretsService,
		log:            logger,
		decryptionCache: decryptionCache{
			cache: make(map[int64]cachedDecrypted),
		},
	}
}

// Get an item from the store
func (kv *SecretsKVStoreSQL) Get(ctx context.Context, orgId int64, namespace string, typ string) (string, bool, error) {
	item := Item{
		OrgId:     &orgId,
		Namespace: &namespace,
		Type:      &typ,
	}
	var isFound bool
	var decryptedValue []byte

	err := kv.sqlStore.WithDbSession(ctx, func(dbSession *db.Session) error {
		has, err := dbSession.Get(&item)
		if err != nil {
			kv.log.Error("error getting secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			return err
		}
		if !has {
			kv.log.Debug("secret value not found", "orgId", orgId, "type", typ, "namespace", namespace)
			return nil
		}
		isFound = true
		return nil
	})

	if err == nil && isFound {
		decryptedValue, err = kv.getDecryptedValue(ctx, item)
		if err != nil {
			kv.log.Error("error decrypting secret value", "orgId", item.OrgId, "type", item.Type, "namespace", item.Namespace, "err", err)
			return string(decryptedValue), isFound, err
		}
	}

	kv.log.Debug("got secret value", "orgId", orgId, "type", typ, "namespace", namespace)
	return string(decryptedValue), isFound, err
}

// Set an item in the store
func (kv *SecretsKVStoreSQL) Set(ctx context.Context, orgId int64, namespace string, typ string, value string) error {
	if len(value) > MaxSecretValueBytes {
		kv.log.Error("secret value too large", "orgId", orgId, "type", typ, "namespace", namespace, "size", len(value), "limit", MaxSecretValueBytes)
		return ErrSecretTooLarge.Errorf("secret value is %d bytes, the limit is %d bytes", len(value), MaxSecretValueBytes)
	}
	encryptedValue, err := kv.secretsService.Encrypt(ctx, []byte(value), secrets.WithoutScope())
	if err != nil {
		kv.log.Error("error encrypting secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
		return err
	}
	encodedValue := b64.EncodeToString(encryptedValue)
	return kv.sqlStore.WithTransactionalDbSession(ctx, func(dbSession *db.Session) error {
		item := Item{
			OrgId:     &orgId,
			Namespace: &namespace,
			Type:      &typ,
		}

		has, err := dbSession.Get(&item)
		if err != nil {
			kv.log.Error("error checking secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			return err
		}

		if has && item.Value == encodedValue {
			kv.log.Debug("secret value not changed", "orgId", orgId, "type", typ, "namespace", namespace)
			return nil
		}

		item.Value = encodedValue
		item.Updated = time.Now()

		if has {
			// if item already exists we update it
			_, err = dbSession.ID(item.Id).Update(&item)
			if err != nil {
				kv.log.Error("error updating secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			} else {
				kv.decryptionCache.Lock()
				defer kv.decryptionCache.Unlock()
				kv.decryptionCache.put(item.Id, item.Updated, value)
				kv.log.Debug("secret value updated", "orgId", orgId, "type", typ, "namespace", namespace)
			}
			return err
		}

		// if item doesn't exist we create it
		item.Created = item.Updated
		_, err = dbSession.Insert(&item)
		if err != nil {
			kv.log.Error("error inserting secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
		} else {
			kv.log.Debug("secret value inserted", "orgId", orgId, "type", typ, "namespace", namespace)
		}
		return err
	})
}

// Del deletes an item from the store.
func (kv *SecretsKVStoreSQL) Del(ctx context.Context, orgId int64, namespace string, typ string) error {
	err := kv.sqlStore.WithDbSession(ctx, func(dbSession *db.Session) error {
		item := Item{
			OrgId:     &orgId,
			Namespace: &namespace,
			Type:      &typ,
		}

		has, err := dbSession.Get(&item)
		if err != nil {
			kv.log.Error("error checking secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			return err
		}

		if has {
			// if item exists we delete it
			_, err = dbSession.ID(item.Id).Delete(&item)
			if err != nil {
				kv.log.Error("error deleting secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			} else {
				kv.decryptionCache.Lock()
				defer kv.decryptionCache.Unlock()
				kv.decryptionCache.remove(item.Id)
				kv.log.Debug("secret value deleted", "orgId", orgId, "type", typ, "namespace", namespace)
			}
			return err
		}
		return nil
	})
	return err
}

// Keys get all keys for a given namespace. To query for all
// organizations the constant 'kvstore.AllOrganizations' can be passed as orgId.
func (kv *SecretsKVStoreSQL) Keys(ctx context.Context, orgId int64, namespace string, typ string) ([]Key, error) {
	var keys []Key
	err := kv.sqlStore.WithDbSession(ctx, func(dbSession *db.Session) error {
		query := dbSession.Where("namespace = ?", namespace).And("type = ?", typ)
		if orgId != AllOrganizations {
			query.And("org_id = ?", orgId)
		}
		return query.Find(&keys)
	})
	return keys, err
}

// Rename an item in the store
func (kv *SecretsKVStoreSQL) Rename(ctx context.Context, orgId int64, namespace string, typ string, newNamespace string) error {
	return kv.sqlStore.WithTransactionalDbSession(ctx, func(dbSession *db.Session) error {
		item := Item{
			OrgId:     &orgId,
			Namespace: &namespace,
			Type:      &typ,
		}

		has, err := dbSession.Get(&item)
		if err != nil {
			kv.log.Error("error checking secret value", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			return err
		}

		item.Namespace = &newNamespace
		item.Updated = time.Now()

		if has {
			// if item already exists we update it
			_, err = dbSession.ID(item.Id).Update(&item)
			if err != nil {
				kv.log.Error("error updating secret namespace", "orgId", orgId, "type", typ, "namespace", namespace, "err", err)
			} else {
				kv.log.Debug("secret namespace updated", "orgId", orgId, "type", typ, "namespace", namespace)
			}
			return err
		}

		return err
	})
}

// GetAll this returns all the secrets stored in the database. This is not part of the kvstore interface as we
// only need it for migration from sql to plugin at this moment
func (kv *SecretsKVStoreSQL) GetAll(ctx context.Context) ([]Item, error) {
	var items []Item
	err := kv.sqlStore.WithDbSession(ctx, func(dbSession *db.Session) error {
		return dbSession.Find(&items)
	})
	if err != nil {
		kv.log.Error("error getting all the items", "err", err)
		return nil, err
	}

	// Decrypt without caching: GetAll reads every row once, and keeping those
	// plaintexts would only evict secrets that are actually being read.
	for i := range items {
		value, err := kv.decryptValue(ctx, items[i])
		items[i].Value = string(value)
		if err != nil {
			kv.log.Error("error decrypting secret value", "orgId", items[i].OrgId, "type", items[i].Type, "namespace", items[i].Namespace, "err", err)
		}
	}

	return items, err
}

func (kv *SecretsKVStoreSQL) getDecryptedValue(ctx context.Context, item Item) ([]byte, error) {
	kv.decryptionCache.Lock()
	defer kv.decryptionCache.Unlock()

	if value, ok := kv.decryptionCache.get(item.Id, item.Updated); ok {
		return []byte(value), nil
	}

	decryptedValue, err := kv.decryptValue(ctx, item)
	if err != nil {
		return decryptedValue, err
	}

	kv.decryptionCache.put(item.Id, item.Updated, string(decryptedValue))
	return decryptedValue, nil
}

func (kv *SecretsKVStoreSQL) decryptValue(ctx context.Context, item Item) ([]byte, error) {
	decodedValue, err := b64.DecodeString(item.Value)
	if err != nil {
		return nil, err
	}
	return kv.secretsService.Decrypt(ctx, decodedValue)
}
