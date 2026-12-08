package kvstore

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Bounds the decrypted-secret cache must enforce. Datasource writes reach this
// store with plaintext up to the 100MiB JSON body limit, and the decryption
// cache keeps every value it has seen.
const (
	maxSecretPlaintextBytes  = 256 << 10
	maxDecryptedCacheEntries = 32
	decryptedSecretCacheTTL  = 2 * time.Second
)

func TestIntegrationDecryptedSecretCache_RejectsOversizedPlaintext(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := newCachedSecretsStore(t)
	ctx := context.Background()
	oversized := strings.Repeat("x", maxSecretPlaintextBytes+1)
	exactly := strings.Repeat("y", maxSecretPlaintextBytes)

	err := store.Set(ctx, 1, "within-cap", "datasource", exactly)
	require.NoError(t, err)
	got, ok, err := store.Get(ctx, 1, "within-cap", "datasource")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, exactly, got)

	err = store.Set(ctx, 1, "over-cap", "datasource", oversized)
	if err == nil || PlaintextCached(store, oversized) {
		t.Fatalf("plaintext over %d bytes was stored or cached, err=%v", maxSecretPlaintextBytes, err)
	}
	_, ok, err = store.Get(ctx, 1, "over-cap", "datasource")
	require.NoError(t, err)
	require.False(t, ok, "rejected secret must not be persisted")

	small := "placeholder-secret"
	require.NoError(t, store.Set(ctx, 1, "replace-me", "datasource", small))
	err = store.Set(ctx, 1, "replace-me", "datasource", oversized)
	if err == nil || PlaintextCached(store, oversized) {
		t.Fatalf("updating with plaintext over %d bytes was stored or cached, err=%v", maxSecretPlaintextBytes, err)
	}
	got, ok, err = store.Get(ctx, 1, "replace-me", "datasource")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, small, got, "rejected update must leave the previous secret in place")
}

func TestIntegrationDecryptedSecretCache_BoundsEntriesOnWriteAndRead(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	const n = maxDecryptedCacheEntries + 8

	t.Run("second save", func(t *testing.T) {
		store := newCachedSecretsStore(t)
		for i := 0; i < n; i++ {
			namespace := fmt.Sprintf("ns-%d", i)
			require.NoError(t, store.Set(ctx, 1, namespace, "datasource", "placeholder-v1"))
			require.NoError(t, store.Set(ctx, 1, namespace, "datasource", fmt.Sprintf("placeholder-v2-%d", i)))
		}
		assertCacheBounded(t, store)
	})

	t.Run("read", func(t *testing.T) {
		store := newCachedSecretsStore(t)
		// Read through the SQL store. The outer cache returns a hit for a few
		// seconds after Set and would hide this path; a later read misses it
		// and decrypts into the unbounded map.
		inner, err := GetUnwrappedStoreFromCache(store)
		require.NoError(t, err)
		for i := 0; i < n; i++ {
			namespace := fmt.Sprintf("read-%d", i)
			require.NoError(t, store.Set(ctx, 1, namespace, "datasource", fmt.Sprintf("placeholder-%d", i)))
		}
		for i := 0; i < n; i++ {
			namespace := fmt.Sprintf("read-%d", i)
			_, ok, err := inner.Get(ctx, 1, namespace, "datasource")
			require.NoError(t, err)
			require.True(t, ok)
		}
		assertCacheBounded(t, store)
	})

	t.Run("get all", func(t *testing.T) {
		store := newCachedSecretsStore(t)
		for i := 0; i < n; i++ {
			require.NoError(t, store.Set(ctx, int64(i+1), "migration", "datasource", fmt.Sprintf("placeholder-%d", i)))
		}
		items, err := store.GetAll(ctx)
		require.NoError(t, err)
		require.Len(t, items, n)
		assertCacheBounded(t, store)
	})
}

func TestIntegrationDecryptedSecretCache_ReleasesPlaintextAfterTTL(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := newCachedSecretsStore(t)
	ctx := context.Background()
	const plaintext = "placeholder-idle-secret"
	require.NoError(t, store.Set(ctx, 1, "idle", "datasource", "placeholder-first"))
	require.NoError(t, store.Set(ctx, 1, "idle", "datasource", plaintext))

	time.Sleep(decryptedSecretCacheTTL + 500*time.Millisecond)

	innerEntries, _, outerItems := RetainedPlaintext(store)
	require.Zero(t, innerEntries, "decryption cache kept plaintext after %s without a read", decryptedSecretCacheTTL)
	require.Zero(t, outerItems, "outer cache kept plaintext after %s without a read", decryptedSecretCacheTTL)
	require.False(t, PlaintextCached(store, plaintext))

	got, ok, err := store.Get(ctx, 1, "idle", "datasource")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, plaintext, got, "the stored secret must still be readable after the cache entry expires")
}

func TestIntegrationDecryptedSecretCache_EvictsDeletedSecret(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := newCachedSecretsStore(t)
	ctx := context.Background()
	const plaintext = "placeholder-deleted-secret"
	require.NoError(t, store.Set(ctx, 1, "gone", "datasource", "placeholder-first"))
	require.NoError(t, store.Set(ctx, 1, "gone", "datasource", plaintext))
	require.NoError(t, store.Del(ctx, 1, "gone", "datasource"))

	require.False(t, PlaintextCached(store, plaintext), "deleted secret plaintext must leave the cache")
	_, ok, err := store.Get(ctx, 1, "gone", "datasource")
	require.NoError(t, err)
	require.False(t, ok)
}

func newCachedSecretsStore(t *testing.T) SecretsKVStore {
	t.Helper()
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	secretsService := manager.SetupTestService(t, fakes.NewFakeSecretsStore())
	store, err := ProvideService(sqlStore, secretsService)
	require.NoError(t, err)
	return store
}

func assertCacheBounded(t *testing.T, store SecretsKVStore) {
	t.Helper()
	innerEntries, innerBytes, outerItems := RetainedPlaintext(store)
	require.LessOrEqualf(t, innerEntries, maxDecryptedCacheEntries,
		"decryption cache retained %d plaintext secrets", innerEntries)
	require.LessOrEqualf(t, outerItems, maxDecryptedCacheEntries,
		"outer cache retained %d plaintext secrets", outerItems)
	require.LessOrEqualf(t, innerBytes, maxDecryptedCacheEntries*maxSecretPlaintextBytes,
		"decryption cache retained %d plaintext bytes", innerBytes)
}
