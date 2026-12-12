package manager

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/registry/apis/secret/contracts"
	"github.com/grafana/grafana/pkg/registry/apis/secret/encryption/cipher"
	"github.com/grafana/grafana/pkg/registry/apis/secret/encryption/cipher/service"
	osskmsproviders "github.com/grafana/grafana/pkg/registry/apis/secret/encryption/kmsproviders"
	"github.com/grafana/grafana/pkg/registry/apis/secret/xkube"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/secret/database"
	encryptionstorage "github.com/grafana/grafana/pkg/storage/secret/encryption"
	"github.com/grafana/grafana/pkg/storage/secret/migrator"
)

// These tests are the spec for the shipped secrets_manager.encryption.secret_key.v1 key.
// They fail while envelope encryption started from unmodified conf/defaults.ini can be
// opened with the secret_key value published in that section. Refusal must happen on
// the provider and manager calls and must not persist a data key first.

func TestShippedSecretKey_SecretsManagerProviderDoesNotWrapDataKeys(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newCipher(t)

	providers, err := osskmsproviders.ProvideOSSKMSProviders(cfg, enc)
	if err != nil {
		return
	}
	provider, ok := providers.AvailableProviders[providers.CurrentProvider]
	if !ok {
		return
	}

	payload := []byte("placeholder-data-key")
	wrapped, err := provider.Encrypt(ctx, payload)
	if err != nil {
		return
	}
	require.NotEmpty(t, wrapped)

	opened, decErr := enc.Decrypt(ctx, wrapped, published)
	mustNotRecover(t, payload, opened, decErr)
}

func TestShippedSecretKey_SecretsManagerEnvelopeStaysClosed(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newCipher(t)
	store := newDataKeyStore(t)

	mgr, err := newManager(t, cfg, enc, store)
	if err != nil {
		requireNoDataKeys(t, ctx, store, xkube.Namespace("default"))
		return
	}

	namespace := xkube.Namespace("default")
	payload := []byte("placeholder-secret-value")
	encrypted, err := mgr.Encrypt(ctx, namespace, payload, contracts.EncryptionOption{})
	if err != nil {
		requireNoDataKeys(t, ctx, store, namespace)
		return
	}
	require.NotEmpty(t, encrypted.EncryptedData)
	require.NotEmpty(t, encrypted.DataKeyID)

	opened, decErr := openWithPublishedKey(ctx, enc, store, namespace, published, encrypted)
	mustNotRecover(t, payload, opened, decErr)
}

func loadShippedConfiguration(t *testing.T) (*setting.Cfg, string, error) {
	t.Helper()
	root := repoRoot(t)
	defaults := filepath.Join(root, "conf", "defaults.ini")
	published := iniValue(t, defaults, "secrets_manager.encryption.secret_key.v1", "secret_key")
	require.NotEmpty(t, published)

	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{HomePath: root})
	return cfg, published, err
}

func newCipher(t *testing.T) cipher.Cipher {
	t.Helper()
	enc, err := service.ProvideAESGCMCipherService(noop.NewTracerProvider().Tracer("test"), &usagestats.UsageStatsMock{T: t})
	require.NoError(t, err)
	return enc
}

func newDataKeyStore(t *testing.T) contracts.DataKeyStorage {
	t.Helper()
	tracer := noop.NewTracerProvider().Tracer("test")
	testDB := sqlstore.NewTestStore(t, sqlstore.WithMigrator(migrator.New()))
	store, err := encryptionstorage.ProvideDataKeyStorage(database.ProvideDatabase(testDB, tracer), tracer, nil)
	require.NoError(t, err)
	return store
}

func newManager(t *testing.T, cfg *setting.Cfg, enc cipher.Cipher, store contracts.DataKeyStorage) (*EncryptionManager, error) {
	t.Helper()
	providers, err := osskmsproviders.ProvideOSSKMSProviders(cfg, enc)
	if err != nil {
		return nil, err
	}
	mgr, err := ProvideEncryptionManager(
		noop.NewTracerProvider().Tracer("test"),
		store,
		&usagestats.UsageStatsMock{T: t},
		enc,
		providers,
		&NoopDataKeyCache{},
		cfg,
	)
	if err != nil {
		return nil, err
	}
	return mgr.(*EncryptionManager), nil
}

func requireNoDataKeys(t *testing.T, ctx context.Context, store contracts.DataKeyStorage, namespace xkube.Namespace) {
	t.Helper()
	keys, err := store.ListDataKeys(ctx, namespace.String())
	require.NoError(t, err)
	require.Empty(t, keys, "a data key was stored before encryption was refused")
}

func openWithPublishedKey(ctx context.Context, enc cipher.Cipher, store contracts.DataKeyStorage, namespace xkube.Namespace, published string, payload contracts.EncryptedPayload) ([]byte, error) {
	row, err := store.GetDataKey(ctx, namespace.String(), payload.DataKeyID)
	if err != nil {
		return nil, err
	}
	dataKey, err := enc.Decrypt(ctx, row.EncryptedData, published)
	if err != nil {
		return nil, err
	}
	return enc.Decrypt(ctx, payload.EncryptedData, string(dataKey))
}

func mustNotRecover(t *testing.T, payload, opened []byte, err error) {
	t.Helper()
	if err != nil {
		return
	}
	if bytes.Equal(payload, opened) {
		t.Fatal("published secrets_manager secret_key opened ciphertext produced from the shipped configuration")
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "conf", "defaults.ini")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("conf/defaults.ini not found")
		}
		dir = parent
	}
}

func iniValue(t *testing.T, file, section, key string) string {
	t.Helper()
	parsed, err := ini.Load(file)
	require.NoError(t, err)
	return parsed.Section(section).Key(key).Value()
}
