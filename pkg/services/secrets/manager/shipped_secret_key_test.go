package manager

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/encryption"
	encryptionprovider "github.com/grafana/grafana/pkg/services/encryption/provider"
	encryptionservice "github.com/grafana/grafana/pkg/services/encryption/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/kmsproviders/defaultprovider"
	"github.com/grafana/grafana/pkg/services/kmsproviders/osskmsproviders"
	"github.com/grafana/grafana/pkg/services/secrets"
	"github.com/grafana/grafana/pkg/services/secrets/database"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

// These tests are the spec for the shipped security.secret_key.
// They fail while a process started from unmodified conf/defaults.ini can
// encrypt or decrypt database secrets with the secret_key value published in
// that file. Refusal must happen on the encrypt and decrypt calls themselves
// and must not persist a data key first.

func TestShippedSecretKey_ProviderDoesNotWrapDataKeys(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newEncryptionService(t, cfg)

	// Use site: grafanaProvider reads security.secret_key and encrypts the data key.
	provider := defaultprovider.New(cfg, enc)
	payload := []byte("placeholder-data-key")
	wrapped, err := provider.Encrypt(ctx, payload)
	if err != nil {
		return
	}
	require.NotEmpty(t, wrapped)

	opened, decErr := enc.Decrypt(ctx, wrapped, published)
	mustNotRecover(t, payload, opened, decErr)
}

func TestShippedSecretKey_EnvelopeSecretsStayClosed(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newEncryptionService(t, cfg)
	store := database.ProvideSecretsStore(db.InitTestDB(t))

	svc, err := newSecretsService(t, cfg, store, enc)
	if err != nil {
		requireNoDataKeys(t, ctx, store)
		return
	}

	payload := []byte("placeholder-datasource-secret")
	ciphertext, err := svc.Encrypt(ctx, payload, secrets.WithoutScope())
	if err != nil {
		requireNoDataKeys(t, ctx, store)
		return
	}
	require.NotEmpty(t, ciphertext)

	opened, decErr := openEnvelopeWithPublishedKey(ctx, enc, store, published, ciphertext)
	mustNotRecover(t, payload, opened, decErr)
}

func TestShippedSecretKey_JsonSecretsStayClosed(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newEncryptionService(t, cfg)
	store := database.ProvideSecretsStore(db.InitTestDB(t))

	svc, err := newSecretsService(t, cfg, store, enc)
	if err != nil {
		requireNoDataKeys(t, ctx, store)
		return
	}

	plaintext := "placeholder-secure-json"
	encrypted, err := svc.EncryptJsonData(ctx, map[string]string{"password": plaintext}, secrets.WithoutScope())
	if err != nil {
		requireNoDataKeys(t, ctx, store)
		return
	}
	require.NotEmpty(t, encrypted["password"])

	opened, decErr := openEnvelopeWithPublishedKey(ctx, enc, store, published, encrypted["password"])
	mustNotRecover(t, []byte(plaintext), opened, decErr)
}

func TestShippedSecretKey_LegacyPayloadsStayClosed(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newEncryptionService(t, cfg)
	store := database.ProvideSecretsStore(db.InitTestDB(t))

	svc, err := newSecretsService(t, cfg, store, enc)
	if err != nil {
		requireNoDataKeys(t, ctx, store)
		return
	}

	payload := []byte("placeholder-legacy-secret")

	// Older rows were encrypted directly with security.secret_key, without an envelope prefix.
	t.Run("without algorithm prefix", func(t *testing.T) {
		legacy, err := util.Encrypt(payload, published)
		require.NoError(t, err)
		opened, decErr := svc.Decrypt(ctx, legacy)
		mustNotRecover(t, payload, opened, decErr)
	})

	t.Run("with algorithm prefix", func(t *testing.T) {
		prefixed, err := enc.Encrypt(ctx, payload, published)
		require.NoError(t, err)
		require.False(t, len(prefixed) > 0 && prefixed[0] == keyIdDelimiter)
		opened, decErr := svc.Decrypt(ctx, prefixed)
		mustNotRecover(t, payload, opened, decErr)
	})
}

func TestShippedSecretKey_DirectEncryptionStaysClosed(t *testing.T) {
	ctx := context.Background()
	cfg, published, err := loadShippedConfiguration(t)
	if err != nil {
		return
	}
	enc := newEncryptionService(t, cfg)

	// Effective key as read by the provider and by settings.KeyValue("security", "secret_key").
	effective := cfg.SectionWithEnvOverrides("security").Key("secret_key").Value()
	require.NotEmpty(t, effective)

	payload := []byte("placeholder-direct-secret")
	t.Run("encryption service", func(t *testing.T) {
		wrapped, err := enc.Encrypt(ctx, payload, effective)
		if err != nil {
			return
		}
		opened, decErr := enc.Decrypt(ctx, wrapped, published)
		mustNotRecover(t, payload, opened, decErr)
	})

	// Callers such as the external alertmanager migration encrypt with cfg.SecretKey.
	t.Run("util encrypt", func(t *testing.T) {
		raw, err := util.Encrypt(payload, cfg.SecretKey)
		if err != nil {
			return
		}
		opened, decErr := util.Decrypt(raw, published)
		mustNotRecover(t, payload, opened, decErr)
	})

	t.Run("json rollback key", func(t *testing.T) {
		jsonPayload := map[string]string{"password": "placeholder-rollback-secret"}
		encryptedJSON, err := enc.EncryptJsonData(ctx, jsonPayload, setting.ProvideProvider(cfg).KeyValue("security", "secret_key").Value())
		if err != nil {
			return
		}
		decryptedJSON, decErr := enc.DecryptJsonData(ctx, encryptedJSON, published)
		if decErr != nil {
			return
		}
		if decryptedJSON["password"] == jsonPayload["password"] {
			t.Fatal("published security.secret_key opened JSON encrypted with the configured secret_key")
		}
	})
}

func loadShippedConfiguration(t *testing.T) (*setting.Cfg, string, error) {
	t.Helper()
	root := repoRoot(t)
	defaults := filepath.Join(root, "conf", "defaults.ini")
	published := iniValue(t, defaults, "security", "secret_key")
	require.NotEmpty(t, published)

	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{HomePath: root})
	return cfg, published, err
}

func newEncryptionService(t *testing.T, cfg *setting.Cfg) *encryptionservice.Service {
	t.Helper()
	enc, err := encryptionservice.ProvideEncryptionService(
		tracing.InitializeTracerForTest(),
		encryptionprovider.Provider{},
		&usagestats.UsageStatsMock{T: t},
		cfg,
	)
	require.NoError(t, err)
	return enc
}

func newSecretsService(t *testing.T, cfg *setting.Cfg, store secrets.Store, enc encryption.Internal) (*SecretsService, error) {
	t.Helper()
	return ProvideSecretsService(
		tracing.InitializeTracerForTest(),
		store,
		osskmsproviders.ProvideService(enc, cfg, featuremgmt.WithFeatures()),
		enc,
		cfg,
		featuremgmt.WithFeatures(),
		&usagestats.UsageStatsMock{T: t},
	)
}

func requireNoDataKeys(t *testing.T, ctx context.Context, store secrets.Store) {
	t.Helper()
	keys, err := store.GetAllDataKeys(ctx)
	require.NoError(t, err)
	require.Empty(t, keys, "a data key was stored before encryption was refused")
}

// openEnvelopeWithPublishedKey decrypts a secrets-service payload using only
// the secret_key published in conf/defaults.ini and the data-key rows in the store.
func openEnvelopeWithPublishedKey(ctx context.Context, enc encryption.Internal, store secrets.Store, published string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || ciphertext[0] != keyIdDelimiter {
		return enc.Decrypt(ctx, ciphertext, published)
	}

	payload := ciphertext[1:]
	endOfKey := bytes.Index(payload, []byte{keyIdDelimiter})
	if endOfKey == -1 {
		return nil, fmt.Errorf("could not find valid key id in encrypted payload")
	}
	b64Key := payload[:endOfKey]
	payload = payload[endOfKey+1:]
	keyID := make([]byte, b64.DecodedLen(len(b64Key)))
	if _, err := b64.Decode(keyID, b64Key); err != nil {
		return nil, err
	}

	row, err := store.GetDataKey(ctx, string(keyID))
	if err != nil {
		return nil, err
	}
	dataKey, err := enc.Decrypt(ctx, row.EncryptedData, published)
	if err != nil {
		return nil, err
	}
	return enc.Decrypt(ctx, payload, string(dataKey))
}

func mustNotRecover(t *testing.T, payload, opened []byte, err error) {
	t.Helper()
	if err != nil {
		return
	}
	if bytes.Equal(payload, opened) {
		t.Fatal("published security.secret_key opened ciphertext produced from the shipped configuration")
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
