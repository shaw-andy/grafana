package manager

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"gopkg.in/ini.v1"

	secretv1beta1 "github.com/grafana/grafana/apps/secret/pkg/apis/secret/v1beta1"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/registry/apis/secret/contracts"
	"github.com/grafana/grafana/pkg/registry/apis/secret/encryption"
	"github.com/grafana/grafana/pkg/registry/apis/secret/encryption/cipher"
	cipherservice "github.com/grafana/grafana/pkg/registry/apis/secret/encryption/cipher/service"
	osskmsproviders "github.com/grafana/grafana/pkg/registry/apis/secret/encryption/kmsproviders"
	"github.com/grafana/grafana/pkg/registry/apis/secret/secretkeeper/sqlkeeper"
	"github.com/grafana/grafana/pkg/registry/apis/secret/xkube"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/secret/database"
	encryptionstorage "github.com/grafana/grafana/pkg/storage/secret/encryption"
	"github.com/grafana/grafana/pkg/storage/secret/migrator"
	"github.com/grafana/grafana/pkg/util"
)

const (
	shippedSecretKeySection = "secrets_manager.encryption.secret_key.v1"
	shippedSecretKeyName    = "secret_key"
	shippedProviderID       = "secret_key.v1"
	// Obvious placeholder. Not a credential.
	secureValuePlaceholder = "git-sync-token-placeholder"
	// Obvious placeholder. Not a credential.
	operatorKeyPlaceholder = "operator-supplied-placeholder"
)

// Tests in this file are the spec for the shipped secrets-manager key.
// They fail while a default install encrypts data keys with the secret_key
// value committed in conf/defaults.ini.

func TestShippedSecretsManagerKey_DefaultInstallPersistsInstanceKey(t *testing.T) {
	home := copyDefaultsHome(t)
	first := mustLoadHome(t, home)
	second := mustLoadHome(t, home)

	shipped := shippedSecretKey(t, filepath.Join(repoRoot(t), "conf", "defaults.ini"))
	firstKey := effectiveSecretKey(first)
	secondKey := effectiveSecretKey(second)

	if firstKey == "" || secondKey == "" {
		t.Fatal("default install has no secrets_manager.encryption.secret_key.v1 secret_key after startup")
	}
	if shipped != "" && (firstKey == shipped || secondKey == shipped) {
		t.Fatal("startup left the shipped conf/defaults.ini secret_key.v1 value in place")
	}
	if firstKey != secondKey {
		t.Fatal("instance secret_key.v1 changed across startups, so previously stored data keys cannot be decrypted")
	}
	if first.Env != "production" {
		t.Fatal("conf/defaults.ini must load as production for this check")
	}
}

func TestShippedSecretsManagerKey_ProductionRejectsShippedProviderKey(t *testing.T) {
	shipped := shippedSecretKey(t, filepath.Join(repoRoot(t), "conf", "defaults.ini"))
	if shipped == "" {
		t.Fatal("conf/defaults.ini no longer contains secrets_manager.encryption.secret_key.v1 secret_key; rejection must still treat that historical shipped value as unusable")
	}

	cfg := setting.NewCfg()
	cfg.Env = "production"
	cfg.SecretsManagement.CurrentEncryptionProvider = shippedProviderID
	cfg.SecretsManagement.ConfiguredKMSProviders = map[string]map[string]string{
		shippedProviderID: {shippedSecretKeyName: shipped},
	}

	enc := newCipher(t)
	_, err := osskmsproviders.ProvideOSSKMSProviders(cfg, enc)
	require.Error(t, err, "production must reject the secret_key.v1 value shipped in conf/defaults.ini")
}

func TestShippedSecretsManagerKey_DatabaseCopyCannotReadNewSecureValue(t *testing.T) {
	home := copyDefaultsHome(t)
	defaultsPath := filepath.Join(home, "conf", "defaults.ini")
	shipped := shippedSecretKey(t, defaultsPath)
	cfg := mustLoadHome(t, home)
	stack := newSecretsStack(t, cfg)

	ns := xkube.Namespace("org-1")
	keeperCfg := secretv1beta1.NewNamedKeeperConfig(contracts.SystemKeeperName, &secretv1beta1.SystemKeeperConfig{})
	_, err := stack.keeper.Store(context.Background(), keeperCfg, ns, "git-sync-token", 1, secureValuePlaceholder)
	require.NoError(t, err)

	exposed, err := stack.keeper.Expose(context.Background(), keeperCfg, ns, "git-sync-token", 1)
	require.NoError(t, err)
	require.Equal(t, secureValuePlaceholder, exposed.DangerouslyExposeAndConsumeValue())

	stored, err := stack.values.Get(context.Background(), ns, "git-sync-token", 1)
	require.NoError(t, err)
	dataKey, err := stack.dataKeys.GetDataKey(context.Background(), ns.String(), stored.DataKeyID)
	require.NoError(t, err)

	recovered, err := decryptEnvelope(context.Background(), stack.enc, dataKey.EncryptedData, stored.EncryptedData, shipped)
	if err == nil && string(recovered) == secureValuePlaceholder {
		t.Fatal("a database copy of a new secure value decrypted with the secret_key.v1 value from conf/defaults.ini")
	}
}

func TestShippedSecretsManagerKey_StartupRewrapsDataKeysEncryptedWithShippedKey(t *testing.T) {
	home := copyDefaultsHome(t)
	defaultsPath := filepath.Join(home, "conf", "defaults.ini")
	shipped := shippedSecretKey(t, defaultsPath)
	require.NotEmpty(t, shipped)

	// Historical rows: a previous process wrapped the data key with the shipped
	// provider key, then wrapped the secure value with that data key.
	seedDB := sqlstore.NewTestStore(t, sqlstore.WithMigrator(migrator.New()))
	tracer := noop.NewTracerProvider().Tracer("test")
	db := database.ProvideDatabase(seedDB, tracer)
	dataKeys, err := encryptionstorage.ProvideDataKeyStorage(db, tracer, nil)
	require.NoError(t, err)
	values, err := encryptionstorage.ProvideEncryptedValueStorage(db, tracer)
	require.NoError(t, err)
	enc := newCipher(t)

	ns := xkube.Namespace("org-1")
	dataKeyID := util.GenerateShortUID()
	rawDataKey := []byte("0123456789abcdef")
	wrappedDataKey, err := enc.Encrypt(context.Background(), rawDataKey, shipped)
	require.NoError(t, err)
	wrappedValue, err := enc.Encrypt(context.Background(), []byte(secureValuePlaceholder), string(rawDataKey))
	require.NoError(t, err)
	err = dataKeys.CreateDataKey(context.Background(), &contracts.SecretDataKey{
		UID:           dataKeyID,
		Active:        true,
		Namespace:     ns.String(),
		Label:         encryption.KeyLabel(encryption.ProviderID(shippedProviderID)),
		Provider:      encryption.ProviderID(shippedProviderID),
		EncryptedData: wrappedDataKey,
	})
	require.NoError(t, err)
	_, err = values.Create(context.Background(), ns, "git-sync-token", 1, contracts.EncryptedPayload{
		DataKeyID:     dataKeyID,
		EncryptedData: wrappedValue,
	})
	require.NoError(t, err)

	cfg := mustLoadHome(t, home)
	// Startup opens the same secrets database the previous process wrote.
	stack := newSecretsStackOnDB(t, cfg, seedDB)

	keeperCfg := secretv1beta1.NewNamedKeeperConfig(contracts.SystemKeeperName, &secretv1beta1.SystemKeeperConfig{})
	exposed, err := stack.keeper.Expose(context.Background(), keeperCfg, ns, "git-sync-token", 1)
	require.NoError(t, err)
	require.Equal(t, secureValuePlaceholder, exposed.DangerouslyExposeAndConsumeValue())

	stored, err := stack.values.Get(context.Background(), ns, "git-sync-token", 1)
	require.NoError(t, err)
	dataKey, err := stack.dataKeys.GetDataKey(context.Background(), ns.String(), stored.DataKeyID)
	require.NoError(t, err)
	recovered, err := decryptEnvelope(context.Background(), stack.enc, dataKey.EncryptedData, stored.EncryptedData, shipped)
	if err == nil && string(recovered) == secureValuePlaceholder {
		t.Fatal("after startup, a database copy still decrypted with the shipped secret_key.v1 value")
	}
}

func TestShippedSecretsManagerKey_OperatorOverrideIsNotTheShippedKey(t *testing.T) {
	home := copyDefaultsHome(t)
	writeCustomINI(t, home, `
[secrets_manager.encryption.secret_key.v1]
secret_key = `+operatorKeyPlaceholder+`
`)
	shipped := shippedSecretKey(t, filepath.Join(repoRoot(t), "conf", "defaults.ini"))
	cfg := mustLoadHome(t, home)
	if effectiveSecretKey(cfg) != operatorKeyPlaceholder {
		t.Fatal("operator custom.ini secret_key.v1 was not the effective provider key")
	}
	if shipped != "" && effectiveSecretKey(cfg) == shipped {
		t.Fatal("operator override still resolved to the shipped secret_key.v1 value")
	}

	stack := newSecretsStack(t, cfg)
	ns := xkube.Namespace("org-1")
	keeperCfg := secretv1beta1.NewNamedKeeperConfig(contracts.SystemKeeperName, &secretv1beta1.SystemKeeperConfig{})
	_, err := stack.keeper.Store(context.Background(), keeperCfg, ns, "git-sync-token", 1, secureValuePlaceholder)
	require.NoError(t, err)

	exposed, err := stack.keeper.Expose(context.Background(), keeperCfg, ns, "git-sync-token", 1)
	require.NoError(t, err)
	require.Equal(t, secureValuePlaceholder, exposed.DangerouslyExposeAndConsumeValue())

	stored, err := stack.values.Get(context.Background(), ns, "git-sync-token", 1)
	require.NoError(t, err)
	dataKey, err := stack.dataKeys.GetDataKey(context.Background(), ns.String(), stored.DataKeyID)
	require.NoError(t, err)
	recovered, err := decryptEnvelope(context.Background(), stack.enc, dataKey.EncryptedData, stored.EncryptedData, shipped)
	if err == nil && bytes.Equal(recovered, []byte(secureValuePlaceholder)) {
		t.Fatal("operator-supplied secret_key.v1 still decrypted with the shipped defaults.ini value")
	}
}

func decryptEnvelope(ctx context.Context, enc cipher.Cipher, wrappedDataKey, wrappedValue []byte, key string) ([]byte, error) {
	dataKey, err := enc.Decrypt(ctx, wrappedDataKey, key)
	if err != nil {
		return nil, err
	}
	return enc.Decrypt(ctx, wrappedValue, string(dataKey))
}

type secretsStack struct {
	enc      cipher.Cipher
	keeper   *sqlkeeper.SQLKeeper
	dataKeys contracts.DataKeyStorage
	values   contracts.EncryptedValueStorage
}

func newSecretsStack(t *testing.T, cfg *setting.Cfg) secretsStack {
	t.Helper()
	testDB := sqlstore.NewTestStore(t, sqlstore.WithMigrator(migrator.New()))
	return newSecretsStackOnDB(t, cfg, testDB)
}

func newSecretsStackOnDB(t *testing.T, cfg *setting.Cfg, testDB *sqlstore.SQLStore) secretsStack {
	t.Helper()
	tracer := noop.NewTracerProvider().Tracer("test")
	db := database.ProvideDatabase(testDB, tracer)
	dataKeys, err := encryptionstorage.ProvideDataKeyStorage(db, tracer, nil)
	require.NoError(t, err)
	values, err := encryptionstorage.ProvideEncryptedValueStorage(db, tracer)
	require.NoError(t, err)
	enc := newCipher(t)

	// Migrations are unrelated to which key wraps data keys.
	cfg.SecretsManagement.RunDataKeyMigration = false
	cfg.SecretsManagement.RunSecretsDBMigrations = false

	providers, err := osskmsproviders.ProvideOSSKMSProviders(cfg, enc)
	require.NoError(t, err)
	mgr, err := ProvideEncryptionManager(tracer, dataKeys, &usagestats.UsageStatsMock{T: t}, enc, providers, &NoopDataKeyCache{}, cfg)
	require.NoError(t, err)
	keeper, err := sqlkeeper.NewSQLKeeper(tracer, mgr, values, nil, nil, cfg)
	require.NoError(t, err)
	return secretsStack{enc: enc, keeper: keeper, dataKeys: dataKeys, values: values}
}

func newCipher(t *testing.T) cipher.Cipher {
	t.Helper()
	tracer := noop.NewTracerProvider().Tracer("test")
	enc, err := cipherservice.ProvideAESGCMCipherService(tracer, &usagestats.UsageStatsMock{T: t})
	require.NoError(t, err)
	return enc
}

func mustLoadHome(t *testing.T, home string) *setting.Cfg {
	t.Helper()
	cfg := setting.NewCfg()
	err := cfg.Load(setting.CommandLineArgs{HomePath: home})
	require.NoError(t, err)
	return cfg
}

func effectiveSecretKey(cfg *setting.Cfg) string {
	section := cfg.SecretsManagement.ConfiguredKMSProviders[shippedProviderID]
	if section == nil {
		return ""
	}
	return section[shippedSecretKeyName]
}

func shippedSecretKey(t *testing.T, defaultsPath string) string {
	t.Helper()
	file, err := ini.Load(defaultsPath)
	require.NoError(t, err)
	return file.Section(shippedSecretKeySection).Key(shippedSecretKeyName).String()
}

func copyDefaultsHome(t *testing.T) string {
	t.Helper()
	src := filepath.Join(repoRoot(t), "conf", "defaults.ini")
	raw, err := os.ReadFile(src)
	require.NoError(t, err)
	home := t.TempDir()
	confDir := filepath.Join(home, "conf")
	require.NoError(t, os.MkdirAll(confDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(confDir, "defaults.ini"), raw, 0o644))
	return home
}

func writeCustomINI(t *testing.T, home, contents string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(home, "conf", "custom.ini"), []byte(contents), 0o644))
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "conf", "defaults.ini")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate conf/defaults.ini from the test file")
		}
		dir = parent
	}
}
