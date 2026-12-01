package dynamic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/signature"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/keystore"
	"github.com/grafana/grafana/pkg/setting"
)

// pluginPublicKeyNamespace is the kv namespace keystore.ProvideService writes.
// last_updated is stored without the "key-" prefix.
const pluginPublicKeyNamespace = "plugin.publickeys"

func TestWithdrawnSigningKeyRemainsTrustedAfterKeyListRefresh(t *testing.T) {
	t.Run("scheduled refresh after the sync interval", func(t *testing.T) {
		assertWithdrawnKeyIsRejectedAfterRefresh(t, false)
	})
	t.Run("forced download on startup", func(t *testing.T) {
		assertWithdrawnKeyIsRejectedAfterRefresh(t, true)
	})
}

func assertWithdrawnKeyIsRejectedAfterRefresh(t *testing.T, forceDownload bool) {
	t.Helper()
	ctx := context.Background()

	const (
		withdrawnID = "withdrawn-signing-key"
		activeID    = "active-signing-key"
		pluginID    = "example-revoked-panel"
		version     = "1.0.0"
	)

	withdrawnEntity := mustNewSigningEntity(t)
	activeEntity := mustNewSigningEntity(t)
	withdrawnPublic := mustArmorPublicKey(t, withdrawnEntity)
	activePublic := mustArmorPublicKey(t, activeEntity)

	var mu sync.Mutex
	items := []ManifestKeys{
		{KeyID: withdrawnID, PublicKey: withdrawnPublic},
		{KeyID: activeID, PublicKey: activePublic},
	}
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/plugins/ci/keys" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		hits++
		payload := struct {
			Items []ManifestKeys `json:"items"`
		}{Items: items}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(payload); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	fake := kvstore.NewFakeKVStore()
	store := keystore.ProvideService(fake)
	cfg := &setting.Cfg{
		GrafanaComAPIURL:             server.URL + "/api",
		PluginForcePublicKeyDownload: forceDownload,
	}
	retriever := ProvideService(cfg, store)
	require.False(t, retriever.IsDisabled())
	// Wire binds keyretriever.Service, which delegates here when download is enabled.
	calculator := signature.ProvideService(&config.PluginManagementCfg{}, retriever)

	require.NoError(t, retriever.updateKeys(ctx))

	withdrawnDir := writeSignedPlugin(t, pluginID, version, withdrawnID, withdrawnEntity)
	activeDir := writeSignedPlugin(t, "example-active-panel", version, activeID, activeEntity)

	withdrawnBefore := calculateSignature(t, calculator, pluginID, version, withdrawnDir)
	require.Equal(t, plugins.SignatureStatusValid, withdrawnBefore.Status)
	require.NoError(t, acceptSignature(withdrawnBefore, pluginID))

	mu.Lock()
	items = []ManifestKeys{{KeyID: activeID, PublicKey: activePublic}}
	mu.Unlock()

	if !forceDownload {
		aged := time.Now().Add(-(publicKeySyncInterval + time.Hour))
		require.NoError(t, fake.Set(ctx, 0, pluginPublicKeyNamespace, "last_updated", aged.UTC().Format(time.RFC3339)))
		stored, err := store.GetLastUpdated(ctx)
		require.NoError(t, err)
		require.WithinDuration(t, aged, stored, 2*time.Second)
	}

	require.NoError(t, retriever.updateKeys(ctx))

	mu.Lock()
	require.GreaterOrEqual(t, hits, 2)
	mu.Unlock()

	withdrawnAfter := calculateSignature(t, calculator, pluginID, version, withdrawnDir)
	require.Equal(t, plugins.SignatureStatusInvalid, withdrawnAfter.Status)
	require.Error(t, acceptSignature(withdrawnAfter, pluginID))

	refreshedActive, err := retriever.GetPublicKey(ctx, activeID)
	require.NoError(t, err)
	require.Equal(t, activePublic, refreshedActive)

	_, err = retriever.GetPublicKey(ctx, withdrawnID)
	require.Error(t, err)

	activeAfter := calculateSignature(t, calculator, "example-active-panel", version, activeDir)
	require.Equal(t, plugins.SignatureStatusValid, activeAfter.Status)
}

func acceptSignature(sig plugins.Signature, pluginID string) error {
	return signature.NewValidator(signature.NewUnsignedAuthorizer(&config.PluginManagementCfg{})).ValidateSignature(&plugins.Plugin{
		JSONData:  plugins.JSONData{ID: pluginID},
		Class:     plugins.ClassExternal,
		Signature: sig.Status,
	})
}

func calculateSignature(t *testing.T, calculator *signature.Signature, pluginID, version, dir string) plugins.Signature {
	t.Helper()
	fs, err := plugins.NewStaticFS(plugins.NewLocalFS(dir))
	require.NoError(t, err)
	sig, err := calculator.Calculate(context.Background(), &pluginfakes.FakePluginSource{
		PluginClassFunc: func(context.Context) plugins.Class {
			return plugins.ClassExternal
		},
	}, plugins.FoundPlugin{
		JSONData: plugins.JSONData{
			ID:   pluginID,
			Info: plugins.Info{Version: version},
		},
		FS: fs,
	})
	require.NoError(t, err)
	return sig
}

func writeSignedPlugin(t *testing.T, pluginID, version, keyID string, signer *openpgp.Entity) string {
	t.Helper()
	dir := t.TempDir()
	pluginJSON := []byte(fmt.Sprintf("{\"id\":%q,\"type\":\"panel\",\"info\":{\"version\":%q}}\n", pluginID, version))
	sum := sha256.Sum256(pluginJSON)
	manifest := fmt.Sprintf(`{
  "manifestVersion": "2.0.0",
  "signatureType": "grafana",
  "signedByOrg": "example",
  "signedByOrgName": "example",
  "plugin": %q,
  "version": %q,
  "time": 1700000000000,
  "keyId": %q,
  "files": {
    "plugin.json": %q
  }
}
`, pluginID, version, keyID, hex.EncodeToString(sum[:]))
	signed := clearSign(t, signer.PrivateKey, []byte(manifest))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plugin.json"), pluginJSON, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "MANIFEST.txt"), signed, 0o600))
	return dir
}

func mustNewSigningEntity(t *testing.T) *openpgp.Entity {
	t.Helper()
	entity, err := openpgp.NewEntity("revocation-test", "", "", nil)
	require.NoError(t, err)
	return entity
}

func mustArmorPublicKey(t *testing.T, entity *openpgp.Entity) string {
	t.Helper()
	var buf bytes.Buffer
	writer, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	require.NoError(t, entity.Serialize(writer))
	require.NoError(t, writer.Close())
	return buf.String()
}

func clearSign(t *testing.T, privateKey *packet.PrivateKey, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer, err := clearsign.Encode(&buf, privateKey, nil)
	require.NoError(t, err)
	_, err = writer.Write(payload)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buf.Bytes()
}
