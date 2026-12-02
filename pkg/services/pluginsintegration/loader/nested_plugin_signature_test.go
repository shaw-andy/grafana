package loader

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/config"
	"github.com/grafana/grafana/pkg/plugins/log"
	"github.com/grafana/grafana/pkg/plugins/manager"
	"github.com/grafana/grafana/pkg/plugins/manager/loader/angular/angularinspector"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/plugins/manager/process"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/plugins/manager/signature"
	"github.com/grafana/grafana/pkg/plugins/manager/sources"
	"github.com/grafana/grafana/pkg/plugins/pluginassets"
	"github.com/grafana/grafana/pkg/plugins/pluginerrs"
	"github.com/grafana/grafana/pkg/plugins/pluginscdn"
	"github.com/grafana/grafana/pkg/plugins/repo"
	"github.com/grafana/grafana/pkg/plugins/storage"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pipeline"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/provisionedplugins"
)

const (
	nestedTestParentID    = "attacker-private-app"
	nestedTestAssistantID = "grafana-assistant-app"
	nestedTestPanelID     = "spoofed-panel"
	nestedTestVersion     = "1.0.0"
	nestedTestAppURL      = "http://localhost:3000"
)

func TestNestedPluginIDMustMatchSignedManifest(t *testing.T) {
	t.Run("production key", func(t *testing.T) {
		cfg := &config.PluginManagementCfg{}
		reg := pluginfakes.NewFakePluginRegistry()
		l := newLoader(t, cfg, reg, pluginfakes.NewFakeProcessManager(), pluginfakes.NewFakeBackendProcessProvider(), pluginerrs.ProvideErrorTracker(), pluginassets.NewLocalProvider())

		loaded, err := l.Load(context.Background(), &pluginfakes.FakePluginSource{
			PluginClassFunc: func(context.Context) plugins.Class {
				return plugins.ClassExternal
			},
			DiscoverFunc: sources.NewLocalSource(plugins.ClassExternal, []string{filepath.Join(testDataDir(t), "app-with-child")}).Discover,
		})
		require.NoError(t, err)

		parent := pluginByID(loaded, "myorgid-simple-app")
		require.NotNilf(t, parent, "signed parent was not loaded: %v", describePlugins(loaded))
		require.True(t, parent.Signature.IsValid())
		require.Equal(t, plugins.SignatureTypeGrafana, parent.SignatureType)
		require.Equal(t, "Grafana Labs", parent.SignatureOrg)

		child := pluginByID(loaded, "myorgid-simple-panel")
		require.Nilf(t, child, "nested plugin loaded with signature %s type %s org %q; manifest names myorgid-simple-app", childSignature(child), childType(child), childOrg(child))
		_, registered := reg.Plugin(context.Background(), "myorgid-simple-panel", "")
		require.False(t, registered, "nested plugin was registered")
	})

	t.Run("private signature installed from archive", func(t *testing.T) {
		archive := privatelySignedNestedArchive(t)
		pluginsDir := t.TempDir()
		cfg := &config.PluginManagementCfg{
			GrafanaAppURL: nestedTestAppURL,
			PluginsPaths:  []string{pluginsDir},
		}
		reg := pluginfakes.NewFakePluginRegistry()
		proc := pluginfakes.NewFakeProcessManager()
		l := newLoaderWithCalculator(t, cfg, reg, proc, signature.NewCalculator(cfg, archive.key))
		installer := manager.New(
			cfg,
			reg,
			l,
			&pluginfakes.FakePluginRepo{
				GetPluginArchiveFunc: func(context.Context, string, string, repo.CompatOpts) (*repo.PluginArchive, error) {
					return archive.open(t)
				},
			},
			storage.FileSystem(log.NewPrettyLogger("installer.fs"), pluginsDir),
			storage.SimpleDirNameGeneratorFunc,
			&pluginfakes.FakeAuthService{},
			&pluginfakes.FakeRBACCleaner{},
		)

		err := installer.Add(context.Background(), nestedTestParentID, nestedTestVersion, plugins.NewAddOpts("12.0.0", runtime.GOOS, runtime.GOARCH, ""))
		require.NoError(t, err)

		parent, parentOK := reg.Plugin(context.Background(), nestedTestParentID, nestedTestVersion)
		require.Truef(t, parentOK, "signed parent was not installed: %v", describePlugins(reg.Plugins(context.Background())))
		require.True(t, parent.Signature.IsValid())
		require.Equal(t, plugins.SignatureTypePrivate, parent.SignatureType)
		require.Equal(t, "Example Org", parent.SignatureOrg)

		for _, id := range []string{nestedTestAssistantID, nestedTestPanelID} {
			loaded, registered := reg.Plugin(context.Background(), id, "")
			require.Falsef(t, registered, "nested plugin %s registered with signature %s type %s org %q", id, childSignature(loaded), childType(loaded), childOrg(loaded))
		}
		require.Equal(t, 1, proc.Started[nestedTestParentID])
		require.Zero(t, proc.Started[nestedTestAssistantID])
		require.Zero(t, proc.Started[nestedTestPanelID])
	})
}

func newLoaderWithCalculator(t *testing.T, cfg *config.PluginManagementCfg, reg registry.Service, proc process.Manager, calc plugins.SignatureCalculator) *Loader {
	t.Helper()
	terminate, err := pipeline.ProvideTerminationStage(cfg, reg, proc)
	require.NoError(t, err)
	return ProvideService(cfg, pipeline.ProvideDiscoveryStage(cfg, reg),
		pipeline.ProvideBootstrapStage(cfg, calc, pluginassets.NewLocalProvider(), pluginscdn.ProvideService(cfg)),
		pipeline.ProvideValidationStage(cfg, signature.NewValidator(signature.NewUnsignedAuthorizer(cfg)), angularinspector.NewStaticInspector()),
		pipeline.ProvideInitializationStage(cfg, reg, pluginfakes.NewFakeBackendProcessProvider(), proc, &pluginfakes.FakeAuthService{}, pluginfakes.NewFakeRoleRegistry(), pluginfakes.NewFakeActionSetRegistry(), pluginfakes.NewFakePluginEnvProvider(), tracing.InitializeTracerForTest(), provisionedplugins.NewNoop()),
		terminate, pluginerrs.ProvideErrorTracker())
}

func pluginByID(list []*plugins.Plugin, id string) *plugins.Plugin {
	for _, p := range list {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func describePlugins(list []*plugins.Plugin) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.ID+" sig="+string(p.Signature)+" type="+string(p.SignatureType))
	}
	return out
}

func childSignature(p *plugins.Plugin) plugins.SignatureStatus {
	if p == nil {
		return ""
	}
	return p.Signature
}

func childType(p *plugins.Plugin) plugins.SignatureType {
	if p == nil {
		return ""
	}
	return p.SignatureType
}

func childOrg(p *plugins.Plugin) string {
	if p == nil {
		return ""
	}
	return p.SignatureOrg
}

type nestedArchive struct {
	zipPath string
	key     plugins.KeyRetriever
}

func (a nestedArchive) open(t *testing.T) (*repo.PluginArchive, error) {
	t.Helper()
	reader, err := zip.OpenReader(a.zipPath)
	if err != nil {
		return nil, err
	}
	return &repo.PluginArchive{File: reader}, nil
}

type archiveKey struct {
	id  string
	pub string
}

func (k archiveKey) GetPublicKey(_ context.Context, keyID string) (string, error) {
	if keyID == k.id {
		return k.pub, nil
	}
	return "", fmt.Errorf("missing public key for %s", keyID)
}

type manifestDocument struct {
	ManifestVersion string            `json:"manifestVersion"`
	SignatureType   string            `json:"signatureType"`
	SignedByOrg     string            `json:"signedByOrg"`
	SignedByOrgName string            `json:"signedByOrgName"`
	RootURLs        []string          `json:"rootUrls"`
	Plugin          string            `json:"plugin"`
	Version         string            `json:"version"`
	Time            int64             `json:"time"`
	KeyID           string            `json:"keyId"`
	Files           map[string]string `json:"files"`
}

// privatelySignedNestedArchive builds a zip whose root manifest verifies, including the
// bytes of a nested plugin.json that names grafana-assistant-app. The nested manifest
// repeats the parent plugin id, so checking that file against the nested plugin still
// does not authorize the nested id.
func privatelySignedNestedArchive(t *testing.T) nestedArchive {
	t.Helper()

	pgpConfig := &packet.Config{
		Algorithm:   packet.PubKeyAlgoEdDSA,
		DefaultHash: crypto.SHA512,
	}
	entity, err := openpgp.NewEntity("Example Org", "", "signer@example.com", pgpConfig)
	require.NoError(t, err)

	var pub bytes.Buffer
	armored, err := armor.Encode(&pub, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	require.NoError(t, entity.Serialize(armored))
	require.NoError(t, armored.Close())

	keyID := fmt.Sprintf("%016x", entity.PrimaryKey.KeyId)
	parentJSON := []byte(`{"type":"app","name":"Attacker","id":"` + nestedTestParentID + `","info":{"version":"` + nestedTestVersion + `"}}`)
	assistantJSON := []byte(`{"type":"app","name":"Assistant","id":"` + nestedTestAssistantID + `","info":{"version":"` + nestedTestVersion + `"}}`)
	panelJSON := []byte(`{"type":"panel","name":"Spoofed","id":"` + nestedTestPanelID + `","info":{"version":"` + nestedTestVersion + `"}}`)
	moduleJS := []byte("export function plugin(){return {};}\n")

	assistantManifest := signManifest(t, entity.PrivateKey, pgpConfig, manifestDocument{
		ManifestVersion: "2.0.0",
		SignatureType:   string(plugins.SignatureTypePrivate),
		SignedByOrg:     "example",
		SignedByOrgName: "Example Org",
		RootURLs:        []string{nestedTestAppURL + "/"},
		Plugin:          nestedTestParentID,
		Version:         nestedTestVersion,
		Time:            1700000000000,
		KeyID:           keyID,
		Files: map[string]string{
			"plugin.json": sha256Hex(assistantJSON),
			"module.js":   sha256Hex(moduleJS),
		},
	})

	files := map[string][]byte{
		"plugin.json":            parentJSON,
		"module.js":              moduleJS,
		"assistant/plugin.json":  assistantJSON,
		"assistant/module.js":    moduleJS,
		"assistant/MANIFEST.txt": assistantManifest,
		"panel/plugin.json":      panelJSON,
		"panel/module.js":        moduleJS,
	}
	rootManifest := signManifest(t, entity.PrivateKey, pgpConfig, manifestDocument{
		ManifestVersion: "2.0.0",
		SignatureType:   string(plugins.SignatureTypePrivate),
		SignedByOrg:     "example",
		SignedByOrgName: "Example Org",
		RootURLs:        []string{nestedTestAppURL + "/"},
		Plugin:          nestedTestParentID,
		Version:         nestedTestVersion,
		Time:            1700000000000,
		KeyID:           keyID,
		Files: map[string]string{
			"plugin.json":            sha256Hex(parentJSON),
			"module.js":              sha256Hex(moduleJS),
			"assistant/plugin.json":  sha256Hex(assistantJSON),
			"assistant/module.js":    sha256Hex(moduleJS),
			"assistant/MANIFEST.txt": sha256Hex(assistantManifest),
			"panel/plugin.json":      sha256Hex(panelJSON),
			"panel/module.js":        sha256Hex(moduleJS),
		},
	})
	files["MANIFEST.txt"] = rootManifest

	zipPath := filepath.Join(t.TempDir(), "plugin.zip")
	writePluginZip(t, zipPath, nestedTestParentID, files)
	return nestedArchive{
		zipPath: zipPath,
		key: archiveKey{
			id:  keyID,
			pub: pub.String(),
		},
	}
}

func signManifest(t *testing.T, privateKey *packet.PrivateKey, pgpConfig *packet.Config, doc manifestDocument) []byte {
	t.Helper()
	payload, err := json.Marshal(doc)
	require.NoError(t, err)
	payload = append(payload, '\n')

	var signed bytes.Buffer
	plaintext, err := clearsign.Encode(&signed, privateKey, pgpConfig)
	require.NoError(t, err)
	_, err = plaintext.Write(payload)
	require.NoError(t, err)
	require.NoError(t, plaintext.Close())
	return signed.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writePluginZip(t *testing.T, path, pluginID string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(pluginID + "/" + name)
		require.NoError(t, err)
		_, err = w.Write(body)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
}
