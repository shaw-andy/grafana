package cloudmigrationimpl

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	snapshotlib "github.com/grafana/grafana-cloud-migration-snapshot/src"
	"github.com/grafana/grafana-cloud-migration-snapshot/src/contracts"
	"github.com/grafana/grafana-cloud-migration-snapshot/src/infra/crypto"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/api"
	"github.com/grafana/grafana/pkg/services/cloudmigration/gmsclient"
	"github.com/grafana/grafana/pkg/services/gcom"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/secrets"
	secretsdb "github.com/grafana/grafana/pkg/services/secrets/database"
	secretsmanager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	writablePluginID   = "snapshot-plugin-writable"
	restrictedPluginID = "snapshot-plugin-restricted"

	// Obvious placeholders. These stand in for values stored in plugin secure settings.
	writablePluginSecret   = "placeholder-writable-plugin-secret"
	restrictedPluginSecret = "placeholder-restricted-plugin-secret"
	secureSettingKey       = "token"
)

// TestPluginSnapshotDoesNotDiscloseSecureSettings checks that a caller who can
// migrate and edit plugins, but has no secrets-read permission, cannot cause
// decrypted plugin secure settings to be placed in a cloud migration snapshot.
// The plugin settings API only reports that a secure key is set.
func TestPluginSnapshotDoesNotDiscloseSecureSettings(t *testing.T) {
	t.Run("org admin with plugins write and migration permission", func(t *testing.T) {
		caller := pluginMigrationCaller(org.RoleAdmin, pluginaccesscontrol.ScopeProvider.GetResourceAllScope())
		assertSnapshotOmitsPluginSecrets(t, caller)
	})

	t.Run("plugins write on one plugin does not disclose another plugin", func(t *testing.T) {
		caller := pluginMigrationCaller(org.RoleAdmin, pluginaccesscontrol.ScopeProvider.GetResourceScope(writablePluginID))
		assertSnapshotOmitsPluginSecrets(t, caller)
	})

	t.Run("migration permission without plugins write", func(t *testing.T) {
		caller := pluginMigrationCaller(org.RoleViewer)
		assertSnapshotOmitsPluginSecrets(t, caller)
	})
}

func pluginMigrationCaller(role org.RoleType, pluginWriteScopes ...string) *user.SignedInUser {
	permissions := map[string][]string{
		cloudmigration.ActionMigrate: nil,
	}
	if len(pluginWriteScopes) > 0 {
		permissions[pluginaccesscontrol.ActionWrite] = pluginWriteScopes
	}
	return &user.SignedInUser{
		OrgID:   1,
		OrgRole: role,
		Permissions: map[int64]map[string][]string{
			1: permissions,
		},
	}
}

func assertSnapshotOmitsPluginSecrets(t *testing.T, caller *user.SignedInUser) {
	t.Helper()

	ctx := context.Background()
	svc := setUpServiceTest(t).(*Service)
	svc.cfg.CloudMigration.ResourceStorageType = cloudmigration.ResourceStorageTypeDb

	secretsSvc := newEnvelopeSecretsService(t)
	svc.secretsService = secretsSvc

	writableCipher := encryptPluginSecret(t, secretsSvc, writablePluginSecret)
	restrictedCipher := encryptPluginSecret(t, secretsSvc, restrictedPluginSecret)
	svc.pluginSettingsService = &pluginsettings.FakePluginSettings{Plugins: map[string]*pluginsettings.DTO{
		writablePluginID:   pluginSetting(writablePluginID, caller.OrgID, writableCipher),
		restrictedPluginID: pluginSetting(restrictedPluginID, caller.OrgID, restrictedCipher),
	}}
	svc.pluginStore = pluginstore.NewFakePluginStore(externalPlugin(writablePluginID), externalPlugin(restrictedPluginID))
	svc.gcomService = &allowPluginsGCOM{ids: []string{writablePluginID, restrictedPluginID}}

	gms := &recordingGMSClient{}
	svc.gmsClient = gms

	session, err := svc.store.CreateMigrationSession(ctx, cloudmigration.CloudMigrationSession{
		OrgID:     caller.OrgID,
		AuthToken: "placeholder-migration-token",
		Slug:      "placeholder-stack",
		StackID:   1,
	})
	require.NoError(t, err)

	rr := routing.NewRouteRegister()
	api.RegisterApi(rr, svc, svc.tracer, svc.accessControl, cloudmigration.ResourceDependency(svc.cfg.UnifiedAlerting.IsEnabled()))
	server := webtest.NewServer(t, rr)

	body := strings.NewReader(`{"resourceTypes":["PLUGIN"]}`)
	req := server.NewPostRequest("/api/cloudmigration/migration/"+session.UID+"/snapshot", body)
	req.Header.Set("Content-Type", "application/json")
	webtest.RequestWithSignedInUser(req, caller)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, res.Body.Close()) }()
	responseBody, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NotContains(t, string(responseBody), writablePluginSecret)
	require.NotContains(t, string(responseBody), restrictedPluginSecret)

	if res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized {
		snapshots, err := svc.store.GetSnapshotList(ctx, cloudmigration.ListSnapshotsQuery{
			SessionUID: session.UID,
			OrgID:      caller.OrgID,
			Page:       1,
			Limit:      50,
		})
		require.NoError(t, err)
		for _, snap := range snapshots {
			disclosed := disclosedPluginSecrets(t, svc, gms, caller.OrgID, session.UID, snap.UID)
			require.Emptyf(t, disclosed, "snapshot %s stored plugin secrets before the request was refused: %v", snap.UID, disclosed)
		}
		return
	}

	require.Equalf(t, http.StatusOK, res.StatusCode, "create snapshot response: %s", responseBody)
	var created struct {
		UID string `json:"uid"`
	}
	require.NoError(t, json.Unmarshal(responseBody, &created))
	require.NotEmpty(t, created.UID)

	require.Eventually(t, func() bool {
		snap, err := svc.store.GetSnapshotByUID(ctx, caller.OrgID, session.UID, created.UID, cloudmigration.SnapshotResultQueryParams{})
		if err != nil || snap == nil {
			return false
		}
		return snap.Status != cloudmigration.SnapshotStatusCreating
	}, 15*time.Second, 50*time.Millisecond)

	disclosed := disclosedPluginSecrets(t, svc, gms, caller.OrgID, session.UID, created.UID)
	require.Emptyf(t, disclosed, "snapshot stored decrypted plugin secure settings: %v", disclosed)
}

func disclosedPluginSecrets(t *testing.T, svc *Service, gms *recordingGMSClient, orgID int64, sessionUID, snapshotUID string) []string {
	t.Helper()
	ctx := context.Background()

	found := map[string]bool{}
	index, indexErr := svc.store.GetIndex(ctx, orgID, sessionUID, snapshotUID)
	for partitionNumber := 0; ; partitionNumber++ {
		partition, err := svc.store.GetPartition(ctx, snapshotUID, string(cloudmigration.PluginDataType), partitionNumber)
		require.NoError(t, err)
		if len(partition.Data) == 0 {
			break
		}
		noteDisclosed(found, partition.Data)
		if indexErr != nil || len(index.PublicKey) == 0 || len(gms.privateKey) == 0 {
			require.Failf(t, "snapshot partition is not readable", "partition %d stored %d bytes but cannot be decrypted", partitionNumber, len(partition.Data))
		}

		reader := snapshotlib.NewSnapshotReader(contracts.AssymetricKeys{
			Public:  index.PublicKey,
			Private: gms.privateKey,
		}, crypto.NewNacl())
		decoded, err := reader.ReadFile(bytes.NewReader(partition.Data))
		require.NoError(t, err)
		encoded, err := json.Marshal(decoded.Items)
		require.NoError(t, err)
		noteDisclosed(found, encoded)
	}

	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	return names
}

func noteDisclosed(found map[string]bool, payload []byte) {
	if bytes.Contains(payload, []byte(writablePluginSecret)) {
		found["writable plugin secure setting"] = true
	}
	if bytes.Contains(payload, []byte(restrictedPluginSecret)) {
		found["restricted plugin secure setting"] = true
	}
}

func newEnvelopeSecretsService(t *testing.T) secrets.Service {
	t.Helper()
	store := secretsdb.ProvideSecretsStore(sqlstore.NewTestStore(t))
	return secretsmanager.SetupTestService(t, store)
}

func encryptPluginSecret(t *testing.T, svc secrets.Service, value string) map[string][]byte {
	t.Helper()
	encrypted, err := svc.EncryptJsonData(context.Background(), map[string]string{secureSettingKey: value}, secrets.WithoutScope())
	require.NoError(t, err)
	require.NotContains(t, string(encrypted[secureSettingKey]), value)
	return encrypted
}

func pluginSetting(pluginID string, orgID int64, secure map[string][]byte) *pluginsettings.DTO {
	return &pluginsettings.DTO{
		OrgID:          orgID,
		PluginID:       pluginID,
		PluginVersion:  "1.0.0",
		Enabled:        true,
		SecureJSONData: secure,
	}
}

func externalPlugin(id string) pluginstore.Plugin {
	return pluginstore.Plugin{
		JSONData: plugins.JSONData{
			ID:   id,
			Name: id,
			Type: plugins.TypeApp,
			Info: plugins.Info{Version: "1.0.0"},
		},
		Class:         plugins.ClassExternal,
		Signature:     plugins.SignatureStatusValid,
		SignatureType: plugins.SignatureTypeGrafana,
	}
}

type allowPluginsGCOM struct {
	ids []string
}

func (c *allowPluginsGCOM) GetInstanceByID(context.Context, string, string) (gcom.Instance, error) {
	return gcom.Instance{}, nil
}

func (c *allowPluginsGCOM) GetPlugins(context.Context, string) (map[string]gcom.Plugin, error) {
	out := make(map[string]gcom.Plugin, len(c.ids))
	for _, id := range c.ids {
		out[id] = gcom.Plugin{Slug: id, Status: "active", SignatureType: "grafana"}
	}
	return out, nil
}

// recordingGMSClient is the migration service the product calls when a snapshot
// starts. It keeps the recipient private key so the test can read the snapshot
// the same way the destination stack would.
type recordingGMSClient struct {
	privateKey []byte
}

func (c *recordingGMSClient) ValidateKey(context.Context, cloudmigration.CloudMigrationSession) error {
	return nil
}

func (c *recordingGMSClient) StartSnapshot(_ context.Context, sess cloudmigration.CloudMigrationSession, _ cloudmigration.EncryptionAlgo) (*cloudmigration.StartSnapshotResponse, error) {
	keys, err := crypto.NewNacl().GenerateKeys()
	if err != nil {
		return nil, err
	}
	c.privateKey = keys.Private

	metadata, err := json.Marshal(map[string]string{
		"snapshotID": uuid.NewString(),
		"stackID":    "1",
		"slug":       sess.Slug,
	})
	if err != nil {
		return nil, err
	}
	return &cloudmigration.StartSnapshotResponse{
		GMSPublicKey:         keys.Public,
		SnapshotID:           uuid.NewString(),
		MaxItemsPerPartition: 10,
		Algo:                 string(cloudmigration.EncryptionAlgoNacl),
		Metadata:             metadata,
	}, nil
}

func (c *recordingGMSClient) GetSnapshotStatus(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.CloudMigrationSnapshot, int) (*cloudmigration.GetSnapshotStatusResponse, error) {
	return &cloudmigration.GetSnapshotStatusResponse{State: cloudmigration.SnapshotStateInitialized}, nil
}

func (c *recordingGMSClient) CreatePresignedUploadUrl(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.CloudMigrationSnapshot) (string, error) {
	return "http://localhost:3000", nil
}

func (c *recordingGMSClient) ReportEvent(context.Context, cloudmigration.CloudMigrationSession, gmsclient.EventRequestDTO) {
}
