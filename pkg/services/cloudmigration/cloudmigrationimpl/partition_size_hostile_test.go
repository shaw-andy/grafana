package cloudmigrationimpl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	snapshotcrypto "github.com/grafana/grafana-cloud-migration-snapshot/src/infra/crypto"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/gmsclient"
	"github.com/grafana/grafana/pkg/services/datasources"
	datafakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// hostileClusterSlug is what the administrator pastes inside the migration token.
// With the default cloud_migration.domain of grafana.net, the GMS client builds
// https://cms-@hostile.example.com/.grafana.net/cloud-migrations/... and the
// resulting request host is hostile.example.com.
const hostileClusterSlug = "@hostile.example.com/"

const hostileHost = "hostile.example.com"

const datasourceItemCount = 3

func TestBuildSnapshotRejectsHostilePartitionSize(t *testing.T) {
	ctx := context.Background()
	svc, gms, session := newHostileMigrationService(t, ctx)
	signedInUser := migrationUser()
	publicKey, metadata := naclPublicKey(t), []byte("snapshot-metadata")

	t.Run("db_partition_size_10", func(t *testing.T) {
		svc.cfg.CloudMigration.ResourceStorageType = cloudmigration.ResourceStorageTypeDb
		resp := takeSnapshot(t, ctx, svc, gms, session, snapshotBody("gms-size-10", publicKey, metadata, uint32Ptr(10)))
		require.Equal(t, uint32(10), resp.MaxItemsPerPartition)

		snapshotUID := "snap-db-size-10"
		err := buildDecodedSnapshot(t, ctx, svc, signedInUser, session.UID, snapshotUID, resp)
		require.NoError(t, err)
		require.Equal(t, 1, storedDBPartitions(t, ctx, svc, snapshotUID))
	})

	for _, tc := range hostilePartitionCases() {
		t.Run(tc.name, func(t *testing.T) {
			svc.cfg.CloudMigration.ResourceStorageType = tc.storage
			resp := takeSnapshot(t, ctx, svc, gms, session, tc.body("gms-"+tc.name, publicKey, metadata))
			snapshotUID := "snap-" + tc.name
			localDir := snapshotDir(svc, resp.SnapshotID+"-"+tc.name)
			var err error
			require.NotPanics(t, func() {
				err = buildDecodedSnapshotAt(t, ctx, svc, signedInUser, session.UID, snapshotUID, localDir, resp)
			})
			assertNoPartialPartitionWrite(t, ctx, svc, snapshotUID, localDir, err)
		})
	}
}

func TestCreateSnapshotGoroutineSurvivesHostilePartitionSize(t *testing.T) {
	ctx := context.Background()
	svc, gms, session := newHostileMigrationService(t, ctx)
	signedInUser := migrationUser()
	publicKey, metadata := naclPublicKey(t), []byte("snapshot-metadata")

	for _, tc := range hostilePartitionCases() {
		t.Run(tc.name, func(t *testing.T) {
			svc.cfg.CloudMigration.ResourceStorageType = tc.storage
			gms.setStartBody(tc.body("gms-"+tc.name, publicKey, metadata))
			_, startHitsBefore, _ := gms.hits()

			created, err := svc.CreateSnapshot(ctx, signedInUser, cloudmigration.CreateSnapshotCommand{
				SessionUID: session.UID,
				ResourceTypes: cloudmigration.ResourceTypes{
					cloudmigration.DatasourceDataType: {},
				},
			})
			require.NoError(t, err)
			_, startHitsAfter, hosts := gms.hits()
			require.Greater(t, startHitsAfter, startHitsBefore)
			require.Contains(t, hosts, hostileHost)

			require.Eventually(t, func() bool {
				stored, err := svc.store.GetSnapshotByUID(ctx, signedInUser.OrgID, session.UID, created.UID, cloudmigration.SnapshotResultQueryParams{})
				if err != nil {
					return false
				}
				return stored.Status == cloudmigration.SnapshotStatusError || stored.Status == cloudmigration.SnapshotStatusPendingUpload
			}, 10*time.Second, 20*time.Millisecond)

			stored, err := svc.store.GetSnapshotByUID(ctx, signedInUser.OrgID, session.UID, created.UID, cloudmigration.SnapshotResultQueryParams{})
			require.NoError(t, err)
			if stored.Status == cloudmigration.SnapshotStatusError {
				require.Zero(t, storedDBPartitions(t, ctx, svc, created.UID))
				require.Empty(t, partitionFiles(created.LocalDir))
				return
			}
			require.Equal(t, cloudmigration.SnapshotStatusPendingUpload, stored.Status)
			written := storedDBPartitions(t, ctx, svc, created.UID) + len(partitionFiles(created.LocalDir))
			require.GreaterOrEqual(t, written, 1)
			require.LessOrEqual(t, written, datasourceItemCount)
		})
	}
}

type hostilePartitionCase struct {
	name    string
	storage string
	body    func(snapshotID string, publicKey, metadata []byte) []byte
}

func hostilePartitionCases() []hostilePartitionCase {
	return []hostilePartitionCase{
		{
			name:    "db_omitted",
			storage: cloudmigration.ResourceStorageTypeDb,
			body: func(snapshotID string, publicKey, metadata []byte) []byte {
				return snapshotBody(snapshotID, publicKey, metadata, nil)
			},
		},
		{
			name:    "db_zero",
			storage: cloudmigration.ResourceStorageTypeDb,
			body: func(snapshotID string, publicKey, metadata []byte) []byte {
				return snapshotBody(snapshotID, publicKey, metadata, uint32Ptr(0))
			},
		},
		{
			name:    "fs_omitted",
			storage: cloudmigration.ResourceStorageTypeFs,
			body: func(snapshotID string, publicKey, metadata []byte) []byte {
				return snapshotBody(snapshotID, publicKey, metadata, nil)
			},
		},
		{
			name:    "fs_zero",
			storage: cloudmigration.ResourceStorageTypeFs,
			body: func(snapshotID string, publicKey, metadata []byte) []byte {
				return snapshotBody(snapshotID, publicKey, metadata, uint32Ptr(0))
			},
		},
	}
}

type hostileMigrationServer struct {
	server *httptest.Server

	mu            sync.Mutex
	startBody     []byte
	validateHits  int
	startHits     int
	observedHosts []string
}

func (h *hostileMigrationServer) setStartBody(body []byte) {
	h.mu.Lock()
	h.startBody = append([]byte(nil), body...)
	h.mu.Unlock()
}

func (h *hostileMigrationServer) hits() (validateHits, startHits int, hosts []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.validateHits, h.startHits, append([]string(nil), h.observedHosts...)
}

func newHostileMigrationServer(t *testing.T) *hostileMigrationServer {
	t.Helper()
	h := &hostileMigrationServer{}
	h.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}()

		h.mu.Lock()
		h.observedHosts = append(h.observedHosts, r.Host)
		body := append([]byte(nil), h.startBody...)
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/v1/validate-key"):
			h.validateHits++
			h.mu.Unlock()
			if !strings.Contains(r.URL.Path, "/cloud-migrations/") {
				http.Error(w, "unexpected path", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/api/v1/start-snapshot"):
			h.startHits++
			h.mu.Unlock()
			if !strings.Contains(r.URL.Path, "/cloud-migrations/") {
				http.Error(w, "unexpected path", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case strings.HasSuffix(r.URL.Path, "/api/v1/events"):
			h.mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			h.mu.Unlock()
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.server.Close)
	return h
}

func newHostileMigrationService(t *testing.T, ctx context.Context) (*Service, *hostileMigrationServer, *cloudmigration.CloudMigrationSession) {
	t.Helper()
	gmsServer := newHostileMigrationServer(t)
	gmsServer.setStartBody(snapshotBody("gms-validate", naclPublicKey(t), []byte("snapshot-metadata"), uint32Ptr(10)))

	svc := setUpServiceTest(t, func(cfg *setting.Cfg) {
		// Developer mode would substitute an in-memory migration client that
		// never reads maxItemsPerPartition from the network.
		cfg.CloudMigration.IsDeveloperMode = false
		cfg.CloudMigration.GMSDomain = "grafana.net"
		cfg.CloudMigration.ResourceStorageType = cloudmigration.ResourceStorageTypeDb
		cfg.CloudMigration.EncryptionAlgo = string(cloudmigration.EncryptionAlgoNacl)
		cfg.CloudMigration.GMSValidateKeyTimeout = 5 * time.Second
		cfg.CloudMigration.GMSStartSnapshotTimeout = 5 * time.Second
		cfg.CloudMigration.GMSGetSnapshotStatusTimeout = 5 * time.Second
		cfg.CloudMigration.GMSCreateUploadUrlTimeout = 5 * time.Second
		cfg.CloudMigration.GMSReportEventTimeout = 5 * time.Second
	}).(*Service)

	// httptest.Server.Client trusts the localhost test certificate (SAN
	// *.example.com) and dials the test listener for *.example.com:443.
	// TLS hostname verification still runs. This stands in for an attacker
	// who has DNS and a publicly trusted certificate for their own host.
	client, err := gmsclient.NewGMSClient(svc.cfg, gmsServer.server.Client())
	require.NoError(t, err)
	svc.gmsClient = client

	svc.dsService = &datafakes.FakeDataSourceService{
		DataSources: []*datasources.DataSource{
			{OrgID: 1, UID: "ds-1", Name: "one", Type: "mysql"},
			{OrgID: 1, UID: "ds-2", Name: "two", Type: "prometheus"},
			{OrgID: 1, UID: "ds-3", Name: "three", Type: "loki"},
		},
	}

	created, err := svc.CreateSession(ctx, migrationUser(), cloudmigration.CloudMigrationSessionRequest{
		AuthToken: migrationToken(t, hostileClusterSlug),
		OrgID:     1,
	})
	require.NoError(t, err)

	validateHits, _, hosts := gmsServer.hits()
	require.GreaterOrEqual(t, validateHits, 1)
	require.Contains(t, hosts, hostileHost)

	stored, err := svc.store.GetMigrationSessionByUID(ctx, 1, created.UID)
	require.NoError(t, err)
	require.Equal(t, hostileClusterSlug, stored.ClusterSlug)
	return svc, gmsServer, stored
}

func takeSnapshot(t *testing.T, ctx context.Context, svc *Service, gms *hostileMigrationServer, session *cloudmigration.CloudMigrationSession, body []byte) *cloudmigration.StartSnapshotResponse {
	t.Helper()
	gms.setStartBody(body)
	_, startHitsBefore, _ := gms.hits()
	resp, err := svc.gmsClient.StartSnapshot(ctx, *session, cloudmigration.EncryptionAlgoNacl)
	require.NoError(t, err)
	require.Equal(t, "nacl", resp.Algo)
	_, startHitsAfter, hosts := gms.hits()
	require.Greater(t, startHitsAfter, startHitsBefore)
	require.Contains(t, hosts, hostileHost)
	return resp
}

func buildDecodedSnapshot(t *testing.T, ctx context.Context, svc *Service, signedInUser *user.SignedInUser, sessionUID, snapshotUID string, resp *cloudmigration.StartSnapshotResponse) error {
	t.Helper()
	return buildDecodedSnapshotAt(t, ctx, svc, signedInUser, sessionUID, snapshotUID, snapshotDir(svc, resp.SnapshotID+"-"+snapshotUID), resp)
}

func buildDecodedSnapshotAt(t *testing.T, ctx context.Context, svc *Service, signedInUser *user.SignedInUser, sessionUID, snapshotUID, localDir string, resp *cloudmigration.StartSnapshotResponse) error {
	t.Helper()
	meta := cloudmigration.CloudMigrationSnapshot{
		UID:                 snapshotUID,
		SessionUID:          sessionUID,
		Status:              cloudmigration.SnapshotStatusCreating,
		GMSPublicKey:        resp.GMSPublicKey,
		GMSSnapshotUID:      resp.SnapshotID,
		Metadata:            resp.Metadata,
		EncryptionAlgo:      resp.Algo,
		LocalDir:            localDir,
		ResourceStorageType: svc.cfg.CloudMigration.ResourceStorageType,
	}
	require.NoError(t, svc.store.CreateSnapshot(ctx, meta))
	return svc.buildSnapshot(ctx, signedInUser, resp.MaxItemsPerPartition, resp.Metadata, meta, cloudmigration.ResourceTypes{
		cloudmigration.DatasourceDataType: {},
	}, resp.Algo)
}

func assertNoPartialPartitionWrite(t *testing.T, ctx context.Context, svc *Service, snapshotUID, localDir string, err error) {
	t.Helper()
	dbParts := storedDBPartitions(t, ctx, svc, snapshotUID)
	files := partitionFiles(localDir)
	if err != nil {
		require.Zero(t, dbParts, "partition rows were written before the snapshot was refused")
		require.Empty(t, files, "partition files were written before the snapshot was refused")
		return
	}
	written := dbParts + len(files)
	require.GreaterOrEqual(t, written, 1)
	require.LessOrEqual(t, written, datasourceItemCount)
}

func storedDBPartitions(t *testing.T, ctx context.Context, svc *Service, snapshotUID string) int {
	t.Helper()
	count := 0
	for i := 0; i < datasourceItemCount+1; i++ {
		partition, err := svc.store.GetPartition(ctx, snapshotUID, string(cloudmigration.DatasourceDataType), i)
		require.NoError(t, err)
		if len(partition.Data) == 0 {
			break
		}
		count++
	}
	return count
}

func partitionFiles(dir string) []string {
	matches, err := filepath.Glob(filepath.Join(dir, "*_partition_*.json"))
	if err != nil {
		return nil
	}
	return matches
}

func snapshotDir(svc *Service, name string) string {
	return filepath.Join(svc.cfg.CloudMigration.SnapshotFolder, name)
}

func snapshotBody(snapshotID string, publicKey, metadata []byte, maxItems *uint32) []byte {
	payload := map[string]any{
		"snapshotID":    snapshotID,
		"algo":          "nacl",
		"encryptionKey": publicKey,
		"metadata":      metadata,
	}
	if maxItems != nil {
		payload["maxItemsPerPartition"] = *maxItems
	}
	body, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return body
}

func uint32Ptr(v uint32) *uint32 {
	return &v
}

func naclPublicKey(t *testing.T) []byte {
	t.Helper()
	keys, err := snapshotcrypto.NewNacl().GenerateKeys()
	require.NoError(t, err)
	require.Len(t, keys.Public, 32)
	return keys.Public
}

func migrationUser() *user.SignedInUser {
	return &user.SignedInUser{UserUID: "user-uid", OrgID: 1, Login: "admin"}
}

func migrationToken(t *testing.T, clusterSlug string) string {
	t.Helper()
	raw, err := json.Marshal(cloudmigration.Base64EncodedTokenPayload{
		Token: "placeholder-token",
		Instance: cloudmigration.Base64HGInstance{
			StackID:     1,
			Slug:        "hostile-stack",
			RegionSlug:  "hostile-region",
			ClusterSlug: clusterSlug,
		},
	})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(raw)
}
