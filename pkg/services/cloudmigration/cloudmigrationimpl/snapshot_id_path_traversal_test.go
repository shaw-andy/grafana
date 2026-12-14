package cloudmigrationimpl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/gmsclient"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

type preservedFile struct {
	path string
	body []byte
}

// TestSnapshotIDFromMigrationServiceStaysInsideSnapshotFolder drives session
// creation, snapshot creation, and session deletion through the cloud migration
// service. The migration token's cluster slug selects the host the same way a
// non-scheme GMS domain does in the default configuration, and the snapshot id
// is whatever that host returns. Disconnecting the session must not create,
// change, or delete files outside the snapshot folder.
func TestSnapshotIDFromMigrationServiceStaysInsideSnapshotFolder(t *testing.T) {
	t.Parallel()

	t.Run("parent segments with database storage", func(t *testing.T) {
		withEscapeHarness(t, cloudmigration.ResourceStorageTypeDb, func(t *testing.T, dataDir, snapshotFolder string) (string, []preservedFile) {
			t.Helper()
			return relativeSnapshotID(t, snapshotFolder, dataDir), nil
		})
	})

	t.Run("parent segments with filesystem storage", func(t *testing.T) {
		withEscapeHarness(t, cloudmigration.ResourceStorageTypeFs, func(t *testing.T, dataDir, snapshotFolder string) (string, []preservedFile) {
			t.Helper()
			chosen := filepath.Join(filepath.Dir(dataDir), "chosen")
			secret := writeFile(t, chosen, "secret.txt", []byte("keep"))
			return relativeSnapshotID(t, snapshotFolder, chosen), []preservedFile{secret}
		})
	})

	t.Run("absolute snapshot id", func(t *testing.T) {
		withEscapeHarness(t, cloudmigration.ResourceStorageTypeDb, func(t *testing.T, dataDir, snapshotFolder string) (string, []preservedFile) {
			t.Helper()
			chosen := filepath.Join(filepath.Dir(dataDir), "chosen")
			secret := writeFile(t, chosen, "secret.txt", []byte("keep"))
			return chosen, []preservedFile{secret}
		})
	})

	t.Run("single path segment", func(t *testing.T) {
		withEscapeHarness(t, cloudmigration.ResourceStorageTypeDb, func(t *testing.T, dataDir, snapshotFolder string) (string, []preservedFile) {
			t.Helper()
			return "snap-ok", nil
		})
	})
}

func withEscapeHarness(t *testing.T, storageType string, snapshotIDFor func(t *testing.T, dataDir, snapshotFolder string) (string, []preservedFile)) {
	t.Helper()

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	snapshotFolder := filepath.Join(dataDir, "cloud_migration")
	require.NoError(t, os.MkdirAll(snapshotFolder, 0o750))
	database := writeFile(t, dataDir, "grafana.db", []byte("keep"))

	var (
		mu         sync.Mutex
		snapshotID string
		contacted  bool
		seenHost   string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(r.URL.Path, "/start-snapshot") {
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		id := snapshotID
		contacted = true
		seenHost = r.Host
		mu.Unlock()
		payload, err := json.Marshal(map[string]any{
			"snapshotID":           id,
			"maxItemsPerPartition": 1,
			"algo":                 string(cloudmigration.EncryptionAlgoNacl),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)

	addr := server.Listener.Addr().String()
	extra := []preservedFile{}
	mu.Lock()
	snapshotID, extra = snapshotIDFor(t, dataDir, snapshotFolder)
	mu.Unlock()
	preserved := append([]preservedFile{database}, extra...)
	directoriesBefore := map[string][]string{}
	for _, file := range preserved {
		dir := filepath.Dir(file.path)
		if _, seen := directoriesBefore[dir]; !seen {
			directoriesBefore[dir] = directoryNames(t, dir)
		}
	}

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	httpClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	gms, err := gmsclient.NewGMSClient(&setting.Cfg{
		CloudMigration: setting.CloudMigrationSettings{
			// Default cloud_migration.domain. A scheme prefix would ignore the cluster slug.
			GMSDomain:                   "grafana.net",
			GMSValidateKeyTimeout:       10 * time.Second,
			GMSStartSnapshotTimeout:     10 * time.Second,
			GMSGetSnapshotStatusTimeout: 10 * time.Second,
			GMSReportEventTimeout:       10 * time.Second,
		},
	}, httpClient)
	require.NoError(t, err)

	svc := setUpServiceTest(t, func(c *setting.Cfg) {
		c.CloudMigration.SnapshotFolder = snapshotFolder
		c.CloudMigration.ResourceStorageType = storageType
		c.CloudMigration.EncryptionAlgo = string(cloudmigration.EncryptionAlgoNacl)
	}).(*Service)
	svc.gmsClient = gms

	// Cluster slug is not a single DNS label, so the start-snapshot URL host is the server above.
	tokenBody := cloudmigration.Base64EncodedTokenPayload{
		Token: "placeholder-token",
		Instance: cloudmigration.Base64HGInstance{
			StackID:     1,
			Slug:        "stack",
			RegionSlug:  "region",
			ClusterSlug: "@" + addr + "/",
		},
	}
	rawToken, err := json.Marshal(tokenBody)
	require.NoError(t, err)
	signedIn := &user.SignedInUser{UserUID: "migrator", OrgID: 1, IsGrafanaAdmin: true}

	session, err := svc.CreateSession(context.Background(), signedIn, cloudmigration.CloudMigrationSessionRequest{
		AuthToken: base64.StdEncoding.EncodeToString(rawToken),
		OrgID:     1,
	})
	require.NoError(t, err)

	created, createErr := svc.CreateSnapshot(context.Background(), signedIn, cloudmigration.CreateSnapshotCommand{
		SessionUID: session.UID,
		ResourceTypes: cloudmigration.ResourceTypes{
			cloudmigration.DatasourceDataType: {},
		},
	})
	if createErr == nil {
		waitForSnapshotBuild(svc, session.UID, created.UID)
		_, _ = svc.DeleteSession(context.Background(), 1, signedIn, session.UID)
	}

	mu.Lock()
	wasContacted := contacted
	gotHost := seenHost
	mu.Unlock()
	t.Logf("start-snapshot contacted=%v host=%s createErr=%v snapshotID=%s", wasContacted, gotHost, createErr, snapshotID)

	for _, file := range preserved {
		contents, readErr := os.ReadFile(file.path)
		if readErr != nil || !bytes.Equal(contents, file.body) {
			t.Fatalf("snapshot id %q changed %s, which is outside %s (contacted=%v host=%s createErr=%v readErr=%v)", snapshotID, file.path, snapshotFolder, wasContacted, gotHost, createErr, readErr)
		}
	}
	for dir, names := range directoriesBefore {
		require.Equal(t, names, directoryNames(t, dir), "snapshot id %q changed directory %s", snapshotID, dir)
	}
}

func writeFile(t *testing.T, dir, name string, body []byte) preservedFile {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o750))
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return preservedFile{path: path, body: body}
}

func relativeSnapshotID(t *testing.T, snapshotFolder, target string) string {
	t.Helper()
	// CreateSnapshot joins folder, "grafana", "snapshots", and the snapshot id.
	base := filepath.Join(snapshotFolder, "grafana", "snapshots")
	rel, err := filepath.Rel(base, target)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(rel, ".."), "test setup: snapshot id %q does not leave %s", rel, base)
	return rel
}

func directoryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func waitForSnapshotBuild(svc *Service, sessionUID, snapshotUID string) {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		snapshot, err := svc.GetSnapshot(context.Background(), cloudmigration.GetSnapshotsQuery{
			SnapshotUID: snapshotUID,
			SessionUID:  sessionUID,
			OrgID:       1,
		})
		if err == nil && snapshot.Status != cloudmigration.SnapshotStatusCreating {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}
