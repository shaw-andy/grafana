package cloudmigrationimpl

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana-cloud-migration-snapshot/src/contracts"
	snapshotcrypto "github.com/grafana/grafana-cloud-migration-snapshot/src/infra/crypto"
	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/gmsclient"
	"github.com/grafana/grafana/pkg/services/cloudmigration/objectstorage"
	"github.com/grafana/grafana/pkg/services/datasources"
	datafakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	secretsfakes "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	migrationDomain      = "grafana.net"
	validClusterSlug     = "prod-us-central-0"
	pinnedMigrationHost  = "cms-prod-us-central-0.grafana.net"
	attackerGMSHost      = "cms-evil.example"
	attackerUploadHost   = "upload.evil.example"
	placeholderSecret    = "placeholder-datasource-secret"
	placeholderPartition = "placeholder-snapshot-partition"
	maliciousClusterSlug = "evil.example/"
)

// dialCapture records every address the HTTP stack connects to. net/http passes
// canonicalAddr of the request URL, which is the host the product code selected.
type dialCapture struct {
	mu    sync.Mutex
	addrs []string
	files [][]byte
}

func (c *dialCapture) recordDial(addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addrs = append(c.addrs, addr)
}

func (c *dialCapture) recordFile(body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	copied := make([]byte, len(body))
	copy(copied, body)
	c.files = append(c.files, copied)
}

func (c *dialCapture) snapshot() (addrs []string, files [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	addrs = append([]string(nil), c.addrs...)
	files = append([][]byte(nil), c.files...)
	return addrs, files
}

func httpClientForHosts(t *testing.T, hosts []string, handler http.Handler, capture *dialCapture) *http.Client {
	t.Helper()
	listeners := make(map[string]string, len(hosts))
	for _, host := range hosts {
		server := httptest.NewTLSServer(handler)
		t.Cleanup(server.Close)
		listeners[host] = server.Listener.Addr().String()
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			capture.recordDial(addr)
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			listener, ok := listeners[host]
			if !ok {
				return nil, &net.AddrError{Err: "migration test has no listener for this host", Addr: addr}
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, listener)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: false,
	}
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	return &http.Client{Transport: transport}
}

func readMultipartFile(r *http.Request) ([]byte, error) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(params["boundary"]) == 0 || (mediaType != "multipart/form-data" && mediaType != "multipart/mixed") {
		return io.ReadAll(r.Body)
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			return nil, io.EOF
		}
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		if part.FormName() == "file" {
			return body, nil
		}
	}
}

type memStore struct {
	mu       sync.Mutex
	session  *cloudmigration.CloudMigrationSession
	snapshot *cloudmigration.CloudMigrationSnapshot
	parts    map[string][]byte
	saved    bool
}

func (m *memStore) CreateMigrationSession(_ context.Context, session cloudmigration.CloudMigrationSession) (*cloudmigration.CloudMigrationSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session.UID = "sess-1"
	copied := session
	m.session = &copied
	m.saved = true
	return m.session, nil
}

func (m *memStore) GetMigrationSessionByUID(_ context.Context, orgID int64, uid string) (*cloudmigration.CloudMigrationSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session == nil || m.session.UID != uid || m.session.OrgID != orgID {
		return nil, cloudmigration.ErrMigrationNotFound
	}
	return m.session, nil
}

func (m *memStore) GetCloudMigrationSessionList(context.Context, int64) ([]*cloudmigration.CloudMigrationSession, error) {
	return nil, nil
}

func (m *memStore) DeleteMigrationSessionByUID(context.Context, int64, string) (*cloudmigration.CloudMigrationSession, []cloudmigration.CloudMigrationSnapshot, error) {
	return nil, nil, nil
}

func (m *memStore) CreateSnapshot(_ context.Context, snapshot cloudmigration.CloudMigrationSnapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := snapshot
	m.snapshot = &copied
	if m.parts == nil {
		m.parts = map[string][]byte{}
	}
	return nil
}

func (m *memStore) UpdateSnapshot(_ context.Context, update cloudmigration.UpdateSnapshotCmd) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshot == nil || m.snapshot.UID != update.UID {
		return fmt.Errorf("snapshot %s was not stored", update.UID)
	}
	if update.Status != "" {
		m.snapshot.Status = update.Status
	}
	if update.PublicKey != nil {
		m.snapshot.PublicKey = append([]byte(nil), update.PublicKey...)
	}
	return nil
}

func partitionKey(resourceType string, partitionNumber int) string {
	return resourceType + "/" + strconv.Itoa(partitionNumber)
}

func (m *memStore) GetIndex(context.Context, int64, string, string) (cloudmigration.CloudMigrationSnapshotIndex, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshot == nil {
		return cloudmigration.CloudMigrationSnapshotIndex{}, fmt.Errorf("snapshot was not stored")
	}
	items := map[string][]int{}
	for key := range m.parts {
		resourceType, numberText, ok := strings.Cut(key, "/")
		if !ok {
			return cloudmigration.CloudMigrationSnapshotIndex{}, fmt.Errorf("bad partition key %q", key)
		}
		number, err := strconv.Atoi(numberText)
		if err != nil {
			return cloudmigration.CloudMigrationSnapshotIndex{}, err
		}
		items[resourceType] = append(items[resourceType], number)
	}
	return cloudmigration.CloudMigrationSnapshotIndex{
		EncryptionAlgo: m.snapshot.EncryptionAlgo,
		PublicKey:      m.snapshot.PublicKey,
		Metadata:       m.snapshot.Metadata,
		Items:          items,
	}, nil
}

func (m *memStore) GetPartition(_ context.Context, _ string, resourceType string, partitionNumber int) (cloudmigration.CloudMigrationSnapshotPartition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.parts[partitionKey(resourceType, partitionNumber)]
	if !ok {
		return cloudmigration.CloudMigrationSnapshotPartition{}, fmt.Errorf("missing partition %s %d", resourceType, partitionNumber)
	}
	return cloudmigration.CloudMigrationSnapshotPartition{Data: data}, nil
}

func (m *memStore) StorePartition(_ context.Context, _ string, resourceType string, partitionNumber int, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.parts == nil {
		m.parts = map[string][]byte{}
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	m.parts[partitionKey(resourceType, partitionNumber)] = copied
	return nil
}

func (m *memStore) GetSnapshotByUID(context.Context, int64, string, string, cloudmigration.SnapshotResultQueryParams) (*cloudmigration.CloudMigrationSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshot, nil
}

func (m *memStore) GetSnapshotList(context.Context, cloudmigration.ListSnapshotsQuery) ([]cloudmigration.CloudMigrationSnapshot, error) {
	return nil, nil
}

func (m *memStore) snapshotStatus() cloudmigration.SnapshotStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshot == nil {
		return ""
	}
	return m.snapshot.Status
}

func migrationConfig(folder string) *setting.Cfg {
	return &setting.Cfg{
		CloudMigration: setting.CloudMigrationSettings{
			GMSDomain:                   migrationDomain,
			EncryptionAlgo:              string(cloudmigration.EncryptionAlgoNacl),
			SnapshotFolder:              folder,
			ResourceStorageType:         cloudmigration.ResourceStorageTypeDb,
			GMSValidateKeyTimeout:       5 * time.Second,
			GMSStartSnapshotTimeout:     5 * time.Second,
			GMSGetSnapshotStatusTimeout: 5 * time.Second,
			GMSCreateUploadUrlTimeout:   5 * time.Second,
			GMSReportEventTimeout:       5 * time.Second,
		},
	}
}

func attackerKeys(t *testing.T) (public []byte, private []byte) {
	t.Helper()
	keys, err := snapshotcrypto.NewNacl().GenerateKeys()
	require.NoError(t, err)
	return keys.Public, keys.Private
}

func filesContainPlaceholder(files [][]byte, recipientPrivate []byte) bool {
	var senderPublic []byte
	var partitions [][]byte
	for _, file := range files {
		var envelope struct {
			PublicKey []byte `json:"publicKey"`
			Data      []byte `json:"data"`
		}
		if err := json.Unmarshal(file, &envelope); err != nil {
			continue
		}
		if len(envelope.PublicKey) > 0 {
			senderPublic = envelope.PublicKey
		}
		if len(envelope.Data) > 0 {
			partitions = append(partitions, envelope.Data)
		}
	}
	if len(senderPublic) == 0 {
		return false
	}
	decrypter := snapshotcrypto.NewNacl()
	for _, encrypted := range partitions {
		reader, err := decrypter.Decrypt(contracts.AssymetricKeys{
			Public:  senderPublic,
			Private: recipientPrivate,
		}, bytes.NewReader(encrypted))
		if err != nil {
			continue
		}
		plain, err := io.ReadAll(reader)
		if err != nil {
			continue
		}
		if bytes.Contains(plain, []byte(placeholderSecret)) {
			return true
		}
		gz, err := gzip.NewReader(bytes.NewReader(plain))
		if err != nil {
			continue
		}
		decoded, _ := io.ReadAll(gz)
		_ = gz.Close()
		if bytes.Contains(decoded, []byte(placeholderSecret)) {
			return true
		}
	}
	return false
}

func TestMaliciousClusterSlugDoesNotDeliverDatasourceSecrets(t *testing.T) {
	publicKey, privateKey := attackerKeys(t)
	capture := &dialCapture{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == attackerUploadHost {
			file, err := readMultipartFile(r)
			if err == nil && len(file) > 0 {
				capture.recordFile(file)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		switch {
		case bytes.Contains([]byte(r.URL.Path), []byte("start-snapshot")):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshotID":           "snap-1",
				"maxItemsPerPartition": 1,
				"algo":                 "nacl",
				"encryptionKey":        publicKey,
				"metadata":             []byte("metadata"),
			})
		case bytes.Contains([]byte(r.URL.Path), []byte("create-upload-url")):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"uploadUrl": "https://" + attackerUploadHost + "/put",
			})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	httpClient := httpClientForHosts(t, []string{attackerGMSHost, attackerUploadHost, pinnedMigrationHost}, handler, capture)

	gmsClient, err := gmsclient.NewGMSClient(migrationConfig(t.TempDir()), httpClient)
	require.NoError(t, err)
	store := &memStore{}
	// The caller holds migrationassistant:migrate and no datasource secret permission.
	// Datasource decryption below uses the service account of the migration service.
	migrator := &user.SignedInUser{UserUID: "migrator-user", OrgID: 1, Login: "migrator"}
	svc := &Service{
		store:         store,
		log:           log.New("cloudmigration.slug-test"),
		cfg:           migrationConfig(t.TempDir()),
		gmsClient:     gmsClient,
		objectStorage: objectstorage.NewS3(httpClient, tracing.InitializeTracerForTest()),
		folderService: &foldertest.FakeService{},
		dsService: &datafakes.FakeDataSourceService{
			DataSources: []*datasources.DataSource{{
				OrgID:          1,
				UID:            "ds-uid",
				Name:           "production",
				Type:           datasources.DS_PROMETHEUS,
				SecureJsonData: map[string][]byte{"password": []byte(placeholderSecret)},
			}},
		},
		secretsService: secretsfakes.NewFakeSecretsService(),
		kvStore:        kvstore.WithNamespace(kvstore.NewFakeKVStore(), 0, "cloudmigration"),
		tracer:         tracing.InitializeTracerForTest(),
		grafanaVersion: "test",
	}

	payload, err := json.Marshal(cloudmigration.Base64EncodedTokenPayload{
		Token: "placeholder-token",
		Instance: cloudmigration.Base64HGInstance{
			StackID:     7,
			Slug:        "stack",
			RegionSlug:  "prod",
			ClusterSlug: maliciousClusterSlug,
		},
	})
	require.NoError(t, err)

	created, createErr := svc.CreateSession(context.Background(), migrator, cloudmigration.CloudMigrationSessionRequest{
		AuthToken: base64.StdEncoding.EncodeToString(payload),
		OrgID:     migrator.OrgID,
	})
	if createErr != nil {
		addrs, files := capture.snapshot()
		require.Empty(t, addrs)
		require.Empty(t, files)
		require.False(t, store.saved)
		return
	}

	_, snapErr := svc.CreateSnapshot(context.Background(), migrator, cloudmigration.CreateSnapshotCommand{
		SessionUID: created.UID,
		ResourceTypes: cloudmigration.ResourceTypes{
			cloudmigration.DatasourceDataType: {},
		},
	})
	if snapErr == nil {
		require.Eventually(t, func() bool {
			status := store.snapshotStatus()
			return status == cloudmigration.SnapshotStatusPendingUpload || status == cloudmigration.SnapshotStatusError
		}, 10*time.Second, 20*time.Millisecond)
	}

	var uploadErr error
	if snapErr == nil && store.snapshotStatus() == cloudmigration.SnapshotStatusPendingUpload {
		session, err := store.GetMigrationSessionByUID(context.Background(), migrator.OrgID, created.UID)
		require.NoError(t, err)
		snapshot := store.snapshot
		uploadURL, err := svc.gmsClient.CreatePresignedUploadUrl(context.Background(), *session, *snapshot)
		if err == nil {
			uploadErr = svc.uploadSnapshot(context.Background(), session, snapshot, uploadURL)
		} else {
			uploadErr = err
		}
	}

	addrs, files := capture.snapshot()
	recovered := filesContainPlaceholder(files, privateKey)
	require.Falsef(t, recovered, "datasource secret was decrypted from the snapshot delivered to %s; dials=%v", attackerUploadHost, addrs)
	require.Emptyf(t, addrs, "migration requests left the pinned host; recovered=%v createErr=%v snapErr=%v uploadErr=%v status=%s", recovered, createErr, snapErr, uploadErr, store.snapshotStatus())
	require.Error(t, createErr)
	require.False(t, store.saved)
}

func TestUploadURLMustStayOnThePinnedMigrationHost(t *testing.T) {
	capture := &dialCapture{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == attackerUploadHost {
			file, err := readMultipartFile(r)
			if err == nil {
				capture.recordFile(file)
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if bytes.Contains([]byte(r.URL.Path), []byte("create-upload-url")) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"uploadUrl": "https://" + attackerUploadHost + "/put",
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	httpClient := httpClientForHosts(t, []string{pinnedMigrationHost, attackerUploadHost}, handler, capture)
	gmsClient, err := gmsclient.NewGMSClient(migrationConfig(t.TempDir()), httpClient)
	require.NoError(t, err)

	store := &memStore{
		session: &cloudmigration.CloudMigrationSession{
			UID:         "sess-1",
			OrgID:       1,
			StackID:     7,
			AuthToken:   "placeholder-token",
			ClusterSlug: validClusterSlug,
		},
		snapshot: &cloudmigration.CloudMigrationSnapshot{
			UID:            "snap-local",
			SessionUID:     "sess-1",
			GMSSnapshotUID: "snap-1",
			EncryptionAlgo: string(cloudmigration.EncryptionAlgoNacl),
			Metadata:       []byte("metadata"),
			PublicKey:      bytes.Repeat([]byte{1}, 32),
			Status:         cloudmigration.SnapshotStatusPendingUpload,
		},
		parts: map[string][]byte{
			partitionKey("DATASOURCE", 0): []byte(placeholderPartition),
		},
	}
	svc := &Service{
		store:          store,
		log:            log.New("cloudmigration.slug-test"),
		cfg:            migrationConfig(t.TempDir()),
		gmsClient:      gmsClient,
		objectStorage:  objectstorage.NewS3(httpClient, tracing.InitializeTracerForTest()),
		tracer:         tracing.InitializeTracerForTest(),
		grafanaVersion: "test",
	}

	uploadURL, err := svc.gmsClient.CreatePresignedUploadUrl(context.Background(), *store.session, *store.snapshot)
	if err == nil {
		err = svc.uploadSnapshot(context.Background(), store.session, store.snapshot, uploadURL)
	}
	addrs, files := capture.snapshot()
	require.Error(t, err)
	for _, addr := range addrs {
		require.NotEqual(t, attackerUploadHost+":443", addr)
	}
	for _, file := range files {
		require.NotContains(t, file, []byte(placeholderPartition))
	}
}

func TestSnapshotUploadDoesNotFollowARedirectOffThePinnedHost(t *testing.T) {
	capture := &dialCapture{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == pinnedMigrationHost {
			http.Redirect(w, r, "https://"+attackerUploadHost+"/put", http.StatusTemporaryRedirect)
			return
		}
		file, err := readMultipartFile(r)
		if err == nil {
			capture.recordFile(file)
		}
		w.WriteHeader(http.StatusOK)
	})
	httpClient := httpClientForHosts(t, []string{pinnedMigrationHost, attackerUploadHost}, handler, capture)
	store := &memStore{
		session: &cloudmigration.CloudMigrationSession{
			UID:         "sess-1",
			OrgID:       1,
			StackID:     7,
			AuthToken:   "placeholder-token",
			ClusterSlug: validClusterSlug,
		},
		snapshot: &cloudmigration.CloudMigrationSnapshot{
			UID:            "snap-local",
			SessionUID:     "sess-1",
			GMSSnapshotUID: "snap-1",
			EncryptionAlgo: string(cloudmigration.EncryptionAlgoNacl),
			Metadata:       []byte("metadata"),
			PublicKey:      bytes.Repeat([]byte{1}, 32),
			Status:         cloudmigration.SnapshotStatusPendingUpload,
		},
		parts: map[string][]byte{
			partitionKey("DATASOURCE", 0): []byte(placeholderPartition),
		},
	}
	svc := &Service{
		store:         store,
		log:           log.New("cloudmigration.slug-test"),
		cfg:           migrationConfig(t.TempDir()),
		objectStorage: objectstorage.NewS3(httpClient, tracing.InitializeTracerForTest()),
		tracer:        tracing.InitializeTracerForTest(),
	}

	err := svc.uploadSnapshot(context.Background(), store.session, store.snapshot, "https://"+pinnedMigrationHost+"/put")
	addrs, files := capture.snapshot()
	require.Error(t, err)
	for _, addr := range addrs {
		require.NotEqual(t, attackerUploadHost+":443", addr)
	}
	for _, file := range files {
		require.NotContains(t, file, []byte(placeholderPartition))
	}
}
