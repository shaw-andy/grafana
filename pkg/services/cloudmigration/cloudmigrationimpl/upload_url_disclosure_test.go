package cloudmigrationimpl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	gokitlog "github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/kvstore"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/log/text"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/gmsclient"
	"github.com/grafana/grafana/pkg/services/cloudmigration/objectstorage"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderUploadField is an obvious stand-in for the query parameter that
// PresignedURLUpload copies into the multipart form. It is not a credential.
const placeholderUploadField = "placeholder-upload-field"

// TestUploadSnapshotInfoLogDoesNotDisclosePresignedUploadURL runs the upload
// path and requires that a different local account cannot recover the upload
// URL from the info log and post a different body with it.
func TestUploadSnapshotInfoLogDoesNotDisclosePresignedUploadURL(t *testing.T) {
	oldUmask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	logDir, err := os.MkdirTemp("/tmp", "grafana-upload-log-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(logDir) })
	// Packaged installs create the log directory as mode 0755 and Grafana does
	// not tighten an existing directory when it opens the log file.
	require.NoError(t, os.Chmod(logDir, 0o755))

	logPath := filepath.Join(logDir, "grafana.log")
	fileLog := log.NewFileWriter()
	fileLog.Filename = logPath
	fileLog.Format = text.NewTextLogger
	fileLog.Daily = false
	fileLog.Rotate = false
	require.NoError(t, fileLog.Init())
	t.Cleanup(func() { _ = fileLog.Close() })
	// Restore the process umask before any other test creates files.
	syscall.Umask(oldUmask)

	var console bytes.Buffer
	svcLog := log.New("cloudmigration.service")
	svcLog.Swap(teeLogger{loggers: []gokitlog.Logger{
		level.NewFilter(fileLog, level.AllowInfo()),
		level.NewFilter(text.NewTextLogger(&console), level.AllowInfo()),
	}})

	posts := &uploadRecorder{}
	server := httptest.NewServer(posts)
	t.Cleanup(server.Close)

	presignedURL := server.URL + "/upload?placeholder-field=" + placeholderUploadField
	snapshotBytes := []byte("snapshot-partition-bytes")

	store := &disclosureStore{
		session: cloudmigration.CloudMigrationSession{
			OrgID:       1,
			UID:         "session-uid",
			StackID:     42,
			ClusterSlug: "cluster",
			AuthToken:   "placeholder-session-token",
		},
		snapshot: cloudmigration.CloudMigrationSnapshot{
			UID:            "snapshot-uid",
			SessionUID:     "session-uid",
			Status:         cloudmigration.SnapshotStatusPendingUpload,
			GMSSnapshotUID: "gms-snapshot-uid",
			LocalDir:       logDir,
		},
		index: cloudmigration.CloudMigrationSnapshotIndex{
			EncryptionAlgo: "nacl",
			PublicKey:      []byte("placeholder-public-key"),
			Items:          map[string][]int{"DASHBOARD": {0}},
		},
		partition: cloudmigration.CloudMigrationSnapshotPartition{
			SnapshotUID:     "snapshot-uid",
			ResourceType:    "DASHBOARD",
			PartitionNumber: 0,
			Data:            snapshotBytes,
		},
	}

	tracer := tracing.NewNoopTracerService()
	svc := &Service{
		log:    svcLog,
		cfg:    &setting.Cfg{CloudMigration: setting.CloudMigrationSettings{ResourceStorageType: cloudmigration.ResourceStorageTypeDb}},
		store:  store,
		tracer: tracer,
		gmsClient: &disclosureGMS{
			uploadURL: presignedURL,
		},
		objectStorage: objectstorage.NewS3(http.DefaultClient, tracer),
		kvStore:       kvstore.WithNamespace(kvstore.NewFakeKVStore(), 0, "cloudmigration"),
	}
	require.NoError(t, svc.kvStore.Set(context.Background(), "anonymous_id", "anon"))

	err = svc.UploadSnapshot(context.Background(), 1, &user.SignedInUser{UserUID: "user"}, store.session.UID, store.snapshot.UID)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return posts.containsFile(snapshotBytes)
	}, 5*time.Second, 20*time.Millisecond)

	productPost, ok := posts.findFile(snapshotBytes)
	require.True(t, ok)
	require.Equal(t, placeholderUploadField, productPost.fields["placeholder-field"])
	require.NotEqual(t, "attacker-chosen-key", productPost.fields["key"])

	fileLog.Flush()
	otherLog, otherCouldRead := readLogAsOtherAccount(t, logPath)
	attackerPosted := false
	if url, found := uploadURLFromLogfmt(otherLog); found {
		err := objectstorage.NewS3(http.DefaultClient, tracer).PresignedURLUpload(
			context.Background(),
			url,
			"attacker-chosen-key",
			strings.NewReader("attacker-chosen-bytes"),
		)
		attackerPosted = err == nil
	}

	require.False(t, otherCouldRead && attackerPosted, "another local account read the info log and posted its own bytes with the logged upload URL")
	require.NotContains(t, console.String(), placeholderUploadField)
	require.NotContains(t, otherLog, placeholderUploadField)
	ownerLog, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.NotContains(t, string(ownerLog), placeholderUploadField)
}

type teeLogger struct {
	loggers []gokitlog.Logger
}

func (t teeLogger) Log(keyvals ...any) error {
	var err error
	for _, logger := range t.loggers {
		err = errors.Join(err, logger.Log(keyvals...))
	}
	return err
}

func readLogAsOtherAccount(t *testing.T, path string) (string, bool) {
	t.Helper()
	if _, err := exec.LookPath("sudo"); err != nil {
		t.Fatalf("sudo is required to read the log as another account: %v", err)
	}
	cmd := exec.Command("sudo", "-n", "-u", "nobody", "cat", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		text := string(out)
		if !strings.Contains(text, "Permission denied") {
			t.Fatalf("reading the log as nobody failed for an unexpected reason: %v %s", err, text)
		}
		return text, false
	}
	return string(out), true
}

func uploadURLFromLogfmt(line string) (string, bool) {
	const key = "uploadURL="
	i := strings.Index(line, key)
	if i < 0 {
		return "", false
	}
	rest := line[i+len(key):]
	if rest == "" {
		return "", false
	}
	if rest[0] != '"' {
		end := strings.IndexAny(rest, " \n")
		if end < 0 {
			return rest, true
		}
		return rest[:end], true
	}
	var b strings.Builder
	for j := 1; j < len(rest); j++ {
		switch rest[j] {
		case '\\':
			if j+1 < len(rest) {
				b.WriteByte(rest[j+1])
				j++
			}
		case '"':
			return b.String(), true
		default:
			b.WriteByte(rest[j])
		}
	}
	return "", false
}

type recordedUpload struct {
	fields map[string]string
	file   []byte
}

type uploadRecorder struct {
	mu    sync.Mutex
	posts []recordedUpload
}

func (r *uploadRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if err := req.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fields := map[string]string{}
	for key, values := range req.MultipartForm.Value {
		if len(values) > 0 {
			fields[key] = values[0]
		}
	}
	var body []byte
	if files := req.MultipartForm.File["file"]; len(files) > 0 {
		fh := files[0]
		f, err := fh.Open()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		body, err = io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	r.mu.Lock()
	r.posts = append(r.posts, recordedUpload{fields: fields, file: body})
	r.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (r *uploadRecorder) containsFile(want []byte) bool {
	_, ok := r.findFile(want)
	return ok
}

func (r *uploadRecorder) findFile(want []byte) (recordedUpload, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, post := range r.posts {
		if bytes.Equal(post.file, want) {
			return post, true
		}
	}
	return recordedUpload{}, false
}

type disclosureGMS struct {
	uploadURL string
}

func (g *disclosureGMS) ValidateKey(context.Context, cloudmigration.CloudMigrationSession) error {
	return nil
}

func (g *disclosureGMS) MigrateData(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.MigrateDataRequest) (*cloudmigration.MigrateDataResponse, error) {
	return nil, errors.New("not used")
}

func (g *disclosureGMS) StartSnapshot(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.EncryptionAlgo) (*cloudmigration.StartSnapshotResponse, error) {
	return nil, errors.New("not used")
}

func (g *disclosureGMS) GetSnapshotStatus(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.CloudMigrationSnapshot, int) (*cloudmigration.GetSnapshotStatusResponse, error) {
	return &cloudmigration.GetSnapshotStatusResponse{State: cloudmigration.SnapshotStateUnknown}, nil
}

func (g *disclosureGMS) CreatePresignedUploadUrl(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.CloudMigrationSnapshot) (string, error) {
	return g.uploadURL, nil
}

func (g *disclosureGMS) ReportEvent(context.Context, cloudmigration.CloudMigrationSession, gmsclient.EventRequestDTO) {
}

type disclosureStore struct {
	session   cloudmigration.CloudMigrationSession
	snapshot  cloudmigration.CloudMigrationSnapshot
	index     cloudmigration.CloudMigrationSnapshotIndex
	partition cloudmigration.CloudMigrationSnapshotPartition
}

func (s *disclosureStore) CreateMigrationSession(context.Context, cloudmigration.CloudMigrationSession) (*cloudmigration.CloudMigrationSession, error) {
	return nil, errors.New("not used")
}

func (s *disclosureStore) GetMigrationSessionByUID(context.Context, int64, string) (*cloudmigration.CloudMigrationSession, error) {
	session := s.session
	return &session, nil
}

func (s *disclosureStore) GetCloudMigrationSessionList(context.Context, int64) ([]*cloudmigration.CloudMigrationSession, error) {
	return nil, errors.New("not used")
}

func (s *disclosureStore) DeleteMigrationSessionByUID(context.Context, int64, string) (*cloudmigration.CloudMigrationSession, []cloudmigration.CloudMigrationSnapshot, error) {
	return nil, nil, errors.New("not used")
}

func (s *disclosureStore) CreateSnapshot(context.Context, cloudmigration.CloudMigrationSnapshot) error {
	return errors.New("not used")
}

func (s *disclosureStore) UpdateSnapshot(context.Context, cloudmigration.UpdateSnapshotCmd) error {
	return nil
}

func (s *disclosureStore) GetIndex(context.Context, int64, string, string) (cloudmigration.CloudMigrationSnapshotIndex, error) {
	return s.index, nil
}

func (s *disclosureStore) GetPartition(context.Context, string, string, int) (cloudmigration.CloudMigrationSnapshotPartition, error) {
	return s.partition, nil
}

func (s *disclosureStore) StorePartition(context.Context, string, string, int, []byte) error {
	return errors.New("not used")
}

func (s *disclosureStore) GetSnapshotByUID(context.Context, int64, string, string, cloudmigration.SnapshotResultQueryParams) (*cloudmigration.CloudMigrationSnapshot, error) {
	snapshot := s.snapshot
	return &snapshot, nil
}

func (s *disclosureStore) GetSnapshotList(context.Context, cloudmigration.ListSnapshotsQuery) ([]cloudmigration.CloudMigrationSnapshot, error) {
	return nil, errors.New("not used")
}
