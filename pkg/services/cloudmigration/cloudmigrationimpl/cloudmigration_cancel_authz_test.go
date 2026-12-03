package cloudmigrationimpl

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/cloudmigration/gmsclient"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	victimOrgID   int64 = 1
	attackerOrgID int64 = 2
)

// TestCloudMigrationCancelAuthorization is the spec for canceling a cloud-migration
// snapshot. The cases below fail while one process-wide cancel function is invoked
// for any caller who holds the migration permission.
func TestCloudMigrationCancelAuthorization(t *testing.T) {
	operations := []struct {
		name  string
		start func(t *testing.T) *runningSnapshot
	}{
		{name: "build", start: startBuildingSnapshot},
		{name: "upload", start: startUploadingSnapshot},
		{name: "status poll", start: startSnapshotStatusPoll},
	}

	attacks := []struct {
		name   string
		user   func(job *runningSnapshot) *user.SignedInUser
		ids    func(job *runningSnapshot) (sessionUID, snapshotUID string)
		status int
	}{
		{
			name: "other organization uses its own session and snapshot",
			user: func(job *runningSnapshot) *user.SignedInUser {
				return migrationUser(attackerOrgID)
			},
			ids: func(job *runningSnapshot) (string, string) {
				return job.attackerSessionUID, job.attackerSnapshotUID
			},
		},
		{
			name: "other organization uses the victim session and snapshot",
			user: func(job *runningSnapshot) *user.SignedInUser {
				return migrationUser(attackerOrgID)
			},
			ids: func(job *runningSnapshot) (string, string) {
				return job.victimSessionUID, job.victimSnapshotUID
			},
		},
		{
			name: "same organization names a different snapshot",
			user: func(job *runningSnapshot) *user.SignedInUser {
				return migrationUser(victimOrgID)
			},
			ids: func(job *runningSnapshot) (string, string) {
				return job.victimSessionUID, job.otherSnapshotUID
			},
		},
	}

	for _, op := range operations {
		for _, attack := range attacks {
			t.Run(op.name+"/"+attack.name, func(t *testing.T) {
				job := op.start(t)
				sessionUID, snapshotUID := attack.ids(job)
				postCancel(t, job, attack.user(job), sessionUID, snapshotUID)
				// A refusal and a no-op success are both acceptable. Canceling the
				// running job is not.
				job.requireStillRunning(t)
			})
		}

		t.Run(op.name+"/owner cancels the running snapshot", func(t *testing.T) {
			job := op.start(t)
			res := postCancel(t, job, migrationUser(victimOrgID), job.victimSessionUID, job.victimSnapshotUID)
			require.Equal(t, http.StatusOK, res.StatusCode)
			job.requireCanceled(t)
		})
	}

	t.Run("status poll/migration permission is required", func(t *testing.T) {
		job := startSnapshotStatusPoll(t)
		user := migrationUser(attackerOrgID)
		user.Permissions = map[int64]map[string][]string{}
		res := postCancel(t, job, user, job.victimSessionUID, job.victimSnapshotUID)
		require.Equal(t, http.StatusForbidden, res.StatusCode)
		job.requireStillRunning(t)
	})
}

// runningSnapshot is an in-progress build, upload, or status poll on the real service.
type runningSnapshot struct {
	svc                 *Service
	server              *webtest.Server
	victimSessionUID    string
	victimSnapshotUID   string
	attackerSessionUID  string
	attackerSnapshotUID string
	otherSnapshotUID    string
	statusBefore        cloudmigration.SnapshotStatus

	mu     sync.Mutex
	jobCtx context.Context
}

func (j *runningSnapshot) setJobContext(ctx context.Context) {
	j.mu.Lock()
	j.jobCtx = ctx
	j.mu.Unlock()
}

func (j *runningSnapshot) getJobContext() context.Context {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.jobCtx
}

func (j *runningSnapshot) requireStillRunning(t *testing.T) {
	t.Helper()
	ctx := j.getJobContext()
	require.NotNil(t, ctx)
	require.NoError(t, ctx.Err(), "in-progress snapshot context was canceled")

	snap, err := j.svc.store.GetSnapshotByUID(context.Background(), victimOrgID, j.victimSessionUID, j.victimSnapshotUID, snapshotQueryParams())
	require.NoError(t, err)
	require.Equal(t, j.statusBefore, snap.Status)
}

func (j *runningSnapshot) requireCanceled(t *testing.T) {
	t.Helper()
	ctx := j.getJobContext()
	require.NotNil(t, ctx)
	require.ErrorIs(t, ctx.Err(), context.Canceled)

	require.Eventually(t, func() bool {
		snap, err := j.svc.store.GetSnapshotByUID(context.Background(), victimOrgID, j.victimSessionUID, j.victimSnapshotUID, snapshotQueryParams())
		return err == nil && snap.Status == cloudmigration.SnapshotStatusCanceled
	}, 20*time.Second, 20*time.Millisecond)
}

func postCancel(t *testing.T, job *runningSnapshot, usr *user.SignedInUser, sessionUID, snapshotUID string) *http.Response {
	t.Helper()
	target := fmt.Sprintf("/api/cloudmigration/migration/%s/snapshot/%s/cancel", sessionUID, snapshotUID)
	req := job.server.NewRequest(http.MethodPost, target, nil)
	webtest.RequestWithSignedInUser(req, usr)
	res, err := job.server.Send(req)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	})
	return res
}

func migrationUser(orgID int64) *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  20 + orgID,
		OrgID:   orgID,
		OrgRole: org.RoleEditor,
		Permissions: map[int64]map[string][]string{
			orgID: {cloudmigration.ActionMigrate: nil},
		},
	}
}

func snapshotQueryParams() cloudmigration.SnapshotResultQueryParams {
	return cloudmigration.SnapshotResultQueryParams{
		ResultPage:  1,
		ResultLimit: 100,
		SortColumn:  cloudmigration.SortColumnID,
		SortOrder:   cloudmigration.SortOrderAsc,
	}
}

func startBuildingSnapshot(t *testing.T) *runningSnapshot {
	t.Helper()
	return startJob(t, jobBuild)
}

func startUploadingSnapshot(t *testing.T) *runningSnapshot {
	t.Helper()
	return startJob(t, jobUpload)
}

func startSnapshotStatusPoll(t *testing.T) *runningSnapshot {
	t.Helper()
	return startJob(t, jobStatus)
}

type jobKind int

const (
	jobBuild jobKind = iota
	jobUpload
	jobStatus
)

func startJob(t *testing.T, kind jobKind) *runningSnapshot {
	t.Helper()

	svc, routes := setUpServiceTestWithRoutes(t, func(cfg *setting.Cfg) {
		cfg.CloudMigration.ResourceStorageType = cloudmigration.ResourceStorageTypeDb
	})
	server := webtest.NewServer(t, routes)
	server.HttpClient.Timeout = 30 * time.Second

	victimSession := insertSession(t, svc, victimOrgID)
	attackerSession := insertSession(t, svc, attackerOrgID)
	attackerSnapshot := insertSnapshot(t, svc, attackerSession.UID, cloudmigration.SnapshotStatusPendingUpload)
	otherSnapshot := insertSnapshot(t, svc, victimSession.UID, cloudmigration.SnapshotStatusPendingUpload)

	holder := &runningSnapshot{
		svc:                 svc,
		server:              server,
		victimSessionUID:    victimSession.UID,
		attackerSessionUID:  attackerSession.UID,
		attackerSnapshotUID: attackerSnapshot,
		otherSnapshotUID:    otherSnapshot,
	}
	client := &blockingGMSClient{hold: holder}
	svc.gmsClient = client

	ctx := context.Background()
	owner := &user.SignedInUser{UserID: 1, OrgID: victimOrgID, OrgRole: org.RoleEditor}

	switch kind {
	case jobBuild:
		client.blockReport = gmsclient.EventStartBuildingSnapshot
		created, err := svc.CreateSnapshot(ctx, owner, cloudmigration.CreateSnapshotCommand{
			SessionUID: victimSession.UID,
		})
		require.NoError(t, err)
		holder.victimSnapshotUID = created.UID
		holder.statusBefore = cloudmigration.SnapshotStatusCreating
	case jobUpload:
		// Park inside the presigned upload, which is the in-flight work the
		// cancelable context is passed to after the start-uploading report.
		svc.objectStorage = &blockingObjectStorage{hold: holder}
		snapshotUID := insertSnapshot(t, svc, victimSession.UID, cloudmigration.SnapshotStatusPendingUpload)
		holder.victimSnapshotUID = snapshotUID
		// UploadSnapshot moves the row to uploading before the async upload starts.
		holder.statusBefore = cloudmigration.SnapshotStatusUploading
		require.NoError(t, svc.UploadSnapshot(ctx, victimOrgID, owner, victimSession.UID, snapshotUID))
	case jobStatus:
		client.blockStatus = true
		snapshotUID := insertSnapshot(t, svc, victimSession.UID, cloudmigration.SnapshotStatusPendingProcessing)
		holder.victimSnapshotUID = snapshotUID
		holder.statusBefore = cloudmigration.SnapshotStatusPendingProcessing
		_, err := svc.GetSnapshot(ctx, cloudmigration.GetSnapshotsQuery{
			OrgID:                     victimOrgID,
			SessionUID:                victimSession.UID,
			SnapshotUID:               snapshotUID,
			SnapshotResultQueryParams: snapshotQueryParams(),
		})
		require.NoError(t, err)
	default:
		t.Fatalf("unknown job kind %d", kind)
	}

	require.Eventually(t, func() bool {
		return holder.getJobContext() != nil
	}, 5*time.Second, 10*time.Millisecond)

	t.Cleanup(func() {
		done := make(chan struct{})
		go func() {
			_ = svc.CancelSnapshot(context.Background(), holder.victimSessionUID, holder.victimSnapshotUID)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})

	return holder
}

func insertSession(t *testing.T, svc *Service, orgID int64) *cloudmigration.CloudMigrationSession {
	t.Helper()
	session, err := svc.store.CreateMigrationSession(context.Background(), cloudmigration.CloudMigrationSession{
		OrgID:       orgID,
		AuthToken:   "migration-token",
		Slug:        fmt.Sprintf("stack-%d", orgID),
		StackID:     int(orgID),
		RegionSlug:  "region",
		ClusterSlug: "cluster",
	})
	require.NoError(t, err)
	require.NoError(t, util.ValidateUID(session.UID))
	return session
}

func insertSnapshot(t *testing.T, svc *Service, sessionUID string, status cloudmigration.SnapshotStatus) string {
	t.Helper()
	uid := util.GenerateShortUID()
	err := svc.store.CreateSnapshot(context.Background(), cloudmigration.CloudMigrationSnapshot{
		UID:            uid,
		SessionUID:     sessionUID,
		Status:         status,
		GMSPublicKey:   []byte("gms-public-key"),
		GMSSnapshotUID: "gms-" + uid,
		EncryptionAlgo: string(cloudmigration.EncryptionAlgoNacl),
	})
	require.NoError(t, err)
	return uid
}

// blockingGMSClient is the migration service client with the in-flight calls
// parked on the context the service passed in. The production client sends
// that context on its HTTP requests.
type blockingGMSClient struct {
	hold        *runningSnapshot
	blockReport gmsclient.LocalEventType
	blockStatus bool
}

func (c *blockingGMSClient) ValidateKey(context.Context, cloudmigration.CloudMigrationSession) error {
	return nil
}

func (c *blockingGMSClient) StartSnapshot(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.EncryptionAlgo) (*cloudmigration.StartSnapshotResponse, error) {
	return &cloudmigration.StartSnapshotResponse{
		SnapshotID:           "gms-snapshot",
		MaxItemsPerPartition: 10,
		Algo:                 string(cloudmigration.EncryptionAlgoNacl),
		GMSPublicKey:         []byte("gms-public-key"),
		Metadata:             []byte("metadata"),
	}, nil
}

func (c *blockingGMSClient) GetSnapshotStatus(ctx context.Context, _ cloudmigration.CloudMigrationSession, _ cloudmigration.CloudMigrationSnapshot, _ int) (*cloudmigration.GetSnapshotStatusResponse, error) {
	if !c.blockStatus {
		return &cloudmigration.GetSnapshotStatusResponse{State: cloudmigration.SnapshotStateProcessing}, nil
	}
	c.hold.setJobContext(ctx)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (c *blockingGMSClient) CreatePresignedUploadUrl(context.Context, cloudmigration.CloudMigrationSession, cloudmigration.CloudMigrationSnapshot) (string, error) {
	return "http://127.0.0.1/upload", nil
}

func (c *blockingGMSClient) ReportEvent(ctx context.Context, _ cloudmigration.CloudMigrationSession, event gmsclient.EventRequestDTO) {
	if c.blockReport == "" || event.Event != c.blockReport {
		return
	}
	c.hold.setJobContext(ctx)
	<-ctx.Done()
}

// blockingObjectStorage parks the upload on the context uploadSnapshot passes
// into object storage. The production storage client uses that context for the
// presigned HTTP upload.
type blockingObjectStorage struct {
	hold *runningSnapshot
}

func (b *blockingObjectStorage) PresignedURLUpload(ctx context.Context, _, _ string, _ io.Reader) error {
	b.hold.setJobContext(ctx)
	<-ctx.Done()
	return ctx.Err()
}
