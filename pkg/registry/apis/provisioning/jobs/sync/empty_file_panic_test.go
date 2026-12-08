package sync

import (
	"context"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// utf8BOM is the UTF-8 byte-order mark. A file that contains only this prefix
// is empty once the parser strips it.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// blobRepo is the connected Git repository as the sync job sees it: CompareFiles
// reports the pushed paths, and Read returns the blob bytes for that path.
// Writes are counted so a rejected file cannot be created on the way out.
type blobRepo struct {
	files   map[string][]byte
	changes []repository.VersionedFileChange
	writes  int
	cfg     *provisioning.Repository
}

func (r *blobRepo) Config() *provisioning.Repository { return r.cfg }
func (r *blobRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return nil, nil
}
func (r *blobRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	data, ok := r.files[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: append([]byte{}, data...), Hash: "empty"}, nil
}
func (r *blobRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}
func (r *blobRepo) Create(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}
func (r *blobRepo) Update(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}
func (r *blobRepo) Write(context.Context, string, string, []byte, string) error {
	r.writes++
	return nil
}
func (r *blobRepo) Delete(context.Context, string, string, string) error {
	r.writes++
	return nil
}
func (r *blobRepo) Move(context.Context, string, string, string, string) error {
	r.writes++
	return nil
}
func (r *blobRepo) History(context.Context, string, string) ([]provisioning.HistoryItem, error) {
	return nil, nil
}
func (r *blobRepo) LatestRef(context.Context) (string, error) { return "new-ref", nil }
func (r *blobRepo) ListRefs(context.Context) ([]provisioning.RefItem, error) {
	return nil, nil
}
func (r *blobRepo) CompareFiles(context.Context, string, string) ([]repository.VersionedFileChange, error) {
	return r.changes, nil
}

// realFileParser runs the production file parse: a supported extension is handed
// to ParseFileResource, which tries the Kubernetes decoder and then the classic
// parser. An empty file fails before any apiserver client is used.
type realFileParser struct{}

func (realFileParser) Parse(ctx context.Context, info *repository.FileInfo) (*resources.ParsedResource, error) {
	if err := resources.IsPathSupported(info.Path); err != nil {
		return nil, resources.NewResourceValidationError(err)
	}
	obj, gvk, classic, err := resources.ParseFileResource(ctx, info)
	if err != nil {
		return nil, err
	}
	return &resources.ParsedResource{Info: info, Obj: obj, GVK: *gvk, Classic: classic}, nil
}

// parsingResources sends file writes through ResourcesManager and the real parser.
type parsingResources struct {
	resources.RepositoryResources
	mgr *resources.ResourcesManager
}

func (p parsingResources) WriteResourceFromFile(ctx context.Context, path, ref string, opts ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return p.mgr.WriteResourceFromFile(ctx, path, ref, opts...)
}

func (p parsingResources) ReplaceResourceFromFile(ctx context.Context, path, ref, oldName string, oldGVR schema.GroupVersionResource, opts ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return p.mgr.ReplaceResourceFromFile(ctx, path, ref, oldName, oldGVR, opts...)
}

func (p parsingResources) ReplaceResourceFromFileByRef(ctx context.Context, path, ref, previousRef string, opts ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return p.mgr.ReplaceResourceFromFileByRef(ctx, path, ref, previousRef, opts...)
}

func newParsingResources(repo repository.ReaderWriter) parsingResources {
	return parsingResources{mgr: resources.NewResourcesManager(repo, nil, realFileParser{}, nil)}
}

func newSyncProgress(t *testing.T) jobs.JobProgressRecorder {
	t.Helper()
	metrics := jobs.RegisterJobMetrics(prometheus.NewRegistry())
	return jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error {
		return nil
	}, &metrics, provisioning.JobActionPull)
}

// TestIncrementalSync_EmptyAndBOMFilesAreValidationErrors pushes the files from
// the attack onto the incremental sync path. Each one must be recorded as a
// validation error, the sync must finish, and nothing may be written back.
func TestIncrementalSync_EmptyAndBOMFilesAreValidationErrors(t *testing.T) {
	repo := &blobRepo{
		cfg: &provisioning.Repository{},
		files: map[string][]byte{
			"folder/empty.json": nil,
			"folder/empty.yaml": {},
			"folder/mark.yml":   utf8BOM,
			"folder/again.json": append([]byte{}, append(utf8BOM, utf8BOM...)...),
		},
		changes: []repository.VersionedFileChange{
			{Action: repository.FileActionCreated, Path: "folder/empty.json", Ref: "new-ref"},
			{Action: repository.FileActionCreated, Path: "folder/empty.yaml", Ref: "new-ref"},
			{Action: repository.FileActionCreated, Path: "folder/mark.yml", Ref: "new-ref"},
			{
				Action:      repository.FileActionUpdated,
				Path:        "folder/again.json",
				Ref:         "new-ref",
				PreviousRef: "old-ref",
			},
		},
	}
	progress := newSyncProgress(t)
	metrics := jobs.RegisterJobMetrics(prometheus.NewRegistry())

	err := IncrementalSync(
		context.Background(),
		repo,
		"old-ref",
		"new-ref",
		newParsingResources(repo),
		progress,
		tracing.NewNoopTracerService(),
		metrics,
		quotas.NewInMemoryQuotaTracker(0, 0),
		false,
	)
	require.NoError(t, err)
	require.Zero(t, repo.writes, "rejecting an empty file must not write it")

	status := progress.Complete(context.Background(), nil)
	require.Equal(t, provisioning.JobStateError, status.State)
	require.Len(t, status.Errors, len(repo.changes))
	for _, change := range repo.changes {
		var found bool
		for _, msg := range status.Errors {
			if strings.Contains(msg, change.Path) && strings.Contains(msg, "resource validation failed") {
				found = true
				break
			}
		}
		require.Truef(t, found, "expected a validation error for %s, got %v", change.Path, status.Errors)
	}
}

// TestFullSyncApply_EmptyAndBOMFilesAreValidationErrors covers the full-sync
// apply of the same bodies. Full sync calls WriteResourceFromFile for every
// created json, yaml, and yml file the compare step kept.
func TestFullSyncApply_EmptyAndBOMFilesAreValidationErrors(t *testing.T) {
	repo := &blobRepo{
		cfg: &provisioning.Repository{},
		files: map[string][]byte{
			"folder/empty.json": nil,
			"folder/empty.yaml": {},
			"folder/mark.yml":   utf8BOM,
		},
	}
	progress := newSyncProgress(t)
	tracer := tracing.NewNoopTracerService()
	repoResources := newParsingResources(repo)
	paths := []string{"folder/empty.json", "folder/empty.yaml", "folder/mark.yml"}

	for _, path := range paths {
		blocked := applyChange(
			context.Background(),
			ResourceFileChange{Action: repository.FileActionCreated, Path: path},
			nil,
			"current-ref",
			repoResources,
			progress,
			tracer,
			quotas.NewInMemoryQuotaTracker(0, 0),
			false,
			nil,
		)
		require.False(t, blocked, "a validation failure must be recorded, not deferred for quota")
	}
	require.Zero(t, repo.writes)

	status := progress.Complete(context.Background(), nil)
	require.Equal(t, provisioning.JobStateError, status.State)
	require.Len(t, status.Errors, len(paths))
	for _, path := range paths {
		var found bool
		for _, msg := range status.Errors {
			if strings.Contains(msg, path) && strings.Contains(msg, "resource validation failed") {
				found = true
				break
			}
		}
		require.Truef(t, found, "expected a validation error for %s, got %v", path, status.Errors)
	}
}
