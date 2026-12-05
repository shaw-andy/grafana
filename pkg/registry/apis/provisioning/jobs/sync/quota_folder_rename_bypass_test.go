package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/safepath"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

const (
	quotaBypassKeptUID  = "kept-folder-uid"
	quotaBypassMoverUID = "mover-folder-uid"
	quotaBypassRepoName = "git-sync-repo"
	quotaBypassHeadRef  = "head-ref"
	quotaBypassBaseRef  = "base-ref"
)

// quotaBypassOutcome is the state a pull must leave when a folder id change
// does not actually replace the old folder. The saved resource limit is the
// number of resources that already exist. New files in the same pull must not
// be written, the old folders must stay, and the rejected id must not be created.
type quotaBypassOutcome struct {
	wrote       []string
	removed     []string
	createdUIDs []string
	errors      []string
	warnings    []string
	message     string
}

func TestFullSync_CollidingFolderIDAtQuotaDoesNotAdmitExtraResources(t *testing.T) {
	t.Parallel()

	outcome := runFullSyncQuotaScenario(t, quotaScenario{
		collideWithKept: true,
		extraFiles:      []string{"extra-one.json", "extra-two.json"},
	})
	assertQuotaHeld(t, outcome)
	require.Contains(t, outcomeText(outcome), "already used")
}

func TestIncrementalSync_CollidingFolderIDAtQuotaDoesNotAdmitExtraResources(t *testing.T) {
	t.Parallel()

	outcome := runIncrementalSyncQuotaScenario(t, quotaScenario{
		collideWithKept: true,
		extraFiles:      []string{"extra-one.json", "extra-two.json"},
	})
	assertQuotaHeld(t, outcome)
	require.Contains(t, outcomeText(outcome), "already used")
}

func TestFullSync_DeletedFolderMetadataFallbackIDAtQuotaDoesNotAdmitExtraResources(t *testing.T) {
	t.Parallel()

	// Deleting _folder.json is the other full-sync path that marks a folder as
	// renamed and raises the same allowance. Point the fallback id at a folder
	// that already exists so the replacement cannot be created.
	outcome := runFullSyncQuotaScenario(t, quotaScenario{
		deleteMoverMetadata: true,
		extraFiles:          []string{"extra-one.json"},
	})
	assertQuotaHeld(t, outcome)
	require.Contains(t, outcomeText(outcome), "already used")
}

func TestIncrementalSync_DeletedFolderMetadataFallbackIDAtQuotaDoesNotAdmitExtraResources(t *testing.T) {
	t.Parallel()

	outcome := runIncrementalSyncQuotaScenario(t, quotaScenario{
		deleteMoverMetadata: true,
		extraFiles:          []string{"extra-one.json"},
	})
	assertQuotaHeld(t, outcome)
	require.Contains(t, outcomeText(outcome), "already used")
}

func TestFullSync_AtQuotaBlocksCreatesWithoutFolderIDChange(t *testing.T) {
	t.Parallel()

	outcome := runFullSyncQuotaScenario(t, quotaScenario{
		extraFiles: []string{"extra-one.json", "extra-two.json"},
	})
	assertQuotaHeld(t, outcome)
	require.Empty(t, outcome.createdUIDs)
}

func TestFullSync_SuccessfulFolderIDChangeAtQuotaDoesNotAdmitExtraResources(t *testing.T) {
	t.Parallel()

	outcome := runFullSyncQuotaScenario(t, quotaScenario{
		renameToFreshUID: "fresh-folder-uid",
		extraFiles:       []string{"extra-one.json"},
	})
	// A real id change still has to fit in the original limit: the new folder
	// replaces the old one, and the additional file stays out.
	require.Empty(t, outcome.wrote)
	require.Contains(t, outcome.createdUIDs, "fresh-folder-uid")
	require.Contains(t, outcome.removed, quotaBypassMoverUID)
	require.NotContains(t, outcome.removed, quotaBypassKeptUID)
}

func assertQuotaHeld(t *testing.T, outcome quotaBypassOutcome) {
	t.Helper()
	require.Empty(t, outcome.wrote, "resources were written past the saved limit: wrote=%v removed=%v created=%v message=%s errors=%s warnings=%s", outcome.wrote, outcome.removed, outcome.createdUIDs, outcome.message, joinedErrors(outcome), strings.Join(outcome.warnings, " | "))
	require.NotContains(t, outcome.removed, quotaBypassKeptUID)
	require.NotContains(t, outcome.removed, quotaBypassMoverUID)
	require.Empty(t, outcome.createdUIDs, "a folder id was created even though the replacement was not a free id: %v", outcome.createdUIDs)
}

func joinedErrors(outcome quotaBypassOutcome) string {
	return strings.Join(outcome.errors, "\n")
}

func outcomeText(outcome quotaBypassOutcome) string {
	return joinedErrors(outcome) + "\n" + strings.Join(outcome.warnings, "\n")
}

type quotaScenario struct {
	// collideWithKept rewrites mover/_folder.json so its id is kept's id.
	collideWithKept bool
	// deleteMoverMetadata removes mover/_folder.json. The caller sets kept's id
	// to the path-derived id of mover so the fallback identity collides.
	deleteMoverMetadata bool
	// renameToFreshUID rewrites mover/_folder.json to an id nobody uses yet.
	renameToFreshUID string
	extraFiles       []string
}

func runFullSyncQuotaScenario(t *testing.T, scenario quotaScenario) quotaBypassOutcome {
	t.Helper()

	repo, listed, tracker := newQuotaBypassFixture(t, scenario)
	folderClient := &quotaBypassFolderClient{}
	progress := newQuotaBypassProgress(t)
	managed := newQuotaBypassResources(repo, folderClient, listed, tracker)

	err := FullSync(
		context.Background(),
		repo,
		Compare,
		resources.NewMockResourceClients(t),
		quotaBypassHeadRef,
		managed,
		progress,
		tracing.NewNoopTracerService(),
		4,
		jobs.RegisterJobMetrics(prometheus.NewPedanticRegistry()),
		tracker,
		true,
		time.Second,
	)
	require.NoError(t, err)

	status := progress.Complete(context.Background(), nil)
	require.NotEqual(t, "no changes to sync", status.Message)
	return quotaBypassOutcome{
		wrote:       managed.wrote,
		removed:     managed.removed,
		createdUIDs: append(append([]string{}, managed.createdUIDs...), folderClient.createCalls...),
		errors:      status.Errors,
		warnings:    status.Warnings,
		message:     status.Message,
	}
}

func runIncrementalSyncQuotaScenario(t *testing.T, scenario quotaScenario) quotaBypassOutcome {
	t.Helper()

	repo, listed, tracker := newQuotaBypassFixture(t, scenario)
	folderClient := &quotaBypassFolderClient{}
	progress := newQuotaBypassProgress(t)
	managed := newQuotaBypassResources(repo, folderClient, listed, tracker)

	err := IncrementalSync(
		context.Background(),
		repo,
		quotaBypassBaseRef,
		quotaBypassHeadRef,
		managed,
		progress,
		tracing.NewNoopTracerService(),
		jobs.RegisterJobMetrics(prometheus.NewPedanticRegistry()),
		tracker,
		true,
	)
	require.NoError(t, err)

	status := progress.Complete(context.Background(), nil)
	return quotaBypassOutcome{
		wrote:       managed.wrote,
		removed:     managed.removed,
		createdUIDs: append(append([]string{}, managed.createdUIDs...), folderClient.createCalls...),
		errors:      status.Errors,
		warnings:    status.Warnings,
		message:     status.Message,
	}
}

func newQuotaBypassProgress(t *testing.T) jobs.JobProgressRecorder {
	t.Helper()
	progress := jobs.NewJobProgressRecorder(
		func(context.Context, provisioning.JobStatus) error { return nil },
		nil,
		provisioning.JobActionPull,
	)
	// The sync worker stops only after this many resource errors. One rejected
	// folder must not abort the pull before later file creates run.
	progress.StrictMaxErrors(20)
	return progress
}

func newQuotaBypassFixture(t *testing.T, scenario quotaScenario) (*quotaBypassRepo, *provisioning.ResourceList, quotas.QuotaTracker) {
	t.Helper()

	keptID := quotaBypassKeptUID
	if scenario.deleteMoverMetadata {
		keptID = resources.ParseFolder("mover/", quotaBypassRepoName).ID
	}

	keptMeta := mustFolderMetadata(t, keptID, "Kept")
	moverID := quotaBypassMoverUID
	switch {
	case scenario.collideWithKept:
		moverID = keptID
	case scenario.renameToFreshUID != "":
		moverID = scenario.renameToFreshUID
	}
	moverMeta := mustFolderMetadata(t, moverID, "Mover")

	base := map[string]quotaBypassFile{
		"kept/_folder.json":  {data: keptMeta, hash: "kept-meta"},
		"mover/_folder.json": {data: mustFolderMetadata(t, quotaBypassMoverUID, "Mover"), hash: "mover-meta-old"},
	}
	head := map[string]quotaBypassFile{
		"kept/_folder.json": {data: keptMeta, hash: "kept-meta"},
	}
	if !scenario.deleteMoverMetadata {
		hash := "mover-meta-old"
		if scenario.collideWithKept || scenario.renameToFreshUID != "" {
			hash = "mover-meta-new"
		}
		head["mover/_folder.json"] = quotaBypassFile{data: moverMeta, hash: hash}
	}
	for i, path := range scenario.extraFiles {
		head[path] = quotaBypassFile{data: []byte("{}\n"), hash: fmt.Sprintf("extra-%d", i)}
	}

	listed := &provisioning.ResourceList{Items: []provisioning.ResourceListItem{
		folderListItem("kept/", keptID, "Kept", "kept-meta"),
		folderListItem("mover/", quotaBypassMoverUID, "Mover", "mover-meta-old"),
	}}
	// A file left inside mover/ keeps the directory in git when _folder.json is
	// removed. Git has no empty directories, so without it the folder is a
	// normal deletion rather than a metadata fallback.
	if scenario.deleteMoverMetadata {
		stay := quotaBypassFile{data: []byte("{}\n"), hash: "stay-hash"}
		base["mover/stay.json"] = stay
		head["mover/stay.json"] = stay
		listed.Items = append(listed.Items, provisioning.ResourceListItem{
			Path:     "mover/stay.json",
			Group:    resources.DashboardResource.Group,
			Resource: resources.DashboardResource.Resource,
			Name:     "stay-dash",
			Hash:     "stay-hash",
		})
	}

	limit := int64(len(listed.Items))
	cfg := &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: quotaBypassRepoName, Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Title: "Git Sync",
			Sync:  provisioning.SyncOptions{Target: provisioning.SyncTargetTypeInstance, Enabled: true},
		},
		Status: provisioning.RepositoryStatus{
			// Reached, not exceeded: the pre-check allows the pull through.
			Quota: provisioning.QuotaStatus{MaxResourcesPerRepository: limit},
			Stats: []provisioning.ResourceCount{{
				Group:    resources.FolderResource.Group,
				Resource: resources.FolderResource.Resource,
				Count:    limit,
			}},
			Conditions: []metav1.Condition{{
				Type:   provisioning.ConditionTypeResourceQuota,
				Status: metav1.ConditionTrue,
				Reason: provisioning.ReasonQuotaReached,
			}},
		},
	}
	repo := &quotaBypassRepo{cfg: cfg, base: base, head: head}
	usage := quotas.NewQuotaUsageFromStats(cfg.Status.Stats)
	tracker := quotas.NewInMemoryQuotaTracker(usage.TotalResources, cfg.Status.Quota.MaxResourcesPerRepository)
	return repo, listed, tracker
}

func folderListItem(path, uid, title, hash string) provisioning.ResourceListItem {
	return provisioning.ResourceListItem{
		Path:     path,
		Group:    resources.FolderResource.Group,
		Resource: resources.FolderResource.Resource,
		Name:     uid,
		Title:    title,
		Hash:     hash,
	}
}

func mustFolderMetadata(t *testing.T, uid, title string) []byte {
	t.Helper()
	data, err := json.Marshal(resources.NewFolderManifest(uid, title, resources.FolderKind))
	require.NoError(t, err)
	return data
}

type quotaBypassFile struct {
	data []byte
	hash string
}

// quotaBypassRepo is a stand-in for the connected Git repository. Read and
// ReadTree return the commit that was pushed. CompareFiles maps that commit
// against the previously synced commit the same way gitRepository.CompareFiles
// maps added and modified blobs (apps/provisioning/pkg/repository/git/repository.go).
type quotaBypassRepo struct {
	cfg  *provisioning.Repository
	base map[string]quotaBypassFile
	head map[string]quotaBypassFile
}

func (r *quotaBypassRepo) Config() *provisioning.Repository { return r.cfg }

func (r *quotaBypassRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{}, nil
}

func (r *quotaBypassRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	if safepath.IsDir(path) {
		if r.hasDir(r.filesForRef(ref), path) {
			return &repository.FileInfo{Path: path, Ref: ref, Hash: "tree"}, nil
		}
		return nil, repository.ErrFileNotFound
	}
	file, ok := r.filesForRef(ref)[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: file.data, Hash: file.hash}, nil
}

func (r *quotaBypassRepo) ReadTree(_ context.Context, ref string) ([]repository.FileTreeEntry, error) {
	files := r.filesForRef(ref)
	entries := make([]repository.FileTreeEntry, 0, len(files)*2)
	dirs := map[string]struct{}{}
	for path, file := range files {
		entries = append(entries, repository.FileTreeEntry{
			Path: path,
			Hash: file.hash,
			Size: int64(len(file.data)),
			Blob: true,
		})
		for dir := safepath.Dir(path); dir != ""; dir = safepath.Dir(dir) {
			dirs[dir] = struct{}{}
		}
	}
	for dir := range dirs {
		entries = append(entries, repository.FileTreeEntry{Path: dir, Hash: "tree-" + dir, Blob: false})
	}
	return entries, nil
}

func (r *quotaBypassRepo) CompareFiles(_ context.Context, base, ref string) ([]repository.VersionedFileChange, error) {
	if base == "" || ref == "" {
		return nil, fmt.Errorf("base and ref cannot be empty")
	}
	before := r.filesForRef(base)
	after := r.filesForRef(ref)
	changes := make([]repository.VersionedFileChange, 0)
	for path := range after {
		if _, ok := before[path]; !ok {
			changes = append(changes, repository.VersionedFileChange{
				Path:   path,
				Ref:    ref,
				Action: repository.FileActionCreated,
			})
			continue
		}
		if before[path].hash != after[path].hash {
			changes = append(changes, repository.VersionedFileChange{
				Path:        path,
				Ref:         ref,
				PreviousRef: base,
				Action:      repository.FileActionUpdated,
			})
		}
	}
	for path := range before {
		if _, ok := after[path]; ok {
			continue
		}
		changes = append(changes, repository.VersionedFileChange{
			Path:         path,
			PreviousPath: path,
			Ref:          ref,
			PreviousRef:  base,
			Action:       repository.FileActionDeleted,
		})
	}
	return changes, nil
}

func (r *quotaBypassRepo) History(context.Context, string, string) ([]provisioning.HistoryItem, error) {
	return nil, nil
}

func (r *quotaBypassRepo) LatestRef(context.Context) (string, error) { return quotaBypassHeadRef, nil }

func (r *quotaBypassRepo) ListRefs(context.Context) ([]provisioning.RefItem, error) {
	return nil, nil
}

func (r *quotaBypassRepo) Create(context.Context, string, string, []byte, string) error { return nil }
func (r *quotaBypassRepo) Update(context.Context, string, string, []byte, string) error { return nil }
func (r *quotaBypassRepo) Write(context.Context, string, string, []byte, string) error  { return nil }
func (r *quotaBypassRepo) Delete(context.Context, string, string, string) error         { return nil }
func (r *quotaBypassRepo) Move(context.Context, string, string, string, string) error   { return nil }

func (r *quotaBypassRepo) filesForRef(ref string) map[string]quotaBypassFile {
	if ref == quotaBypassBaseRef {
		return r.base
	}
	return r.head
}

func (r *quotaBypassRepo) hasDir(files map[string]quotaBypassFile, dir string) bool {
	prefix := safepath.EnsureTrailingSlash(dir)
	for path := range files {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// quotaBypassResources runs the real folder manager (duplicate-id check and
// the worker's beforeCreate quota hook) and records resource writes and folder
// deletions the pull decides to perform.
type quotaBypassResources struct {
	*resources.FolderManager

	mu          sync.Mutex
	listed      *provisioning.ResourceList
	existing    map[string]struct{}
	wrote       []string
	replaced    []string
	removed     []string
	createdUIDs []string
}

func newQuotaBypassResources(repo *quotaBypassRepo, client dynamic.ResourceInterface, listed *provisioning.ResourceList, tracker quotas.QuotaTracker) *quotaBypassResources {
	existing := make(map[string]struct{}, len(listed.Items))
	for _, item := range listed.Items {
		existing[item.Path] = struct{}{}
	}
	managed := &quotaBypassResources{listed: listed, existing: existing}
	managed.FolderManager = resources.NewFolderManager(
		repo,
		client,
		resources.NewEmptyFolderTree(),
		resources.FolderKind,
		resources.WithFolderMetadataEnabled(true),
		resources.WithBeforeCreate(func(_ context.Context, folder resources.Folder) error {
			managed.mu.Lock()
			managed.createdUIDs = append(managed.createdUIDs, folder.ID)
			managed.mu.Unlock()
			// Same hook the sync worker installs: a folder is reserved only
			// when EnsureFolderExists is about to create it.
			if !tracker.TryAcquire() {
				return quotas.NewQuotaExceededError(fmt.Errorf("resource quota exceeded while creating folder %s", folder.Path))
			}
			return nil
		}),
	)
	return managed
}

func (r *quotaBypassResources) List(context.Context) (*provisioning.ResourceList, error) {
	return r.listed, nil
}

func (r *quotaBypassResources) Stats(context.Context) (*provisioning.ResourceStats, error) {
	return &provisioning.ResourceStats{}, nil
}

func (r *quotaBypassResources) RemoveFolder(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removed = append(r.removed, name)
	return nil
}

func (r *quotaBypassResources) WriteResourceFromFile(_ context.Context, path, _ string, _ ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Creates are the quota admission. Re-parenting an existing path uses the
	// same write method on the incremental path and does not add a resource.
	if _, ok := r.existing[path]; ok {
		r.replaced = append(r.replaced, path)
	} else {
		r.wrote = append(r.wrote, path)
	}
	return "written-" + path, resources.DashboardKind, len(path), nil
}

func (r *quotaBypassResources) ReplaceResourceFromFile(_ context.Context, path, _ string, _ string, _ schema.GroupVersionResource, _ ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	// Re-parenting an existing file is not a new resource. Record it separately
	// from creates so a quota assertion does not treat it as an admission.
	r.mu.Lock()
	defer r.mu.Unlock()
	r.replaced = append(r.replaced, path)
	return "replaced-" + path, resources.DashboardKind, len(path), nil
}

func (r *quotaBypassResources) ReplaceResourceFromFileByRef(context.Context, string, string, string, ...resources.WriteResourceOption) (string, schema.GroupVersionKind, int, error) {
	return "", schema.GroupVersionKind{}, 0, fmt.Errorf("unexpected ReplaceResourceFromFileByRef")
}

func (r *quotaBypassResources) RemoveResourceFromFile(context.Context, string, string) (string, string, schema.GroupVersionKind, int, error) {
	return "", "", schema.GroupVersionKind{}, 0, fmt.Errorf("unexpected RemoveResourceFromFile")
}

func (r *quotaBypassResources) FindResourcePath(context.Context, string, schema.GroupVersionKind) (string, error) {
	return "", fmt.Errorf("unexpected FindResourcePath")
}

func (r *quotaBypassResources) RenameResourceFile(context.Context, string, string, string, string, ...resources.EnsurePathOption) (string, string, schema.GroupVersionKind, int, error) {
	return "", "", schema.GroupVersionKind{}, 0, fmt.Errorf("unexpected RenameResourceFile")
}

func (r *quotaBypassResources) WriteResourceFileFromObject(context.Context, *unstructured.Unstructured, resources.WriteOptions) (string, int, error) {
	return "", 0, fmt.Errorf("unexpected WriteResourceFileFromObject")
}

type quotaBypassFolderClient struct {
	mu          sync.Mutex
	createCalls []string
}

func (f *quotaBypassFolderClient) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	f.mu.Lock()
	f.createCalls = append(f.createCalls, obj.GetName())
	f.mu.Unlock()
	return obj, nil
}

func (f *quotaBypassFolderClient) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	return obj, nil
}

func (f *quotaBypassFolderClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected UpdateStatus")
}

func (f *quotaBypassFolderClient) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return fmt.Errorf("unexpected Delete")
}

func (f *quotaBypassFolderClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("unexpected DeleteCollection")
}

func (f *quotaBypassFolderClient) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Group: resources.FolderResource.Group, Resource: resources.FolderResource.Resource}, name)
}

func (f *quotaBypassFolderClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, fmt.Errorf("unexpected List")
}

func (f *quotaBypassFolderClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("unexpected Watch")
}

func (f *quotaBypassFolderClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected Patch")
}

func (f *quotaBypassFolderClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected Apply")
}

func (f *quotaBypassFolderClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("unexpected ApplyStatus")
}

var _ dynamic.ResourceInterface = (*quotaBypassFolderClient)(nil)
var _ resources.RepositoryResources = (*quotaBypassResources)(nil)
var _ repository.ReaderWriter = (*quotaBypassRepo)(nil)
var _ repository.Versioned = (*quotaBypassRepo)(nil)
