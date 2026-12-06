package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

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
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/jobs"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// default is the on-prem namespace for org 1. org-1 is rejected by namespace parsing.
const quotaTestNamespace = "default"

// quotaPullHarness runs the real sync worker, parser, and resource applier
// against an in-memory git history and an in-memory resource store. The store
// is the apiserver stand-in: Get/Update/Delete of a missing name return
// NotFound, and Create persists the object the applier sends.
type quotaPullHarness struct {
	t       *testing.T
	limit   int64
	repo    *quotaTestRepo
	store   *quotaObjectStore
	worker  *SyncWorker
	reject  map[string]struct{}
	commits []string
}

func newQuotaPullHarness(t *testing.T, limit int64, reject []string) *quotaPullHarness {
	t.Helper()
	rejected := make(map[string]struct{}, len(reject))
	for _, name := range reject {
		rejected[name] = struct{}{}
	}
	store := newQuotaObjectStore(rejected)
	repo := newQuotaTestRepo(limit)
	clients := &quotaClientFactory{store: store}
	factory := resources.NewRepositoryResourcesFactory(resources.NewParserFactory(clients, false), clients, store, false)
	metrics := jobs.RegisterJobMetrics(prometheus.NewPedanticRegistry())
	syncer := NewSyncer(Compare, FullSync, IncrementalSync, tracing.NewNoopTracerService(), 2, metrics, false, 0)
	worker := NewSyncWorker(clients, factory, repo.applyStatusPatch, syncer, metrics, tracing.NewNoopTracerService(), 2, 0)
	return &quotaPullHarness{
		t:      t,
		limit:  limit,
		repo:   repo,
		store:  store,
		worker: worker,
		reject: rejected,
	}
}

// commit adds a snapshot and runs one incremental pull, the same job a push
// webhook enqueues. Paths omitted from files are absent at that revision.
func (h *quotaPullHarness) commit(ref string, files map[string]string) {
	h.t.Helper()
	h.commits = append(h.commits, ref)
	h.repo.commit(ref, files)
	job := provisioning.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "pull-" + ref, Namespace: quotaTestNamespace},
		Spec: provisioning.JobSpec{
			Action: provisioning.JobActionPull,
			Pull:   &provisioning.SyncJobOptions{Incremental: true},
		},
	}
	progress := jobs.NewJobProgressRecorder(func(context.Context, provisioning.JobStatus) error { return nil }, nil, provisioning.JobActionPull)
	err := h.worker.Process(context.Background(), h.repo, job, progress)
	require.NoError(h.t, err, "pull %s live=%v status=%+v", ref, h.store.names(), h.repo.cfg.Status)
}

func (h *quotaPullHarness) names() []string {
	return h.store.names()
}

func TestMissingResourceDeleteDoesNotFreeRepositoryQuota(t *testing.T) {
	t.Run("dashboard delete of a never-created file does not make room", func(t *testing.T) {
		// Limit 1. The first commit parses but the apiserver rejects the create,
		// so the file is in git and nothing is live. The second commit fills the
		// quota. The third deletes the rejected file and adds a valid dashboard.
		h := newQuotaPullHarness(t, 1, []string{"phantom"})
		h.commit("ref-1", map[string]string{
			"phantom.json": dashboardFile("phantom"),
		})
		require.Empty(t, h.names(), "rejected create must not count as a live resource, got %v", h.names())
		require.Equal(t, "ref-1", h.repo.cfg.Status.Sync.LastRef, "rejected create must still advance the synced ref so a later delete is incremental")

		h.commit("ref-2", map[string]string{
			"phantom.json": dashboardFile("phantom"),
			"kept.json":    dashboardFile("kept"),
		})
		require.Equal(t, []string{"kept"}, h.names())
		require.Equal(t, "ref-2", h.repo.cfg.Status.Sync.LastRef)
		require.False(t, quotaConditionExceeded(h.repo.cfg), "at-limit must stay incremental; condition=%v", h.repo.cfg.Status.Conditions)

		h.commit("ref-3", map[string]string{
			"kept.json":  dashboardFile("kept"),
			"extra.json": dashboardFile("extra"),
		})
		require.Equal(t, []string{"kept"}, h.names(), "deleting a file that was never created must not free a quota slot, live=%v", h.names())
		require.LessOrEqual(t, int64(len(h.names())), h.limit)
	})

	t.Run("each missing delete frees a slot up to the whole quota", func(t *testing.T) {
		// Two rejected files, then two live resources at the limit, then both
		// rejected files are deleted and two new dashboards are added.
		h := newQuotaPullHarness(t, 2, []string{"phantom-a", "phantom-b"})
		h.commit("ref-1", map[string]string{
			"phantom-a.json": dashboardFile("phantom-a"),
			"phantom-b.json": dashboardFile("phantom-b"),
		})
		require.Empty(t, h.names())
		require.Equal(t, "ref-1", h.repo.cfg.Status.Sync.LastRef)

		h.commit("ref-2", map[string]string{
			"phantom-a.json": dashboardFile("phantom-a"),
			"phantom-b.json": dashboardFile("phantom-b"),
			"kept-a.json":    dashboardFile("kept-a"),
			"kept-b.json":    dashboardFile("kept-b"),
		})
		require.Equal(t, []string{"kept-a", "kept-b"}, h.names())
		require.False(t, quotaConditionExceeded(h.repo.cfg))

		h.commit("ref-3", map[string]string{
			"kept-a.json":  dashboardFile("kept-a"),
			"kept-b.json":  dashboardFile("kept-b"),
			"extra-a.json": dashboardFile("extra-a"),
			"extra-b.json": dashboardFile("extra-b"),
		})
		require.Equal(t, []string{"kept-a", "kept-b"}, h.names(), "live=%v", h.names())
		require.LessOrEqual(t, int64(len(h.names())), h.limit)
	})

	t.Run("playlist delete of a missing resource does not make room", func(t *testing.T) {
		h := newQuotaPullHarness(t, 1, []string{"phantom-playlist"})
		h.commit("ref-1", map[string]string{
			"phantom.json": playlistFile("phantom-playlist"),
		})
		require.Empty(t, h.names())
		require.Equal(t, "ref-1", h.repo.cfg.Status.Sync.LastRef)

		h.commit("ref-2", map[string]string{
			"phantom.json": playlistFile("phantom-playlist"),
			"kept.json":    playlistFile("kept-playlist"),
		})
		require.Equal(t, []string{"kept-playlist"}, h.names())

		h.commit("ref-3", map[string]string{
			"kept.json":  playlistFile("kept-playlist"),
			"extra.json": playlistFile("extra-playlist"),
		})
		require.Equal(t, []string{"kept-playlist"}, h.names(), "live=%v", h.names())
		require.LessOrEqual(t, int64(len(h.names())), h.limit)
	})

	t.Run("deleting a live resource still makes room for one create", func(t *testing.T) {
		h := newQuotaPullHarness(t, 1, nil)
		h.commit("ref-1", map[string]string{
			"kept.json": dashboardFile("kept"),
		})
		require.Equal(t, []string{"kept"}, h.names())

		h.commit("ref-2", map[string]string{
			"extra.json": dashboardFile("extra"),
		})
		require.Equal(t, []string{"extra"}, h.names(), "a delete that removes a live resource must free its slot, live=%v", h.names())
		require.LessOrEqual(t, int64(len(h.names())), h.limit)
	})
}

func quotaConditionExceeded(cfg *provisioning.Repository) bool {
	for _, condition := range cfg.Status.Conditions {
		if condition.Type == provisioning.ConditionTypeResourceQuota &&
			condition.Status == metav1.ConditionFalse &&
			condition.Reason == provisioning.ReasonQuotaExceeded {
			return true
		}
	}
	return false
}

func dashboardFile(name string) string {
	return resourceFile("dashboard.grafana.app", "Dashboard", name)
}

func playlistFile(name string) string {
	return resourceFile("playlist.grafana.app", "Playlist", name)
}

func resourceFile(group, kind, name string) string {
	return fmt.Sprintf(`{"apiVersion":"%s/v0alpha1","kind":"%s","metadata":{"name":"%s"},"spec":{"title":"%s"}}`, group, kind, name, name)
}

var (
	_ repository.ReaderWriter = (*quotaTestRepo)(nil)
	_ repository.Versioned    = (*quotaTestRepo)(nil)
)

type quotaTestRepo struct {
	mu   sync.Mutex
	cfg  *provisioning.Repository
	head string
	refs map[string]map[string][]byte
}

func newQuotaTestRepo(limit int64) *quotaTestRepo {
	return &quotaTestRepo{
		cfg: &provisioning.Repository{
			ObjectMeta: metav1.ObjectMeta{Name: "quota-repo", Namespace: quotaTestNamespace},
			Spec: provisioning.RepositorySpec{
				Title: "Quota repo",
				Sync:  provisioning.SyncOptions{Enabled: true},
			},
			Status: provisioning.RepositoryStatus{
				Sync: provisioning.SyncStatus{
					State:   provisioning.JobStateSuccess,
					JobID:   "previous",
					Started: 1,
					LastRef: "ref-0",
					Message: []string{"seed"},
				},
				Stats: []provisioning.ResourceCount{{
					Group:    resources.DashboardResource.Group,
					Resource: resources.DashboardResource.Resource,
					Count:    0,
				}},
				Quota: provisioning.QuotaStatus{MaxResourcesPerRepository: limit},
				Conditions: []metav1.Condition{{
					Type:    "Seed",
					Status:  metav1.ConditionTrue,
					Reason:  "Seed",
					Message: "seed",
				}},
			},
		},
		head: "ref-0",
		refs: map[string]map[string][]byte{
			"ref-0": {},
		},
	}
}

func (r *quotaTestRepo) commit(ref string, files map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap := make(map[string][]byte, len(files))
	for path, body := range files {
		snap[path] = []byte(body)
	}
	r.refs[ref] = snap
	r.head = ref
}

func (r *quotaTestRepo) Config() *provisioning.Repository { return r.cfg }

func (r *quotaTestRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{Success: true, Code: 200}, nil
}

func (r *quotaTestRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap, ok := r.refs[ref]
	if !ok {
		return nil, repository.ErrRefNotFound
	}
	data, ok := snap[path]
	if !ok {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: append([]byte(nil), data...)}, nil
}

func (r *quotaTestRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, fmt.Errorf("not used")
}

func (r *quotaTestRepo) Create(context.Context, string, string, []byte, string) error {
	return fmt.Errorf("not used")
}

func (r *quotaTestRepo) Update(context.Context, string, string, []byte, string) error {
	return fmt.Errorf("not used")
}

func (r *quotaTestRepo) Write(context.Context, string, string, []byte, string) error {
	return fmt.Errorf("not used")
}

func (r *quotaTestRepo) Delete(context.Context, string, string, string) error {
	return fmt.Errorf("not used")
}

func (r *quotaTestRepo) Move(context.Context, string, string, string, string) error {
	return fmt.Errorf("not used")
}

func (r *quotaTestRepo) History(context.Context, string, string) ([]provisioning.HistoryItem, error) {
	return nil, fmt.Errorf("not used")
}

func (r *quotaTestRepo) LatestRef(context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.head, nil
}

func (r *quotaTestRepo) ListRefs(context.Context) ([]provisioning.RefItem, error) {
	return nil, fmt.Errorf("not used")
}

// CompareFiles reports created, updated, and deleted paths between two snapshots.
// A path that disappears is a deletion and a path that appears is a creation,
// which is how the git repository maps those two file statuses.
func (r *quotaTestRepo) CompareFiles(_ context.Context, base, ref string) ([]repository.VersionedFileChange, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	before, ok := r.refs[base]
	if !ok {
		return nil, fmt.Errorf("unknown base ref %s", base)
	}
	after, ok := r.refs[ref]
	if !ok {
		return nil, fmt.Errorf("unknown ref %s", ref)
	}
	var changes []repository.VersionedFileChange
	for path, data := range after {
		old, exists := before[path]
		switch {
		case !exists:
			changes = append(changes, repository.VersionedFileChange{
				Action: repository.FileActionCreated,
				Path:   path,
				Ref:    ref,
			})
		case string(old) != string(data):
			changes = append(changes, repository.VersionedFileChange{
				Action:      repository.FileActionUpdated,
				Path:        path,
				Ref:         ref,
				PreviousRef: base,
			})
		}
	}
	for path := range before {
		if _, exists := after[path]; exists {
			continue
		}
		changes = append(changes, repository.VersionedFileChange{
			Action:       repository.FileActionDeleted,
			Path:         path,
			PreviousPath: path,
			Ref:          ref,
			PreviousRef:  base,
		})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

func (r *quotaTestRepo) applyStatusPatch(_ context.Context, cfg *provisioning.Repository, ops ...map[string]interface{}) error {
	for _, op := range ops {
		operation, _ := op["op"].(string)
		path, _ := op["path"].(string)
		if operation != "replace" && operation != "add" {
			return fmt.Errorf("unsupported patch op %s %s", operation, path)
		}
		switch {
		case path == "/status/sync":
			raw, err := json.Marshal(op["value"])
			if err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &cfg.Status.Sync); err != nil {
				return err
			}
		case path == "/status/sync/state":
			cfg.Status.Sync.State = provisioning.JobState(fmt.Sprint(op["value"]))
		case path == "/status/sync/job":
			cfg.Status.Sync.JobID = fmt.Sprint(op["value"])
		case path == "/status/sync/started":
			cfg.Status.Sync.Started = patchInt64(op["value"])
		case path == "/status/stats":
			raw, err := json.Marshal(op["value"])
			if err != nil {
				return err
			}
			var stats []provisioning.ResourceCount
			if err := json.Unmarshal(raw, &stats); err != nil {
				return err
			}
			cfg.Status.Stats = stats
		case path == "/status/conditions":
			raw, err := json.Marshal(op["value"])
			if err != nil {
				return err
			}
			var conditions []metav1.Condition
			if err := json.Unmarshal(raw, &conditions); err != nil {
				return err
			}
			cfg.Status.Conditions = conditions
		case path == "/status/conditions/-":
			raw, err := json.Marshal(op["value"])
			if err != nil {
				return err
			}
			var condition metav1.Condition
			if err := json.Unmarshal(raw, &condition); err != nil {
				return err
			}
			cfg.Status.Conditions = append(cfg.Status.Conditions, condition)
		case strings.HasPrefix(path, "/status/conditions/"):
			var index int
			if _, err := fmt.Sscanf(path, "/status/conditions/%d", &index); err != nil {
				return fmt.Errorf("parse condition patch %s: %w", path, err)
			}
			raw, err := json.Marshal(op["value"])
			if err != nil {
				return err
			}
			var condition metav1.Condition
			if err := json.Unmarshal(raw, &condition); err != nil {
				return err
			}
			if index < 0 || index >= len(cfg.Status.Conditions) {
				return fmt.Errorf("condition index %d out of range", index)
			}
			cfg.Status.Conditions[index] = condition
		default:
			return fmt.Errorf("unhandled status patch %s %s", operation, path)
		}
	}
	return nil
}

func patchInt64(value any) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case json.Number:
		parsed, _ := typed.Int64()
		return parsed
	default:
		return 0
	}
}

type quotaObjectStore struct {
	mu      sync.Mutex
	objects map[string]*unstructured.Unstructured
	reject  map[string]struct{}
}

func newQuotaObjectStore(reject map[string]struct{}) *quotaObjectStore {
	return &quotaObjectStore{
		objects: map[string]*unstructured.Unstructured{},
		reject:  reject,
	}
}

func (s *quotaObjectStore) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.objects))
	for _, obj := range s.objects {
		names = append(names, obj.GetName())
	}
	sort.Strings(names)
	return names
}

func (s *quotaObjectStore) client(gvr schema.GroupVersionResource) *quotaDynamicClient {
	return &quotaDynamicClient{store: s, gvr: gvr}
}

func (s *quotaObjectStore) List(context.Context, string, string) (*provisioning.ResourceList, error) {
	return &provisioning.ResourceList{}, nil
}

func (s *quotaObjectStore) Stats(context.Context, string, string) (*provisioning.ResourceStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[string]*provisioning.ResourceCount{}
	for _, obj := range s.objects {
		gvk := obj.GroupVersionKind()
		key := gvk.Group + "/" + strings.ToLower(gvk.Kind) + "s"
		count, ok := counts[key]
		if !ok {
			count = &provisioning.ResourceCount{Group: gvk.Group, Resource: strings.ToLower(gvk.Kind) + "s"}
			counts[key] = count
		}
		count.Count++
	}
	stats := make([]provisioning.ResourceCount, 0, len(counts))
	for _, count := range counts {
		stats = append(stats, *count)
	}
	if len(stats) == 0 {
		stats = []provisioning.ResourceCount{}
	}
	return &provisioning.ResourceStats{
		Managed: []provisioning.ManagerStats{{
			Identity: "quota-repo",
			Stats:    stats,
		}},
	}, nil
}

type quotaClientFactory struct {
	store *quotaObjectStore
}

func (f *quotaClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return &quotaResourceClients{store: f.store}, nil
}

type quotaResourceClients struct {
	store *quotaObjectStore
}

func (c *quotaResourceClients) ForKind(_ context.Context, gvk schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	gvr := schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: strings.ToLower(gvk.Kind) + "s"}
	if gvk.Group == resources.DashboardResource.Group && gvk.Kind == resources.DashboardKind.Kind && gvk.Version == resources.DashboardResource.Version {
		gvr = resources.DashboardResource
	}
	return c.store.client(gvr), gvr, nil
}

func (c *quotaResourceClients) ForResource(_ context.Context, gvr schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	gvk := schema.GroupVersionKind{Group: gvr.Group, Version: gvr.Version, Kind: gvr.Resource}
	return c.store.client(gvr), gvk, nil
}

func (c *quotaResourceClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return c.store.client(resources.FolderResource), resources.FolderKind, nil
}

func (c *quotaResourceClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return c.store.client(resources.UserResource), nil
}

func (c *quotaResourceClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

type quotaDynamicClient struct {
	store *quotaObjectStore
	gvr   schema.GroupVersionResource
}

func (c *quotaDynamicClient) key(name string) string {
	return c.gvr.Group + "/" + c.gvr.Resource + "/" + name
}

func (c *quotaDynamicClient) Create(_ context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	name := obj.GetName()
	if _, reject := c.store.reject[name]; reject {
		return nil, apierrors.NewBadRequest("resource rejected")
	}
	id := c.key(name)
	if _, exists := c.store.objects[id]; exists {
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{Group: c.gvr.Group, Resource: c.gvr.Resource}, name)
	}
	stored := obj.DeepCopy()
	c.store.objects[id] = stored
	return stored.DeepCopy(), nil
}

func (c *quotaDynamicClient) Update(_ context.Context, obj *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	name := obj.GetName()
	id := c.key(name)
	if _, exists := c.store.objects[id]; !exists {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: c.gvr.Group, Resource: c.gvr.Resource}, name)
	}
	stored := obj.DeepCopy()
	c.store.objects[id] = stored
	return stored.DeepCopy(), nil
}

func (c *quotaDynamicClient) UpdateStatus(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return c.Update(ctx, obj, opts)
}

func (c *quotaDynamicClient) Delete(_ context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	id := c.key(name)
	if _, exists := c.store.objects[id]; !exists {
		return apierrors.NewNotFound(schema.GroupResource{Group: c.gvr.Group, Resource: c.gvr.Resource}, name)
	}
	delete(c.store.objects, id)
	return nil
}

func (c *quotaDynamicClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("not used")
}

func (c *quotaDynamicClient) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	id := c.key(name)
	obj, exists := c.store.objects[id]
	if !exists {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: c.gvr.Group, Resource: c.gvr.Resource}, name)
	}
	return obj.DeepCopy(), nil
}

func (c *quotaDynamicClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}

func (c *quotaDynamicClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("not used")
}

func (c *quotaDynamicClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}

func (c *quotaDynamicClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}

func (c *quotaDynamicClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}
