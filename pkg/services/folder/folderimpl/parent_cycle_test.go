package folderimpl

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// errParentLookupCap is returned by the test double once a walk has read more
// folders than a cycle check needs. It is not a cycle error: a walk that only
// stops because of this cap is still unbounded.
var errParentLookupCap = errors.New("parent lookup exceeded the cycle bound")

// cycleHandler serves a fixed parent map. A UID whose parent is itself, or that
// eventually points back at a UID already returned, is the stored cycle left by
// overlapping folder moves.
type cycleHandler struct {
	parents map[string]string
	titles  map[string]string
	gets    atomic.Int32
	limit   int
}

func (h *cycleHandler) Get(_ context.Context, name string, _ int64, _ v1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if int(h.gets.Add(1)) > h.limit {
		return nil, errParentLookupCap
	}
	parent, ok := h.parents[name]
	if !ok {
		return nil, errors.New("folder not in test map")
	}
	annotations := map[string]any{}
	if parent != "" {
		annotations[utils.AnnoKeyFolder] = parent
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{
			"name":        name,
			"annotations": annotations,
		},
		"spec": map[string]any{"title": h.titles[name]},
	}}, nil
}

func (h *cycleHandler) GetNamespace(int64) string { return "default" }
func (h *cycleHandler) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}
func (h *cycleHandler) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}
func (h *cycleHandler) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}
func (h *cycleHandler) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errors.New("unused")
}
func (h *cycleHandler) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errors.New("unused")
}
func (h *cycleHandler) List(context.Context, int64, v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("unused")
}
func (h *cycleHandler) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, errors.New("unused")
}
func (h *cycleHandler) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errors.New("unused")
}
func (h *cycleHandler) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, errors.New("unused")
}

var _ client.K8sHandler = (*cycleHandler)(nil)

func newCycleStore(parents map[string]string, limit int) (*FolderUnifiedStoreImpl, *cycleHandler) {
	titles := make(map[string]string, len(parents))
	for uid := range parents {
		titles[uid] = uid
	}
	handler := &cycleHandler{parents: parents, titles: titles, limit: limit}
	store := &FolderUnifiedStoreImpl{
		k8sclient:   handler,
		userService: usertest.NewUserServiceFake(),
		tracer:      noop.NewTracerProvider().Tracer("parent-cycle"),
	}
	return store, handler
}

func requireCycleError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.Falsef(t, errors.Is(err, errParentLookupCap), "parent walk kept reading until the test cap: %v", err)
	require.Truef(t,
		errors.Is(err, folder.ErrCircularReference) || errors.Is(err, folder.ErrCyclicReference),
		"expected a circular-reference error, got %v", err)
}

func TestGetParentsStopsOnStoredCycle(t *testing.T) {
	// A correct walk reads each folder once, notices the repeat, and returns.
	// Two-folder cycle: A, B, then A again. Three reads is enough; eight leaves
	// room for one extra lookup and still rejects an unbounded loop.
	const limit = 8

	tests := []struct {
		name    string
		parents map[string]string
		start   string
	}{
		{
			name:    "two folders parent each other",
			parents: map[string]string{"a": "b", "b": "a"},
			start:   "a",
		},
		{
			name:    "folder parents itself",
			parents: map[string]string{"a": "a"},
			start:   "a",
		},
		{
			name:    "three folder cycle",
			parents: map[string]string{"a": "b", "b": "c", "c": "a"},
			start:   "b",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, handler := newCycleStore(tt.parents, limit)
			svc := &Service{unifiedStore: store, tracer: store.tracer}
			check := func(err error) {
				t.Helper()
				requireCycleError(t, err)
				require.LessOrEqual(t, int(handler.gets.Load()), limit)
				handler.gets.Store(0)
			}

			_, err := store.GetParents(context.Background(), folder.GetParentsQuery{UID: tt.start, OrgID: 1})
			check(err)

			_, err = svc.GetParents(context.Background(), folder.GetParentsQuery{UID: tt.start, OrgID: 1})
			check(err)

			_, err = svc.getFolderAndParentUIDScopes(context.Background(), tt.start, 1)
			check(err)

			_, err = svc.setFullpath(context.Background(), &folder.Folder{UID: tt.start, OrgID: 1, ParentUID: tt.parents[tt.start]}, false)
			check(err)

			_, err = folder.GetInheritedScopes(context.Background(), 1, tt.start, parentsOnly{store: store})
			check(err)
		})
	}
}

// parentsOnly is the folder.Service surface GetInheritedScopes actually calls.
type parentsOnly struct {
	folder.Service
	store *FolderUnifiedStoreImpl
}

func (p parentsOnly) GetParents(ctx context.Context, q folder.GetParentsQuery) ([]*folder.Folder, error) {
	return p.store.GetParents(ctx, q)
}
