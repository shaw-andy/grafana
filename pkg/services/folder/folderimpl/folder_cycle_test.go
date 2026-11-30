package folderimpl

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/supportbundles"
	"github.com/grafana/grafana/pkg/services/user/usertest"
)

// cycleFolderStore serves a fixed folder list. The support-bundle collector
// loads folders through Store.GetFolders and then walks ParentUID in memory.
type cycleFolderStore struct {
	folder.Store
	folders []*folder.Folder
}

func (s cycleFolderStore) GetFolders(context.Context, folder.GetFoldersFromStoreQuery) ([]*folder.Folder, error) {
	return s.folders, nil
}

func folderServiceWithParents(folders []*folder.Folder, maxDepth int) *Service {
	return &Service{
		unifiedStore:         cycleFolderStore{folders: folders},
		log:                  slog.Default(),
		tracer:               noop.NewTracerProvider().Tracer("test"),
		maxNestedFolderDepth: maxDepth,
	}
}

func chain(n int) []*folder.Folder {
	folders := make([]*folder.Folder, n)
	for i := 0; i < n; i++ {
		parent := ""
		if i > 0 {
			parent = fmt.Sprintf("f%d", i-1)
		}
		folders[i] = &folder.Folder{UID: fmt.Sprintf("f%d", i), Title: fmt.Sprintf("f%d", i), ParentUID: parent}
	}
	return folders
}

// requireFolderStatsFinish waits for the parent walk and rejects a result
// whose recorded depth is past the configured nested-folder maximum.
func requireFolderStatsFinish(t *testing.T, svc *Service, folders []*folder.Folder) {
	t.Helper()

	const wait = 250 * time.Millisecond
	done := make(chan struct{})
	var (
		item *supportbundles.SupportItem
		err  error
	)
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	go func() {
		item, err = svc.supportItemFromFolders(folders)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatalf("parent walk did not finish within %s (allocated %d bytes)", wait, allocDelta(before))
	}
	if err != nil {
		return
	}
	require.NotNil(t, item)
	var stats struct {
		Depths map[int]int `json:"depths"`
	}
	require.NoError(t, json.Unmarshal(item.FileBytes, &stats))
	// Validation counts the folder itself, so a tree at the configured maximum
	// has a stats depth of maxNestedFolderDepth+1. Anything deeper was not stopped.
	limit := svc.maxNestedFolderDepth + 1
	for depth := range stats.Depths {
		require.LessOrEqualf(t, depth, limit, "recorded folder depth")
	}
}

func allocDelta(before runtime.MemStats) uint64 {
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

func TestSupportItemFromFoldersStopsOnParentCycle(t *testing.T) {
	folders := []*folder.Folder{
		{UID: "a", Title: "A", ParentUID: "b"},
		{UID: "b", Title: "B", ParentUID: "a"},
	}
	svc := folderServiceWithParents(folders, 2)
	requireFolderStatsFinish(t, svc, folders)
}

func TestSupportItemFromFoldersCapsDepthAtConfiguredMaximum(t *testing.T) {
	const maxDepth = 2
	// Six folders is deeper than maxDepth+1. The configured value is below the
	// package default so a cap that ignores Service.maxNestedFolderDepth does
	// not satisfy the test.
	folders := chain(maxDepth + 4)
	svc := folderServiceWithParents(folders, maxDepth)
	requireFolderStatsFinish(t, svc, folders)
}

func TestFolderStatsCollectorStopsWhenBundleContextCancelled(t *testing.T) {
	folders := []*folder.Folder{
		{UID: "a", Title: "A", ParentUID: "b"},
		{UID: "b", Title: "B", ParentUID: "a"},
	}
	svc := folderServiceWithParents(folders, 2)
	collector := svc.supportBundleCollector()
	require.Equal(t, "folder-stats", collector.UID)
	require.True(t, collector.Default, "folder statistics collector is offered as a default bundle collector")
	require.False(t, collector.IncludedByDefault)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	const wait = 250 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = collector.Fn(ctx)
	}()
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatal("folder statistics collector kept walking after the bundle context was cancelled")
	}
}

func TestGetParentsStopsOnParentCycle(t *testing.T) {
	const orgID = int64(1)
	mockCli := new(client.MockK8sHandler)
	mockCli.On("Get", mock.Anything, "a", orgID, mock.Anything, mock.Anything).
		Return(folderObject("a", "b"), nil)
	mockCli.On("Get", mock.Anything, "b", orgID, mock.Anything, mock.Anything).
		Return(folderObject("b", "a"), nil)

	store := &FolderUnifiedStoreImpl{
		k8sclient:   mockCli,
		userService: usertest.NewUserServiceFake(),
		tracer:      noop.NewTracerProvider().Tracer("test"),
		maxDepth:    2,
	}

	const wait = 250 * time.Millisecond
	done := make(chan struct{})
	var (
		parents []*folder.Folder
		err     error
	)
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	go func() {
		parents, err = store.GetParents(context.Background(), folder.GetParentsQuery{UID: "a", OrgID: orgID})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatalf("GetParents did not finish on a parent cycle within %s (allocated %d bytes)", wait, allocDelta(before))
	}
	if err != nil {
		return
	}
	require.LessOrEqual(t, len(parents), store.maxDepth+1)
}

func TestGetParentsCapsDepthAtConfiguredMaximum(t *testing.T) {
	const (
		orgID    = int64(1)
		maxDepth = 2
	)
	// f0 <- ... <- f5. Parents of f5 are five folders, past maxDepth+1.
	names := []string{"f0", "f1", "f2", "f3", "f4", "f5"}
	parentsOf := map[string]string{"f0": "", "f1": "f0", "f2": "f1", "f3": "f2", "f4": "f3", "f5": "f4"}
	mockCli := new(client.MockK8sHandler)
	for _, name := range names {
		mockCli.On("Get", mock.Anything, name, orgID, mock.Anything, mock.Anything).
			Return(folderObject(name, parentsOf[name]), nil)
	}
	store := &FolderUnifiedStoreImpl{
		k8sclient:   mockCli,
		userService: usertest.NewUserServiceFake(),
		tracer:      noop.NewTracerProvider().Tracer("test"),
		maxDepth:    maxDepth,
	}

	parents, err := store.GetParents(context.Background(), folder.GetParentsQuery{UID: "f5", OrgID: orgID})
	if err != nil {
		return
	}
	require.LessOrEqual(t, len(parents), maxDepth+1)
}

func folderObject(name, parent string) *unstructured.Unstructured {
	meta := map[string]interface{}{"name": name}
	if parent != "" {
		meta["annotations"] = map[string]interface{}{utils.AnnoKeyFolder: parent}
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": meta,
		"spec":     map[string]interface{}{"title": name},
	}}
}
