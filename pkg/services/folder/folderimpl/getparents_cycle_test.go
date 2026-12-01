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

var errTooManyParentReads = errors.New("parent walk did not stop")

// GetParents is the ancestor walk used when the library-panel tree cache is
// off (get by name) and by the folder UID scope resolver. A stored parent
// cycle must not keep the walk running.
func TestGetParentsTerminatesOnParentCycle(t *testing.T) {
	const orgID int64 = 1
	store := FolderUnifiedStoreImpl{
		k8sclient:   &cycleFolderClient{},
		userService: usertest.NewUserServiceFake(),
		tracer:      noop.NewTracerProvider().Tracer("TestGetParentsTerminatesOnParentCycle"),
	}

	parents, err := store.GetParents(context.Background(), folder.GetParentsQuery{
		UID:   "folder-a",
		OrgID: orgID,
	})
	require.NotErrorIs(t, err, errTooManyParentReads)
	require.NoError(t, err)
	require.LessOrEqual(t, len(parents), 2)
	seen := make(map[string]struct{}, len(parents))
	for _, parent := range parents {
		if _, ok := seen[parent.UID]; ok {
			t.Fatalf("parent %q repeated: %+v", parent.UID, parents)
		}
		seen[parent.UID] = struct{}{}
	}
}

// cycleFolderClient returns two folders that name each other as parent.
// After a handful of reads it returns an error so a walk with no visited-set
// exits instead of leaking a goroutine. The test rejects that error.
type cycleFolderClient struct {
	reads atomic.Int32
}

func (c *cycleFolderClient) Get(_ context.Context, name string, _ int64, _ v1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if c.reads.Add(1) > 4 {
		return nil, errTooManyParentReads
	}
	switch name {
	case "folder-a":
		return folderWithParent("folder-a", "folder-b"), nil
	case "folder-b":
		return folderWithParent("folder-b", "folder-a"), nil
	default:
		return nil, errors.New("unexpected folder " + name)
	}
}

func (c *cycleFolderClient) GetNamespace(int64) string { return "" }
func (c *cycleFolderClient) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}
func (c *cycleFolderClient) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}
func (c *cycleFolderClient) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}
func (c *cycleFolderClient) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errors.New("unused")
}
func (c *cycleFolderClient) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errors.New("unused")
}
func (c *cycleFolderClient) List(context.Context, int64, v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("unused")
}
func (c *cycleFolderClient) Search(context.Context, int64, *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return nil, errors.New("unused")
}
func (c *cycleFolderClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errors.New("unused")
}
func (c *cycleFolderClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, errors.New("unused")
}

func folderWithParent(name, parent string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": map[string]interface{}{
			"name": name,
			"annotations": map[string]interface{}{
				utils.AnnoKeyFolder: parent,
			},
		},
	}}
}

var _ client.K8sHandler = (*cycleFolderClient)(nil)
