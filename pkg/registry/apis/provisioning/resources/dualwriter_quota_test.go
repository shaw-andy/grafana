package resources

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
)

func (stubAuthorizer) AuthorizeCreateFolder(context.Context, string) error { return nil }

var errQuotaRefused = errors.New("quota refused")

// recordingQuotaCheck refuses every write and records how many resources each
// write said it would add.
type recordingQuotaCheck struct {
	added []int64
}

func (r *recordingQuotaCheck) check(_ context.Context, added int64) error {
	r.added = append(r.added, added)
	return errQuotaRefused
}

func TestDualReadWriter_QuotaCheckRunsBeforeRepositoryWrites(t *testing.T) {
	const repoName = "repo"
	dashboardGVR := schema.GroupVersionResource{Group: "dashboard.grafana.app", Version: "v1", Resource: "dashboards"}
	notFound := func(resource, name string) error {
		return apierrors.NewNotFound(schema.GroupResource{Resource: resource}, name)
	}

	newParsed := func(t *testing.T, path string, client *MockDynamicResourceInterface) *ParsedResource {
		t.Helper()
		obj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "dashboard.grafana.app/v1",
			"kind":       "Dashboard",
			"metadata":   map[string]any{"name": "dash", "namespace": "default"},
			"spec":       map[string]any{"title": "Dash"},
		}}
		meta, err := utils.MetaAccessor(obj)
		require.NoError(t, err)
		return &ParsedResource{
			Info:         &repository.FileInfo{Path: path},
			Obj:          obj,
			Meta:         meta,
			GVK:          schema.GroupVersionKind{Group: "dashboard.grafana.app", Version: "v1", Kind: "Dashboard"},
			GVR:          dashboardGVR,
			Client:       client,
			FolderScoped: true,
			Repo:         provisioning.ResourceRepositoryInfo{Name: repoName, Namespace: "default"},
		}
	}

	// The repository mock has no Create/Update/Move expectations: any write to it fails the test.
	setup := func(t *testing.T, parsed *ParsedResource, folders *MockDynamicResourceInterface) (*DualReadWriter, *recordingQuotaCheck) {
		t.Helper()
		rw := repository.NewMockReaderWriter(t)
		rw.On("Config").Return(newSyncEnabledConfig(repoName))
		parser := NewMockParser(t)
		if parsed != nil {
			parser.On("Parse", mock.Anything, mock.Anything).Return(parsed, nil)
		}
		fm := NewFolderManager(rw, folders, NewEmptyFolderTree(), FolderKind)
		quota := &recordingQuotaCheck{}
		return NewDualReadWriter(rw, parser, fm, stubAuthorizer{}, false, WithQuotaCheck(quota.check)), quota
	}

	t.Run("new dashboard in a new folder counts both", func(t *testing.T) {
		resourceClient := &MockDynamicResourceInterface{}
		resourceClient.On("Get", mock.Anything, "dash", metav1.GetOptions{}, []string(nil)).Return(nil, notFound("dashboards", "dash"))
		folders := &MockDynamicResourceInterface{}
		newFolder := ParseFolder("new-folder/", repoName)
		folders.On("Get", mock.Anything, newFolder.ID, metav1.GetOptions{}, []string(nil)).Return(nil, notFound("folders", newFolder.ID))

		dw, quota := setup(t, newParsed(t, "new-folder/dash.json", resourceClient), folders)
		_, err := dw.CreateResource(context.Background(), DualWriteOptions{Path: "new-folder/dash.json", Message: "msg", SkipDryRun: true})
		require.ErrorIs(t, err, errQuotaRefused)
		require.Equal(t, []int64{2}, quota.added)
	})

	t.Run("update of an existing dashboard in an existing folder adds nothing", func(t *testing.T) {
		resourceClient := &MockDynamicResourceInterface{}
		resourceClient.On("Get", mock.Anything, "dash", metav1.GetOptions{}, []string(nil)).Return(&unstructured.Unstructured{}, nil)
		folders := &MockDynamicResourceInterface{}
		existing := ParseFolder("team/", repoName)
		folders.On("Get", mock.Anything, existing.ID, metav1.GetOptions{}, []string(nil)).Return(&unstructured.Unstructured{}, nil)

		dw, quota := setup(t, newParsed(t, "team/dash.json", resourceClient), folders)
		_, err := dw.UpdateResource(context.Background(), DualWriteOptions{Path: "team/dash.json", Message: "msg", SkipDryRun: true})
		require.ErrorIs(t, err, errQuotaRefused)
		require.Equal(t, []int64{0}, quota.added)
	})

	t.Run("update whose object does not exist yet counts it", func(t *testing.T) {
		resourceClient := &MockDynamicResourceInterface{}
		resourceClient.On("Get", mock.Anything, "dash", metav1.GetOptions{}, []string(nil)).Return(nil, notFound("dashboards", "dash"))

		dw, quota := setup(t, newParsed(t, "dash.json", resourceClient), nil)
		_, err := dw.UpdateResource(context.Background(), DualWriteOptions{Path: "dash.json", Message: "msg", SkipDryRun: true})
		require.ErrorIs(t, err, errQuotaRefused)
		require.Equal(t, []int64{1}, quota.added)
	})

	t.Run("write to another branch adds nothing to Grafana", func(t *testing.T) {
		dw, quota := setup(t, newParsed(t, "new-folder/dash.json", &MockDynamicResourceInterface{}), nil)
		_, err := dw.CreateResource(context.Background(), DualWriteOptions{Path: "new-folder/dash.json", Ref: "feature", Message: "msg", SkipDryRun: true})
		require.ErrorIs(t, err, errQuotaRefused)
		require.Equal(t, []int64{0}, quota.added)
	})

	t.Run("folder create counts only the missing segments", func(t *testing.T) {
		folders := &MockDynamicResourceInterface{}
		parent := ParseFolder("parent", repoName)
		child := ParseFolder("parent/child", repoName)
		folders.On("Get", mock.Anything, parent.ID, metav1.GetOptions{}, []string(nil)).Return(&unstructured.Unstructured{}, nil)
		folders.On("Get", mock.Anything, child.ID, metav1.GetOptions{}, []string(nil)).Return(nil, notFound("folders", child.ID))

		dw, quota := setup(t, nil, folders)
		_, err := dw.CreateFolder(context.Background(), DualWriteOptions{Path: "parent/child/", Message: "msg"})
		require.ErrorIs(t, err, errQuotaRefused)
		require.Equal(t, []int64{1}, quota.added)
	})
}
