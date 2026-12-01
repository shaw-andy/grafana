package folderimpl

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/folder"
)

func TestGetParentsReportsCycle(t *testing.T) {
	svc := folderServiceWithParents(t, map[string]string{
		"folder-a": "folder-b",
		"folder-b": "folder-a",
	})

	err := callWithin(t, time.Second, func() error {
		_, err := svc.GetParents(context.Background(), folder.GetParentsQuery{UID: "folder-a", OrgID: 1})
		return err
	})
	requireCycleErr(t, err)
}

func TestGetParentsOfAcyclicFolder(t *testing.T) {
	svc := folderServiceWithParents(t, map[string]string{
		"child": "root",
		"root":  "",
	})

	var parents []*folder.Folder
	err := callWithin(t, time.Second, func() error {
		var err error
		parents, err = svc.GetParents(context.Background(), folder.GetParentsQuery{UID: "child", OrgID: 1})
		return err
	})
	require.NoError(t, err)
	require.Len(t, parents, 1)
	require.Equal(t, "root", parents[0].UID)
}

func TestSupportBundleReportsFolderCycle(t *testing.T) {
	svc := &Service{}
	err := callWithin(t, time.Second, func() error {
		_, err := svc.supportItemFromFolders([]*folder.Folder{
			{UID: "folder-a", Title: "Folder A", ParentUID: "folder-b"},
			{UID: "folder-b", Title: "Folder B", ParentUID: "folder-a"},
		})
		return err
	})
	requireCycleErr(t, err)
}

func TestSupportBundleOfAcyclicFolders(t *testing.T) {
	svc := &Service{}
	err := callWithin(t, time.Second, func() error {
		item, err := svc.supportItemFromFolders([]*folder.Folder{
			{UID: "root", Title: "Root"},
			{UID: "child", Title: "Child", ParentUID: "root"},
		})
		if err != nil {
			return err
		}
		require.NotNil(t, item)
		return nil
	})
	require.NoError(t, err)
}

func folderServiceWithParents(t *testing.T, parents map[string]string) *Service {
	t.Helper()
	k8s := new(client.MockK8sHandler)
	for uid, parent := range parents {
		k8s.On("Get", mock.Anything, uid, int64(1), mock.Anything, mock.Anything).
			Return(unstructuredFolder(uid, parent), nil)
	}
	store := &FolderUnifiedStoreImpl{
		k8sclient: k8s,
		tracer:    noop.NewTracerProvider().Tracer("test"),
	}
	return &Service{
		tracer:       noop.NewTracerProvider().Tracer("test"),
		unifiedStore: store,
	}
}

func unstructuredFolder(uid, parent string) *unstructured.Unstructured {
	meta := map[string]interface{}{"name": uid}
	if parent != "" {
		meta["annotations"] = map[string]interface{}{utils.AnnoKeyFolder: parent}
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"metadata": meta,
		"spec":     map[string]interface{}{"title": uid},
	}}
}

func callWithin(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		errCh <- fn()
	}()
	select {
	case err := <-errCh:
		return err
	case <-time.After(d):
		t.Fatalf("call did not return within %s", d)
		return nil
	}
}

func requireCycleErr(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	if folder.ErrCircularReference.Is(err) || folder.ErrCyclicReference.Is(err) {
		return
	}
	msg := strings.ToLower(err.Error())
	require.Truef(t, strings.Contains(msg, "cycl") || strings.Contains(msg, "circular"), "error %q does not report a folder cycle", err)
}
