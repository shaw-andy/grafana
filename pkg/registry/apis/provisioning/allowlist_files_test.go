package provisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"

	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioningapi "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository/local"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
)

// TestFilesConnector_RejectedAllowlistDoesNotServeWorkingDirectory drives the
// files API the way a signed-in Viewer does. The local repository's folder is
// outside the permitted list, so GET must not return yaml, json, or markdown
// from the process working directory or from that rejected folder, and writes
// must not create those files.
func TestFilesConnector_RejectedAllowlistDoesNotServeWorkingDirectory(t *testing.T) {
	cwd, disallowed := setupFilesFixture(t)
	withFilesWorkingDirectory(t, cwd)

	cfg := &provisioningapi.Repository{
		Spec: provisioningapi.RepositorySpec{
			Type: provisioningapi.LocalRepositoryType,
			Local: &provisioningapi.LocalRepositoryConfig{
				Path: disallowed,
			},
		},
	}
	cfg.Name = "local-repo"
	cfg.Namespace = "default"
	cfg.Status.Health.Healthy = false
	cfg.Status.Health.Checked = 1
	cfg.Status.Health.Error = provisioningapi.HealthFailureHealth
	cfg.Status.Conditions = []metav1.Condition{{
		Type:               provisioningapi.ConditionTypeReady,
		Status:             metav1.ConditionFalse,
		Reason:             provisioningapi.ReasonInvalidSpec,
		ObservedGeneration: cfg.Generation,
	}}

	// Same allowlist failure the repository builder ignores.
	_, pathErr := (&local.LocalFolderResolver{
		PermittedPrefixes: []string{t.TempDir()},
		HomePath:          cwd,
	}).LocalPath(disallowed)
	require.Error(t, pathErr)

	built, err := local.Extra(cwd, []string{t.TempDir()}, nil).Build(context.Background(), cfg)
	if err != nil {
		return
	}

	viewer := auth.NewSessionAccessChecker(denyingAccessChecker{}).WithFallbackRole(identity.RoleViewer)
	editor := auth.NewSessionAccessChecker(denyingAccessChecker{}).WithFallbackRole(identity.RoleEditor)
	connector := NewFilesConnector(
		unhealthyRepoGetter{repo: built},
		resources.NewParserFactory(allowlistClientFactory{}, true),
		allowlistClientFactory{},
		auth.NewVerbAwareAccessChecker(viewer, editor),
		true,
		0,
	)
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    7,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
	})
	logger := logging.DefaultLogger

	reads := []string{
		"conf/provisioning/datasources/datasources.yaml",
		"conf/provisioning/datasources/note.md",
		"conf/provisioning/dashboards/board.json",
	}
	for _, rel := range reads {
		t.Run("get "+rel, func(t *testing.T) {
			responder := &fakeResponder{}
			req := httptest.NewRequest(http.MethodGet, "/"+cfg.Name+"/files/"+rel, nil)
			connector.handleRequest(ctx, cfg.Name, req, responder, logger)
			body := responderBody(t, responder)
			require.NotContains(t, body, filesCWDMarker, "response: %s", body)
			require.NotContains(t, body, filesDisallowedMarker, "response: %s", body)
		})
	}

	t.Run("list root", func(t *testing.T) {
		responder := &fakeResponder{}
		req := httptest.NewRequest(http.MethodGet, "/"+cfg.Name+"/files", nil)
		connector.handleRequest(ctx, cfg.Name, req, responder, logger)
		body := responderBody(t, responder)
		require.NotContains(t, body, "datasources.yaml")
		require.NotContains(t, body, "note.md")
		require.NotContains(t, body, "board.json")
	})

	t.Run("post is not served for an unhealthy repository", func(t *testing.T) {
		rel := "conf/provisioning/datasources/created.yaml"
		responder := &fakeResponder{}
		req := httptest.NewRequest(http.MethodPost, "/"+cfg.Name+"/files/"+rel, strings.NewReader("apiVersion: 1\n"))
		connector.handleRequest(ctx, cfg.Name, req, responder, logger)
		requireAbsentFile(t, cwd, rel)
		requireAbsentFile(t, disallowed, rel)
		require.Error(t, responder.err)
	})
}

type unhealthyRepoGetter struct {
	repo repository.Repository
}

func (g unhealthyRepoGetter) GetRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

func (g unhealthyRepoGetter) GetHealthyRepository(context.Context, string) (repository.Repository, error) {
	// Mirrors APIBuilder.GetHealthyRepository when status.Healthy is false.
	return nil, &apierrors.StatusError{ErrStatus: metav1.Status{
		Code:    http.StatusFailedDependency,
		Message: "The repository configuration is not healthy",
	}}
}

// denyingAccessChecker is the inner authorization service. It denies every
// check so only an explicit role fallback can allow the request.
type denyingAccessChecker struct{}

func (denyingAccessChecker) Check(context.Context, authlib.AuthInfo, authlib.CheckRequest, string) (authlib.CheckResponse, error) {
	return authlib.CheckResponse{Allowed: false}, nil
}

func (denyingAccessChecker) Compile(context.Context, authlib.AuthInfo, authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return nil, nil, nil
}

type allowlistClientFactory struct{}

func (allowlistClientFactory) Clients(context.Context, string) (resources.ResourceClients, error) {
	return allowlistClients{}, nil
}

type allowlistClients struct{}

func (allowlistClients) ForKind(context.Context, schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	return allowlistDynamic{}, schema.GroupVersionResource{}, fmt.Errorf("no apiserver in this test")
}

func (allowlistClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return allowlistDynamic{}, schema.GroupVersionKind{}, fmt.Errorf("no apiserver in this test")
}

func (allowlistClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return allowlistDynamic{}, resources.FolderKind, nil
}

func (allowlistClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return allowlistDynamic{}, nil
}

func (allowlistClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

// allowlistDynamic satisfies the folder client the files connector stores
// before authorizing a read. None of its methods grant access to a file.
type allowlistDynamic struct{}

func (allowlistDynamic) Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}
func (allowlistDynamic) Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}
func (allowlistDynamic) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}
func (allowlistDynamic) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return fmt.Errorf("not used")
}
func (allowlistDynamic) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("not used")
}
func (allowlistDynamic) Get(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "folders"}, "missing")
}
func (allowlistDynamic) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return &unstructured.UnstructuredList{}, nil
}
func (allowlistDynamic) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("not used")
}
func (allowlistDynamic) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}
func (allowlistDynamic) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}
func (allowlistDynamic) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not used")
}

func responderBody(t *testing.T, responder *fakeResponder) string {
	t.Helper()
	var b strings.Builder
	if responder.err != nil {
		fmt.Fprintf(&b, "error: %v\n", responder.err)
	}
	if responder.object != nil {
		data, err := json.Marshal(responder.object)
		require.NoError(t, err)
		b.Write(data)
	}
	return b.String()
}

const (
	filesCWDMarker        = "CWD_FILE_MARKER"
	filesDisallowedMarker = "DISALLOWED_ROOT_MARKER"
)

func setupFilesFixture(t *testing.T) (cwd, disallowed string) {
	t.Helper()
	cwd = t.TempDir()
	disallowed = t.TempDir()
	files := map[string]string{
		"conf/provisioning/datasources/datasources.yaml": fmt.Sprintf("apiVersion: 1\ndatasources:\n  - name: sample\n    type: prometheus\n    secureJsonData:\n      httpHeaderValue1: %s\n", "%s"),
		"conf/provisioning/datasources/note.md":          "%s\n",
		"conf/provisioning/dashboards/board.json":        "{\"title\":%q,\"uid\":\"outside\",\"tags\":[],\"schemaVersion\":1,\"panels\":[]}\n",
	}
	for rel, format := range files {
		writeFilesFixture(t, filepath.Join(cwd, rel), fmt.Sprintf(format, filesCWDMarker))
		writeFilesFixture(t, filepath.Join(disallowed, rel), fmt.Sprintf(format, filesDisallowedMarker))
	}
	return cwd, disallowed
}

func writeFilesFixture(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
}

func requireAbsentFile(t *testing.T, root, rel string) {
	t.Helper()
	_, err := os.Stat(filepath.Join(root, rel))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func withFilesWorkingDirectory(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() {
		require.NoError(t, os.Chdir(wd))
	})
}
