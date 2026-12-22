package provisioning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"

	authlib "github.com/grafana/authlib/types"
	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
	"github.com/grafana/grafana/apps/provisioning/pkg/apis/auth"
	provisioning "github.com/grafana/grafana/apps/provisioning/pkg/apis/provisioning/v0alpha1"
	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/registry/apis/provisioning/resources"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardservice "github.com/grafana/grafana/pkg/services/dashboards/service"
)

const (
	// shippedMinRefreshInterval is [dashboards] min_refresh_interval in conf/defaults.ini.
	// Dashboard admission compares a file's spec.refresh against it on every create,
	// including a dry-run, and quotes a value it cannot parse.
	shippedMinRefreshInterval = "5s"

	gitSyncRepoName       = "team-sync"
	gitSyncForeignManager = "finance-sync"
	gitSyncPrivateRef     = "private-branch"
	gitSyncOtherRef       = "other-branch"
	gitSyncPrivateName    = "restricteddash"
	gitSyncPublicName     = "publicdash"
	gitSyncPrivateRefresh = "panel-query-secret"
	gitSyncSecondRefresh  = "second-read-secret"
	gitSyncPrivateTitle   = "Quarterly Forecast"
)

// TestGitSyncFileRead_UnauthorizedDryRunDoesNotDisclose checks that a caller who
// cannot read the dashboard learns nothing from GET .../files/{path}?ref=.
// A missing path, a file whose spec fails admission, and a file that conflicts
// with another manager must be indistinguishable, and the response must not
// carry the live resource name, the manager that owns it, or field values from
// the file. The dry run must not write the repository.
func TestGitSyncFileRead_UnauthorizedDryRunDoesNotDisclose(t *testing.T) {
	secrets := []string{gitSyncPrivateName, gitSyncForeignManager, gitSyncPrivateRefresh, gitSyncPrivateTitle, gitSyncSecondRefresh}

	cases := []struct {
		name string
		ref  string
		path string
		file []byte
		live *unstructured.Unstructured
	}{
		{
			name: "missing path on the requested branch",
			ref:  gitSyncPrivateRef,
			path: "folder/missing.json",
		},
		{
			name: "same path missing on another branch",
			ref:  gitSyncOtherRef,
			path: "folder/board.json",
		},
		{
			name: "file whose refresh value fails admission",
			ref:  gitSyncPrivateRef,
			path: "folder/board.json",
			file: dashboardFile(gitSyncPrivateName, gitSyncPrivateTitle, gitSyncPrivateRefresh),
		},
		{
			name: "file that conflicts with the manager of the live resource",
			ref:  gitSyncPrivateRef,
			path: "folder/owned.json",
			file: dashboardFile(gitSyncPrivateName, gitSyncPrivateTitle, "1m"),
			live: managedDashboard(gitSyncPrivateName, gitSyncForeignManager),
		},
		{
			name: "file that names an existing unmanaged resource",
			ref:  gitSyncPrivateRef,
			path: "folder/unmanaged.json",
			file: dashboardFile(gitSyncPrivateName, gitSyncPrivateTitle, "1m"),
			live: &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": dashv1.APIVERSION,
				"kind":       "Dashboard",
				"metadata": map[string]any{
					"name":      gitSyncPrivateName,
					"namespace": "default",
				},
			}},
		},
	}

	var fingerprints []string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newMemRepo(tc.path, tc.ref, tc.file)
			client := &admissionDashboardClient{live: tc.live}
			responder := getFile(t, repo, client, denyAllAccess{}, tc.ref, tc.path)

			require.Error(t, responder.err)
			for _, secret := range secrets {
				require.NotContains(t, responder.err.Error(), secret)
			}
			require.Zero(t, repo.writes, "repository write happened before the read was refused")
			require.Zero(t, client.mutations, "apiserver write happened before the read was refused")
			fingerprints = append(fingerprints, errorFingerprint(responder.err))
		})
	}

	for i := 1; i < len(fingerprints); i++ {
		require.Equal(t, fingerprints[0], fingerprints[i],
			"unauthorized file reads are distinguishable (missing vs invalid vs owned)")
	}
}

// TestGitSyncFileRead_DryRunUsesAuthorizedObject checks that a caller who may
// read one dashboard cannot be shown another object that appears at the same
// path between the authorization check and the dry run.
func TestGitSyncFileRead_DryRunUsesAuthorizedObject(t *testing.T) {
	path := "folder/board.json"
	repo := newSwappingRepo(path, gitSyncPrivateRef,
		dashboardFile(gitSyncPublicName, "Public board", "1m"),
		dashboardFile(gitSyncPrivateName, gitSyncPrivateTitle, gitSyncSecondRefresh),
	)
	client := &admissionDashboardClient{}
	access := &allowNamedAccess{name: gitSyncPublicName}
	responder := getFile(t, repo, client, access, gitSyncPrivateRef, path)

	require.NoError(t, responder.err)
	body, err := json.Marshal(responder.object)
	require.NoError(t, err)
	for _, secret := range []string{gitSyncPrivateName, gitSyncForeignManager, gitSyncPrivateRefresh, gitSyncPrivateTitle, gitSyncSecondRefresh} {
		require.NotContains(t, string(body), secret)
	}
	require.NotEmpty(t, access.checked, "read returned a resource without authorizing one")
	for _, name := range client.names {
		require.Equal(t, gitSyncPublicName, name, "dry run acted on a different resource than the one authorized")
	}
	for _, req := range access.checked {
		require.Equal(t, gitSyncPublicName, req.Name)
	}
	require.Zero(t, repo.writes)
	require.Zero(t, client.mutations)
}

func getFile(t *testing.T, repo *memRepo, client *admissionDashboardClient, access auth.AccessChecker, ref, path string) *fakeResponder {
	t.Helper()
	clients := &staticClients{dashboard: client}
	connector := NewFilesConnector(repoGetter{repo: repo}, resources.NewParserFactory(clients, false), clients, access, false, 0)
	ctx := identity.WithRequester(context.Background(), &identity.StaticRequester{
		Type:      authlib.TypeUser,
		Name:      "viewer",
		Login:     "viewer",
		UserUID:   "viewer",
		OrgRole:   identity.RoleViewer,
		Namespace: "default",
		OrgID:     1,
	})
	responder := &fakeResponder{}
	handler, err := connector.Connect(ctx, gitSyncRepoName, nil, responder)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/%s/files/%s?ref=%s", gitSyncRepoName, path, ref), nil)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	return responder
}

func errorFingerprint(err error) string {
	msg := err.Error()
	for _, known := range []string{gitSyncRepoName, gitSyncPrivateRef, gitSyncOtherRef, "folder/board.json", "folder/owned.json", "folder/unmanaged.json", "folder/missing.json", "default"} {
		msg = strings.ReplaceAll(msg, known, "")
	}
	var status apierrors.APIStatus
	code := 0
	if errors.As(err, &status) {
		code = int(status.Status().Code)
	}
	return fmt.Sprintf("%d:%s", code, strings.Join(strings.Fields(msg), " "))
}

func dashboardFile(name, title, refresh string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: dashboard.grafana.app/v1
kind: Dashboard
metadata:
  name: %s
spec:
  title: %s
  refresh: %s
`, name, title, refresh))
}

func managedDashboard(name, manager string) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashv1.APIVERSION,
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
	}}
	obj.SetAnnotations(map[string]string{
		utils.AnnoKeyManagerKind:     string(utils.ManagerKindRepo),
		utils.AnnoKeyManagerIdentity: manager,
	})
	return obj
}

type denyAllAccess struct{}

func (denyAllAccess) Check(context.Context, authlib.CheckRequest, string) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: provisioning.GROUP, Resource: "repositories"}, "", errors.New("forbidden"))
}

func (denyAllAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker { return denyAllAccess{} }

type allowNamedAccess struct {
	name    string
	checked []authlib.CheckRequest
}

func (a *allowNamedAccess) Check(_ context.Context, req authlib.CheckRequest, _ string) error {
	a.checked = append(a.checked, req)
	if req.Name == a.name {
		return nil
	}
	return apierrors.NewForbidden(schema.GroupResource{Group: provisioning.GROUP, Resource: "repositories"}, "", errors.New("forbidden"))
}

func (a *allowNamedAccess) WithFallbackRole(identity.RoleType) auth.AccessChecker { return a }

type repoGetter struct{ repo repository.Repository }

func (g repoGetter) GetRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

func (g repoGetter) GetHealthyRepository(context.Context, string) (repository.Repository, error) {
	return g.repo, nil
}

type memRepo struct {
	cfg     *provisioning.Repository
	files   map[string]map[string][]byte
	swapped map[string][]byte
	reads   map[string]int
	writes  int
}

func newMemRepo(path, ref string, data []byte) *memRepo {
	repo := &memRepo{
		cfg:   gitSyncRepoConfig(),
		files: map[string]map[string][]byte{},
		reads: map[string]int{},
	}
	if data != nil {
		repo.files[ref] = map[string][]byte{path: data}
	}
	return repo
}

func newSwappingRepo(path, ref string, first, second []byte) *memRepo {
	repo := newMemRepo(path, ref, first)
	repo.swapped = map[string][]byte{ref + "\x00" + path: second}
	return repo
}

func gitSyncRepoConfig() *provisioning.Repository {
	return &provisioning.Repository{
		ObjectMeta: metav1.ObjectMeta{Name: gitSyncRepoName, Namespace: "default"},
		Spec: provisioning.RepositorySpec{
			Type: provisioning.GitRepositoryType,
			Git:  &provisioning.GitRepositoryConfig{Branch: "main"},
			Sync: provisioning.SyncOptions{Target: provisioning.SyncTargetTypeFolder},
		},
	}
}

func (r *memRepo) Config() *provisioning.Repository { return r.cfg }

func (r *memRepo) Test(context.Context) (*provisioning.TestResults, error) {
	return &provisioning.TestResults{}, nil
}

func (r *memRepo) Read(_ context.Context, path, ref string) (*repository.FileInfo, error) {
	key := ref + "\x00" + path
	r.reads[key]++
	// A second read of the same path and ref observes a different file, so a
	// check against the first result cannot be reused for a later dry run.
	if r.reads[key] > 1 {
		if swapped, ok := r.swapped[key]; ok {
			return &repository.FileInfo{Path: path, Ref: ref, Data: swapped}, nil
		}
	}
	data, ok := r.files[ref][path]
	if !ok || data == nil {
		return nil, repository.ErrFileNotFound
	}
	return &repository.FileInfo{Path: path, Ref: ref, Data: data}, nil
}

func (r *memRepo) ReadTree(context.Context, string) ([]repository.FileTreeEntry, error) {
	return nil, nil
}

func (r *memRepo) Create(context.Context, string, string, []byte, string) error {
	r.writes++
	return errors.New("unexpected repository create")
}

func (r *memRepo) Update(context.Context, string, string, []byte, string) error {
	r.writes++
	return errors.New("unexpected repository update")
}

func (r *memRepo) Write(context.Context, string, string, []byte, string) error {
	r.writes++
	return errors.New("unexpected repository write")
}

func (r *memRepo) Delete(context.Context, string, string, string) error {
	r.writes++
	return errors.New("unexpected repository delete")
}

func (r *memRepo) Move(context.Context, string, string, string, string) error {
	r.writes++
	return errors.New("unexpected repository move")
}

// staticClients is the provisioning client factory backed by one dashboard client.
type staticClients struct {
	dashboard dynamic.ResourceInterface
}

func (s *staticClients) Clients(context.Context, string) (resources.ResourceClients, error) {
	return s, nil
}

func (s *staticClients) ForKind(context.Context, schema.GroupVersionKind) (dynamic.ResourceInterface, schema.GroupVersionResource, error) {
	return s.dashboard, dashv1.DashboardResourceInfo.GroupVersionResource(), nil
}

func (s *staticClients) ForResource(context.Context, schema.GroupVersionResource) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return s.dashboard, dashv1.DashboardResourceInfo.GroupVersionKind(), nil
}

func (s *staticClients) Folder(context.Context) (dynamic.ResourceInterface, schema.GroupVersionKind, error) {
	return denyingResourceClient{}, schema.GroupVersionKind{Group: "folder.grafana.app", Version: "v1", Kind: "Folder"}, nil
}

func (s *staticClients) User(context.Context) (dynamic.ResourceInterface, error) {
	return denyingResourceClient{}, nil
}

func (s *staticClients) SupportedResources() []resources.SupportedResource {
	return resources.SupportedProvisioningResources
}

// admissionDashboardClient stands in for the dashboard apiserver reached by the
// loopback client. Dry-run creates are authorized as the identity on the
// request context (the provisioning admin, after WithProvisioningIdentity) and
// then run the same admission checks validateCreate runs for a v1 dashboard:
// basic properties, then refresh-interval parsing against the shipped minimum.
type admissionDashboardClient struct {
	live      *unstructured.Unstructured
	names     []string
	mutations int
	mu        sync.Mutex
}

func (c *admissionDashboardClient) Get(ctx context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.mu.Lock()
	c.names = append(c.names, name)
	c.mu.Unlock()
	if !callerIsDashboardAdmin(ctx) {
		return nil, apierrors.NewForbidden(schema.GroupResource{Group: dashv1.GROUP, Resource: dashv1.DASHBOARD_RESOURCE}, "", errors.New("forbidden"))
	}
	if c.live != nil && c.live.GetName() == name {
		return c.live.DeepCopy(), nil
	}
	return nil, apierrors.NewNotFound(schema.GroupResource{Group: dashv1.GROUP, Resource: dashv1.DASHBOARD_RESOURCE}, name)
}

func (c *admissionDashboardClient) Create(ctx context.Context, obj *unstructured.Unstructured, opts metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.mu.Lock()
	c.names = append(c.names, obj.GetName())
	if len(opts.DryRun) == 0 {
		c.mutations++
	}
	c.mu.Unlock()
	if !callerIsDashboardAdmin(ctx) {
		return nil, apierrors.NewForbidden(schema.GroupResource{Group: dashv1.GROUP, Resource: dashv1.DASHBOARD_RESOURCE}, "", errors.New("forbidden"))
	}
	if err := admitDashboardCreate(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func (c *admissionDashboardClient) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	c.mu.Lock()
	c.names = append(c.names, obj.GetName())
	if len(opts.DryRun) == 0 {
		c.mutations++
	}
	c.mu.Unlock()
	if !callerIsDashboardAdmin(ctx) {
		return nil, apierrors.NewForbidden(schema.GroupResource{Group: dashv1.GROUP, Resource: dashv1.DASHBOARD_RESOURCE}, "", errors.New("forbidden"))
	}
	if err := admitDashboardCreate(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func (c *admissionDashboardClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected status update")
}

func (c *admissionDashboardClient) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	c.mu.Lock()
	c.mutations++
	c.mu.Unlock()
	return errors.New("unexpected delete")
}

func (c *admissionDashboardClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return errors.New("unexpected delete collection")
}

func (c *admissionDashboardClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("unexpected list")
}

func (c *admissionDashboardClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, errors.New("unexpected watch")
}

func (c *admissionDashboardClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected patch")
}

func (c *admissionDashboardClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected apply")
}

func (c *admissionDashboardClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected apply status")
}

// callerIsDashboardAdmin reports whether the request context is the provisioning
// identity (org admin and Grafana admin). Dashboard writes are authorized before
// admission; a viewer does not pass that check.
func callerIsDashboardAdmin(ctx context.Context) bool {
	requester, err := identity.GetRequester(ctx)
	if err != nil || requester == nil {
		return false
	}
	return requester.GetIsGrafanaAdmin() || requester.HasRole(identity.RoleAdmin)
}

// admitDashboardCreate mirrors DashboardsAPIBuilder.validateCreate for the checks
// that still run on a dry run: basic properties, v2-shape rejection, and the
// refresh interval. Field failures are returned as a BadRequest, which is what
// validateCreate returns to the client.
func admitDashboardCreate(obj *unstructured.Unstructured) error {
	raw, err := obj.MarshalJSON()
	if err != nil {
		return err
	}
	var dash dashv1.Dashboard
	if err := json.Unmarshal(raw, &dash); err != nil {
		return err
	}
	title := dash.Spec.GetNestedString("title")
	refresh := dash.Spec.GetNestedString("refresh")
	if dash.Spec.Object != nil && dashboards.LooksLikeV2Spec(dash.Spec.Object) {
		return apierrors.NewBadRequest(dashboards.LooksLikeV2SpecMessage)
	}
	svc := &dashboardservice.DashboardServiceImpl{}
	if err := svc.ValidateBasicDashboardProperties(title, dash.GetName(), ""); err != nil {
		return apierrors.NewBadRequest(err.Error())
	}
	if err := svc.ValidateDashboardRefreshInterval(shippedMinRefreshInterval, refresh); err != nil {
		return apierrors.NewBadRequest(err.Error())
	}
	return nil
}

type denyingResourceClient struct{}

func (denyingResourceClient) Get(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, apierrors.NewForbidden(schema.GroupResource{}, "", errors.New("forbidden"))
}
func (denyingResourceClient) Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected create")
}
func (denyingResourceClient) Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected update")
}
func (denyingResourceClient) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected update")
}
func (denyingResourceClient) Delete(context.Context, string, metav1.DeleteOptions, ...string) error {
	return errors.New("unexpected delete")
}
func (denyingResourceClient) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return errors.New("unexpected delete")
}
func (denyingResourceClient) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("unexpected list")
}
func (denyingResourceClient) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, errors.New("unexpected watch")
}
func (denyingResourceClient) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected patch")
}
func (denyingResourceClient) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected apply")
}
func (denyingResourceClient) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("unexpected apply")
}
