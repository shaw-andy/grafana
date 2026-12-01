package cleanup

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/grafana/dskit/services"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	shorturlv1beta1 "github.com/grafana/grafana/apps/shorturl/pkg/apis/shorturl/v1beta1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/sql"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
)

const (
	// openedLinksPerOrg is larger than two default list pages (500 items each,
	// pkg/storage/unified/resource/server.go). An unused name that sorts after
	// these links sits on a third page.
	openedLinksPerOrg = 1000

	oldUnusedOnFirstPage = "a-old-unused"
	youngUnused          = "b-young-unused"
	oldUnusedPastPages   = "d-old-unused"
	openedOnLaterPage    = "c-opened-0999"
)

// TestDeleteStaleShortURLsDeletesExpiredLinksPastTheFirstPage stores short
// links in the real unified SQL backend and runs deleteStaleShortURLs. The
// links that sort first are opened, so the cleanup is not allowed to delete
// them. An unused link older than short_links.expire_time whose name sorts
// after those opened links must still be removed, and must no longer be
// readable. Opened links and a link newer than the retention window stay.
func TestDeleteStaleShortURLsDeletesExpiredLinksPastTheFirstPage(t *testing.T) {
	ctx, _ := identity.WithServiceIdentity(context.Background(), 1)
	store, gvr := newShortURLResourceServer(t)
	cfg := setting.NewCfg()
	cfg.ShortLinkExpiration = 1
	namespacer := request.GetNamespaceMapper(cfg)

	orgIDs := []int64{1, 2}
	for _, orgID := range orgIDs {
		seedAgedShortURLs(t, store, gvr, namespacer(orgID))
	}

	client := &pagingResourceClient{store: store, gvr: gvr}
	for _, orgID := range orgIDs {
		ns := namespacer(orgID)
		firstPage := listShortURLs(t, ctx, client, ns, metav1.ListOptions{})
		require.NotEmptyf(t, firstPage.GetContinue(), "namespace %s list must be paged", ns)
		require.NotContainsf(t, listedNames(t, firstPage), oldUnusedPastPages,
			"test setup: %s must not fit on the first page in %s", oldUnusedPastPages, ns)
		require.Contains(t, listedNames(t, firstPage), oldUnusedOnFirstPage)

		seen := map[string]struct{}{}
		for page := firstPage; ; {
			for _, name := range listedNames(t, page) {
				seen[name] = struct{}{}
			}
			if page.GetContinue() == "" {
				break
			}
			page = listShortURLs(t, ctx, client, ns, metav1.ListOptions{Continue: page.GetContinue()})
		}
		require.Containsf(t, seen, oldUnusedPastPages, "following the continue token must reach %s in %s", oldUnusedPastPages, ns)
		require.Contains(t, seen, openedOnLaterPage)

		kept, err := client.Resource(gvr).Namespace(ns).Get(ctx, oldUnusedPastPages, metav1.GetOptions{})
		require.NoError(t, err)
		var past shorturlv1beta1.ShortURL
		require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(kept.Object, &past))
		require.Equal(t, "logout", past.Spec.Path)
		require.Zero(t, past.Status.LastSeenAt)
	}

	mockOrgSvc := orgtest.NewMockService(t)
	mockOrgSvc.On("Search", mock.Anything, mock.Anything).Return([]*org.OrgDTO{
		{ID: orgIDs[0], Name: "org1"},
		{ID: orgIDs[1], Name: "org2"},
	}, nil)

	cleanup := &CleanUpService{
		log: log.New("cleanup"),
		Cfg: cfg,
		clientConfigProvider: apiserver.RestConfigProviderFunc(func(context.Context) (*rest.Config, error) {
			return &rest.Config{}, nil
		}),
		orgService: mockOrgSvc,
		dynamicClientFactory: func(*rest.Config) (dynamic.Interface, error) {
			return client, nil
		},
	}
	cleanup.deleteStaleShortURLs(ctx)

	for _, orgID := range orgIDs {
		ns := namespacer(orgID)
		requireShortURLAbsent(t, ctx, client, ns, oldUnusedOnFirstPage)
		requireShortURLAbsent(t, ctx, client, ns, oldUnusedPastPages)
		requireShortURLPresent(t, ctx, client, ns, youngUnused)
		requireShortURLPresent(t, ctx, client, ns, openedOnLaterPage)
		requireShortURLPresent(t, ctx, client, ns, "c-opened-0000")
	}
}

func seedAgedShortURLs(t *testing.T, store shortURLStore, gvr schema.GroupVersionResource, namespace string) {
	t.Helper()
	ctx, _ := identity.WithServiceIdentity(context.Background(), 1)
	old := time.Now().Add(-72 * time.Hour)
	specs := []shortURLSpec{
		{name: oldUnusedOnFirstPage, path: "logout", created: old, lastSeenAt: 0},
		{name: youngUnused, path: "d/recent", created: time.Now(), lastSeenAt: 0},
	}
	for i := 0; i < openedLinksPerOrg; i++ {
		specs = append(specs, shortURLSpec{
			name:       fmt.Sprintf("c-opened-%04d", i),
			path:       "d/opened",
			created:    old,
			lastSeenAt: time.Now().UnixMilli(),
		})
	}
	specs = append(specs, shortURLSpec{name: oldUnusedPastPages, path: "logout", created: old, lastSeenAt: 0})

	for _, spec := range specs {
		body, err := newShortURLObject(gvr, namespace, spec).MarshalJSON()
		require.NoError(t, err)
		rsp, err := store.Create(ctx, &resourcepb.CreateRequest{
			Key: &resourcepb.ResourceKey{
				Namespace: namespace,
				Group:     gvr.Group,
				Resource:  gvr.Resource,
				Name:      spec.name,
			},
			Value: body,
		})
		require.NoError(t, err)
		require.Nilf(t, rsp.GetError(), "create %s/%s: %v", namespace, spec.name, rsp.GetError())
	}
}

type shortURLSpec struct {
	name       string
	path       string
	created    time.Time
	lastSeenAt int64
}

func newShortURLObject(gvr schema.GroupVersionResource, namespace string, spec shortURLSpec) *unstructured.Unstructured {
	obj := &shorturlv1beta1.ShortURL{
		TypeMeta: metav1.TypeMeta{
			APIVersion: gvr.GroupVersion().String(),
			Kind:       "ShortURL",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:              spec.name,
			Namespace:         namespace,
			UID:               types.UID(spec.name),
			CreationTimestamp: metav1.NewTime(spec.created),
		},
		Spec:   shorturlv1beta1.ShortURLSpec{Path: spec.path},
		Status: shorturlv1beta1.ShortURLStatus{LastSeenAt: spec.lastSeenAt},
	}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		panic(err)
	}
	return &unstructured.Unstructured{Object: raw}
}

func listShortURLs(t *testing.T, ctx context.Context, client *pagingResourceClient, namespace string, opts metav1.ListOptions) *unstructured.UnstructuredList {
	t.Helper()
	list, err := client.Resource(client.gvr).Namespace(namespace).List(ctx, opts)
	require.NoError(t, err)
	return list
}

func listedNames(t *testing.T, list *unstructured.UnstructuredList) []string {
	t.Helper()
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		var shortURL shorturlv1beta1.ShortURL
		require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &shortURL))
		names = append(names, shortURL.Name)
	}
	return names
}

func requireShortURLAbsent(t *testing.T, ctx context.Context, client *pagingResourceClient, namespace, name string) {
	t.Helper()
	_, err := client.Resource(client.gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	require.Truef(t, k8serrors.IsNotFound(err), "short link %s/%s is still resolvable: %v", namespace, name, err)
}

func requireShortURLPresent(t *testing.T, ctx context.Context, client *pagingResourceClient, namespace, name string) {
	t.Helper()
	got, err := client.Resource(client.gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	require.NoError(t, err)
	var shortURL shorturlv1beta1.ShortURL
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(got.Object, &shortURL))
	require.Equal(t, name, shortURL.Name)
}

type shortURLStore interface {
	Create(context.Context, *resourcepb.CreateRequest) (*resourcepb.CreateResponse, error)
	List(context.Context, *resourcepb.ListRequest) (*resourcepb.ListResponse, error)
	Delete(context.Context, *resourcepb.DeleteRequest) (*resourcepb.DeleteResponse, error)
	Read(context.Context, *resourcepb.ReadRequest) (*resourcepb.ReadResponse, error)
}

func newShortURLResourceServer(t *testing.T) (shortURLStore, schema.GroupVersionResource) {
	t.Helper()
	store := db.NewTestStore(t)
	cfg := setting.NewCfg()
	resourceDB, err := dbimpl.ProvideResourceDB(store, cfg, nil)
	require.NoError(t, err)
	backend, err := sql.NewBackend(sql.BackendOptions{
		DBProvider:    resourceDB,
		DisablePruner: db.IsTestDbSQLite(),
	})
	require.NoError(t, err)
	svc, ok := backend.(services.Service)
	require.True(t, ok)
	require.NoError(t, services.StartAndAwaitRunning(context.Background(), svc))
	t.Cleanup(func() {
		_ = services.StopAndAwaitTerminated(context.Background(), svc)
	})

	server, err := resource.NewResourceServer(resource.ResourceServerOptions{Backend: backend})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = server.Stop(stopCtx)
	})
	return server, shorturlv1beta1.ShortURLKind().GroupVersionResource()
}

// pagingResourceClient is the loopback list/delete client deleteStaleShortURLs
// uses. List options reach the resource server the same way the apiserver
// does: Limit and Continue are copied onto the list request
// (k8s.io/apiserver v0.37.0 pkg/registry/generic/registry/store.go ListPredicate,
// pkg/storage/unified/apistore/util.go toListRequest) and the response continue
// token is written with storage.APIObjectVersioner.UpdateList, which
// apistore.Storage.GetList calls. Delete re-reads the object and sends that
// resource version, which apistore.Storage.Delete does before
// resource.server.Delete. The client does not turn one List into every page;
// client-go's dynamic List is a single request
// (k8s.io/client-go v0.37.0 dynamic/simple.go).
type pagingResourceClient struct {
	store shortURLStore
	gvr   schema.GroupVersionResource
}

func (c *pagingResourceClient) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	if gvr != c.gvr {
		return &pagingResource{store: c.store, gvr: gvr, unsupported: true}
	}
	return &pagingResource{store: c.store, gvr: gvr}
}

type pagingResource struct {
	store       shortURLStore
	gvr         schema.GroupVersionResource
	namespace   string
	unsupported bool
}

func (r *pagingResource) Namespace(ns string) dynamic.ResourceInterface {
	copy := *r
	copy.namespace = ns
	return &copy
}

func (r *pagingResource) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	rsp, err := r.store.List(ctx, &resourcepb.ListRequest{
		Limit:           opts.Limit,
		NextPageToken:   opts.Continue,
		ResourceVersion: parseResourceVersion(opts.ResourceVersion),
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Namespace: r.namespace,
				Group:     r.gvr.Group,
				Resource:  r.gvr.Resource,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if rsp.GetError() != nil {
		return nil, fmt.Errorf("list shorturls: %s", rsp.GetError().GetMessage())
	}

	list := &unstructured.UnstructuredList{}
	versioner := storage.APIObjectVersioner{}
	for _, item := range rsp.Items {
		obj := &unstructured.Unstructured{}
		if err := obj.UnmarshalJSON(item.Value); err != nil {
			return nil, err
		}
		if item.ResourceVersion > 0 {
			if err := versioner.UpdateObject(obj, uint64(item.ResourceVersion)); err != nil {
				return nil, err
			}
		}
		list.Items = append(list.Items, *obj)
	}
	var remaining *int64
	if rsp.RemainingItemCount > 0 {
		count := rsp.RemainingItemCount
		remaining = &count
	}
	if err := versioner.UpdateList(list, uint64(rsp.ResourceVersion), rsp.NextPageToken, remaining); err != nil {
		return nil, err
	}
	return list, nil
}

func (r *pagingResource) Get(ctx context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	rsp, err := r.store.Read(ctx, &resourcepb.ReadRequest{Key: r.key(name)})
	if err != nil {
		return nil, err
	}
	if rsp.GetError() != nil {
		if rsp.GetError().GetCode() == http.StatusNotFound {
			return nil, k8serrors.NewNotFound(r.gvr.GroupResource(), name)
		}
		return nil, fmt.Errorf("get shorturl %s: %s", name, rsp.GetError().GetMessage())
	}
	obj := &unstructured.Unstructured{}
	if err := obj.UnmarshalJSON(rsp.Value); err != nil {
		return nil, err
	}
	return obj, nil
}

func (r *pagingResource) Delete(ctx context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	if err := r.check(); err != nil {
		return err
	}
	// Unconditional deletes do not carry a resource version. Storage reads the
	// object and deletes that version (apistore.Storage.Delete).
	current, err := r.store.Read(ctx, &resourcepb.ReadRequest{Key: r.key(name)})
	if err != nil {
		return err
	}
	if current.GetError() != nil {
		if current.GetError().GetCode() == http.StatusNotFound {
			return k8serrors.NewNotFound(r.gvr.GroupResource(), name)
		}
		return fmt.Errorf("read shorturl %s before delete: %s", name, current.GetError().GetMessage())
	}
	rsp, err := r.store.Delete(ctx, &resourcepb.DeleteRequest{
		Key:             r.key(name),
		ResourceVersion: current.ResourceVersion,
	})
	if err != nil {
		return err
	}
	if rsp.GetError() != nil {
		if rsp.GetError().GetCode() == http.StatusNotFound {
			return k8serrors.NewNotFound(r.gvr.GroupResource(), name)
		}
		return fmt.Errorf("delete shorturl %s: %s", name, rsp.GetError().GetMessage())
	}
	return nil
}

func (r *pagingResource) key(name string) *resourcepb.ResourceKey {
	return &resourcepb.ResourceKey{
		Namespace: r.namespace,
		Group:     r.gvr.Group,
		Resource:  r.gvr.Resource,
		Name:      name,
	}
}

func (r *pagingResource) check() error {
	if r.unsupported {
		return fmt.Errorf("resource %s is not the shorturl store", r.gvr.String())
	}
	if r.namespace == "" {
		return fmt.Errorf("shorturl list requires a namespace")
	}
	return nil
}

func parseResourceVersion(rv string) int64 {
	if rv == "" {
		return 0
	}
	var parsed int64
	_, _ = fmt.Sscan(rv, &parsed)
	return parsed
}

func (r *pagingResource) Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (r *pagingResource) Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (r *pagingResource) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (r *pagingResource) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("not implemented")
}
func (r *pagingResource) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("not implemented")
}
func (r *pagingResource) Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (r *pagingResource) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
func (r *pagingResource) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("not implemented")
}
