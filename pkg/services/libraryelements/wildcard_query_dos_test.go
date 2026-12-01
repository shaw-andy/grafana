package libraryelements

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	folderv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	foldermanifest "github.com/grafana/grafana/apps/folder/pkg/apis/manifestdata"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/folderimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/services/sqlstore/session"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
	"github.com/grafana/grafana/pkg/util/xorm"
	"github.com/grafana/grafana/pkg/util/xorm/core"
	"github.com/grafana/grafana/pkg/web"
)

const libraryWildcardSearchBudget = time.Second

func TestGetAllHandlerDoesNotRunUncappedFolderWildcard(t *testing.T) {
	disableKubernetesLibraryPanels(t)
	index := newLibraryFolderIndex(t)
	indexLibraryFolder(t, index, "hello-folder", "Hello World")
	svc := &LibraryElementService{
		SQLStore:      rejectingLibraryDB{},
		folderService: newRealFolderService(index),
		log:           log.New("library-elements"),
	}

	started := time.Now()
	resp := svc.getAllHandler(libraryRequest(repeatedLibraryAsterisks(250)))
	require.Less(t, time.Since(started), libraryWildcardSearchBudget, "GET /api/library-elements searchString evaluated an uncapped folder wildcard: %v", resp)
}

func TestGetAllHandlerLiteralSearchReachesFolderIndex(t *testing.T) {
	disableKubernetesLibraryPanels(t)
	index := newLibraryFolderIndex(t)
	indexLibraryFolder(t, index, "hello-folder", "Hello World")
	client := &countingSearchClient{libraryIndexClient: libraryIndexClient{index: index}}
	folders := &folderimpl.Service{}
	setUnexported(folders, "k8sclient", client)
	setUnexported(folders, "tracer", noop.NewTracerProvider().Tracer("wildcard-query-test"))
	svc := &LibraryElementService{
		SQLStore:      rejectingLibraryDB{},
		folderService: folders,
		log:           log.New("library-elements"),
	}

	started := time.Now()
	_ = svc.getAllHandler(libraryRequest("hello"))
	require.Less(t, time.Since(started), libraryWildcardSearchBudget)
	require.GreaterOrEqual(t, client.calls, 1, "literal searchString did not reach folder search")
}

func libraryRequest(searchString string) *contextmodel.ReqContext {
	query := url.Values{}
	query.Set("searchString", searchString)
	req := httptest.NewRequest(http.MethodGet, "/api/library-elements?"+query.Encode(), nil)
	return &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: &user.SignedInUser{OrgID: 1, UserID: 1},
		Logger:       log.NewNopLogger(),
	}
}

func disableKubernetesLibraryPanels(t *testing.T) {
	t.Helper()
	flag := featuremgmt.FlagLibraryelementsKubernetesLibraryPanels
	require.NoError(t, openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(map[string]memprovider.InMemoryFlag{
		flag: {
			Key:            flag,
			DefaultVariant: "off",
			Variants:       map[string]any{"off": false},
		},
	})))
	t.Cleanup(func() { _ = openfeature.SetProviderAndWait(openfeature.NoopProvider{}) })
}

func repeatedLibraryAsterisks(n int) string {
	pattern := make([]byte, 0, n*2)
	for i := 0; i < n; i++ {
		pattern = append(pattern, 'a', '*')
	}
	return string(pattern)
}

func newRealFolderService(index resource.ResourceIndex) *folderimpl.Service {
	svc := &folderimpl.Service{}
	setUnexported(svc, "k8sclient", libraryIndexClient{index: index})
	setUnexported(svc, "tracer", noop.NewTracerProvider().Tracer("wildcard-query-test"))
	return svc
}

func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}

func newLibraryFolderIndex(t *testing.T) resource.ResourceIndex {
	t.Helper()
	gvr := folderv1.FolderResourceInfo.GroupVersionResource()
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     gvr.Group,
		Resource:  gvr.Resource,
	}
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 9999,
		SearchFields: resource.NewSearchFieldsRegistry(nil, nil, map[resource.LowerGroupResource]resource.SearchFieldsProvider{
			resource.NewLowerGroupResource(key.Group, key.Resource): resource.NewManifestBackedProvider(foldermanifest.LocalManifest().ManifestData),
		}),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: "ns"})
	index, err := backend.BuildIndex(ctx, key, 2, "test", func(resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)
	return index
}

func indexLibraryFolder(t *testing.T, index resource.ResourceIndex, name, title string) {
	t.Helper()
	gvr := folderv1.FolderResourceInfo.GroupVersionResource()
	err := index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  name,
			Title: title,
			Key: &resourcepb.ResourceKey{
				Name:      name,
				Namespace: "default",
				Group:     gvr.Group,
				Resource:  gvr.Resource,
			},
		},
	}}})
	require.NoError(t, err)
}

type libraryIndexClient struct {
	index resource.ResourceIndex
}

func (c libraryIndexClient) GetNamespace(int64) string { return "default" }

func (c libraryIndexClient) Search(ctx context.Context, _ int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return c.index.Search(ctx, nil, in, nil, nil)
}

func (c libraryIndexClient) Get(context.Context, string, int64, v1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c libraryIndexClient) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c libraryIndexClient) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c libraryIndexClient) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c libraryIndexClient) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errors.New("not implemented")
}

func (c libraryIndexClient) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errors.New("not implemented")
}

func (c libraryIndexClient) List(context.Context, int64, v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("not implemented")
}

func (c libraryIndexClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errors.New("not implemented")
}

func (c libraryIndexClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, errors.New("not implemented")
}

type countingSearchClient struct {
	libraryIndexClient
	calls int
}

func (c *countingSearchClient) Search(ctx context.Context, orgID int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	c.calls++
	return c.libraryIndexClient.Search(ctx, orgID, in)
}

type rejectingLibraryDB struct{}

func (rejectingLibraryDB) WithTransactionalDbSession(context.Context, sqlstore.DBTransactionFunc) error {
	return errors.New("sql not used")
}

func (rejectingLibraryDB) WithDbSession(context.Context, sqlstore.DBTransactionFunc) error {
	return errors.New("sql not used")
}

func (rejectingLibraryDB) GetDialect() migrator.Dialect { return nil }

func (rejectingLibraryDB) GetDBType() core.DbType { return "" }

func (rejectingLibraryDB) GetEngine() *xorm.Engine { return nil }

func (rejectingLibraryDB) GetSqlxSession() *session.SessionDB { return nil }

func (rejectingLibraryDB) InTransaction(context.Context, func(context.Context) error) error {
	return errors.New("sql not used")
}

func (rejectingLibraryDB) Quote(value string) string { return value }

func (rejectingLibraryDB) RecursiveQueriesAreSupported() (bool, error) { return true, nil }

var _ db.DB = rejectingLibraryDB{}
