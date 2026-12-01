package folderimpl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	folderv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	foldermanifest "github.com/grafana/grafana/apps/folder/pkg/apis/manifestdata"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/libraryelements"
	"github.com/grafana/grafana/pkg/services/libraryelements/model"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/services/sqlstore/session"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
	"github.com/grafana/grafana/pkg/util/xorm"
	"github.com/grafana/grafana/pkg/util/xorm/core"
)

// wildcardSearchBudget is how long one folder-index search may take. A few
// hundred caller-supplied asterisks compile a Bleve wildcard into a DFA that
// takes seconds; a bounded or non-wildcard query returns immediately.
const wildcardSearchBudget = time.Second

func repeatedAsteriskPattern(n int) string {
	pattern := make([]byte, 0, n*2)
	for i := 0; i < n; i++ {
		pattern = append(pattern, 'a', '*')
	}
	return string(pattern)
}

func TestFolderSearchDoesNotRunUncappedWildcard(t *testing.T) {
	ctx := context.Background()
	index := newTitleSearchIndex(t)
	indexTitle(t, index, "hello-folder", "Hello World")
	svc := newFolderService(index)
	signedIn := &user.SignedInUser{OrgID: 1, UserID: 1}

	started := time.Now()
	_, err := svc.SearchFolders(ctx, folder.SearchFoldersQuery{
		OrgID:        signedIn.OrgID,
		Title:        repeatedAsteriskPattern(250),
		SignedInUser: signedIn,
		Limit:        10,
	})
	require.Less(t, time.Since(started), wildcardSearchBudget, "folder title search evaluated an uncapped Bleve wildcard: %v", err)
}

func TestFolderSearchStillMatchesLiteralTitle(t *testing.T) {
	ctx := context.Background()
	index := newTitleSearchIndex(t)
	indexTitle(t, index, "hello-folder", "Hello World")
	svc := newFolderService(index)
	signedIn := &user.SignedInUser{OrgID: 1, UserID: 1}

	started := time.Now()
	hits, err := svc.SearchFolders(ctx, folder.SearchFoldersQuery{
		OrgID:        signedIn.OrgID,
		Title:        "hello",
		SignedInUser: signedIn,
		Limit:        10,
	})
	require.NoError(t, err)
	require.Less(t, time.Since(started), wildcardSearchBudget)
	require.NotEmpty(t, hits)
	require.Equal(t, "hello-folder", hits[0].UID)
}

func TestLibraryElementSearchStringDoesNotRunUncappedFolderWildcard(t *testing.T) {
	ctx := context.Background()
	index := newTitleSearchIndex(t)
	indexTitle(t, index, "hello-folder", "Hello World")
	elements := libraryelements.ProvideService(
		&setting.Cfg{},
		rejectingDB{},
		nil,
		newFolderService(index),
		nil,
		actest.FakeAccessControl{},
		nil,
		nil,
		nil,
	)
	signedIn := &user.SignedInUser{OrgID: 1, UserID: 1}

	started := time.Now()
	_, err := elements.GetAllElements(ctx, signedIn, model.SearchLibraryElementsQuery{
		SearchString: repeatedAsteriskPattern(250),
	})
	require.Less(t, time.Since(started), wildcardSearchBudget, "library element search evaluated an uncapped folder wildcard: %v", err)
}

func newFolderService(index resource.ResourceIndex) *Service {
	return &Service{
		k8sclient: indexSearchClient{index: index},
		tracer:    noop.NewTracerProvider().Tracer("wildcard-query-test"),
	}
}

func newTitleSearchIndex(t *testing.T) resource.ResourceIndex {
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

func indexTitle(t *testing.T, index resource.ResourceIndex, name, title string) {
	t.Helper()
	err := index.BulkIndex(&resource.BulkIndexRequest{Items: []*resource.BulkIndexItem{{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:    1,
			Name:  name,
			Title: title,
			Key: &resourcepb.ResourceKey{
				Name:      name,
				Namespace: "default",
				Group:     folderv1.FolderResourceInfo.GroupVersionResource().Group,
				Resource:  folderv1.FolderResourceInfo.GroupVersionResource().Resource,
			},
		},
	}}})
	require.NoError(t, err)
}

// indexSearchClient runs the folder service's search request on a real Bleve index.
type indexSearchClient struct {
	index resource.ResourceIndex
}

func (c indexSearchClient) GetNamespace(int64) string { return "default" }

func (c indexSearchClient) Search(ctx context.Context, _ int64, in *resourcepb.ResourceSearchRequest) (*resourcepb.ResourceSearchResponse, error) {
	return c.index.Search(ctx, nil, in, nil, nil)
}

func (c indexSearchClient) Get(context.Context, string, int64, v1.GetOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Create(context.Context, *unstructured.Unstructured, int64, v1.CreateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Update(context.Context, *unstructured.Unstructured, int64, v1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Patch(context.Context, string, types.PatchType, []byte, int64, v1.PatchOptions) (*unstructured.Unstructured, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) Delete(context.Context, string, int64, v1.DeleteOptions) error {
	return errors.New("not implemented")
}

func (c indexSearchClient) DeleteCollection(context.Context, int64, v1.ListOptions) error {
	return errors.New("not implemented")
}

func (c indexSearchClient) List(context.Context, int64, v1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) GetStats(context.Context, int64) (*resourcepb.ResourceStatsResponse, error) {
	return nil, errors.New("not implemented")
}

func (c indexSearchClient) GetUsersFromMeta(context.Context, []string) (map[string]*user.User, error) {
	return nil, errors.New("not implemented")
}

// rejectingDB answers the recursive-query probe and fails the SQL that follows a
// successful folder search, so the test measures the index call rather than a database.
type rejectingDB struct{}

func (rejectingDB) WithTransactionalDbSession(context.Context, sqlstore.DBTransactionFunc) error {
	return errors.New("sql not used")
}

func (rejectingDB) WithDbSession(context.Context, sqlstore.DBTransactionFunc) error {
	return errors.New("sql not used")
}

func (rejectingDB) GetDialect() migrator.Dialect { return nil }

func (rejectingDB) GetDBType() core.DbType { return "" }

func (rejectingDB) GetEngine() *xorm.Engine { return nil }

func (rejectingDB) GetSqlxSession() *session.SessionDB { return nil }

func (rejectingDB) InTransaction(context.Context, func(context.Context) error) error {
	return errors.New("sql not used")
}

func (rejectingDB) Quote(value string) string { return value }

func (rejectingDB) RecursiveQueriesAreSupported() (bool, error) { return true, nil }

var _ db.DB = rejectingDB{}
