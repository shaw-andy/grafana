package search_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authnlib "github.com/grafana/authlib/authn"
	"github.com/stretchr/testify/require"
	otelnoop "go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	dashboardv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	folderv1 "github.com/grafana/grafana/apps/folder/pkg/apis/folder/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	searchv0 "github.com/grafana/grafana/pkg/apis/search/v0alpha1"
	dashboardapi "github.com/grafana/grafana/pkg/registry/apis/dashboard"
	searchapi "github.com/grafana/grafana/pkg/registry/apis/search"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"
)

// repeatedAsterisks is long enough that compiling it as a Bleve wildcard
// builds a large automaton, and short enough that Bleve's own instruction
// cap does not reject it. A same-length run of letters stays on the ordinary
// text path and finishes quickly.
const repeatedAsterisks = 5000

// A caller-supplied wildcard must not cost more than ordinary text search on
// the same index. Rejection and literal treatment both finish under this bound;
// compiling the pattern above does not.
const wildcardStallLimit = 400 * time.Millisecond

func TestUncappedWildcardQueryDoesNotStallDashboardSearch(t *testing.T) {
	ctx := context.Background()
	dashboards := newTestDashboardsIndex(t, threshold, 2, noop)
	folders := newFolderIndex(t)
	indexDocumentsWithTitles(t, dashboards, resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}, map[string]string{"name1": "Hello World"})

	client := &bleveSearchClient{dashboards: dashboards, folders: folders}
	viewer := viewerRequester()

	t.Run("viewer can call dashboard list search", func(t *testing.T) {
		decision, reason, err := authorizeDashboardSearch(ctx, viewer)
		require.NoError(t, err)
		require.Equalf(t, authorizer.DecisionAllow, decision, "viewer was denied dashboard search: %s", reason)
	})

	handler := dashboardapi.NewSearchHandler(otelnoop.NewTracerProvider().Tracer("test"), client, nil)

	t.Run("literal query is the baseline", func(t *testing.T) {
		status, elapsed := doDashboardSearch(t, handler, viewer, strings.Repeat("n", repeatedAsterisks))
		t.Logf("literal status=%d elapsed=%s", status, elapsed)
		require.Less(t, elapsed, wildcardStallLimit)
	})

	t.Run("asterisk query does not stall", func(t *testing.T) {
		status, elapsed := doDashboardSearch(t, handler, viewer, strings.Repeat("*", repeatedAsterisks))
		t.Logf("asterisk status=%d elapsed=%s", status, elapsed)
		require.Less(t, elapsed, wildcardStallLimit, "dashboard list search compiled a caller wildcard into an expensive automaton")
	})

	searchHandler := searchapi.NewHandler(client, nil, otelnoop.NewTracerProvider().Tracer("test"))
	searchRoute := searchHandler.SearchRoute(dashboardv0.GROUP, dashboardv0.VERSION, dashboardv0.DASHBOARD_RESOURCE, "Dashboard")
	trashRoute := searchHandler.TrashRoute(dashboardv0.GROUP, dashboardv0.VERSION, dashboardv0.DASHBOARD_RESOURCE, "Dashboard")

	t.Run("kind search text does not stall", func(t *testing.T) {
		status, elapsed := doKindSearch(t, searchRoute.Handler, viewer, searchv0.KindSearchQuery, strings.Repeat("*", repeatedAsterisks))
		t.Logf("kind search status=%d elapsed=%s", status, elapsed)
		require.Less(t, elapsed, wildcardStallLimit, "kind search compiled a caller text wildcard into an expensive automaton")
	})

	t.Run("trash text does not stall", func(t *testing.T) {
		status, elapsed := doKindSearch(t, trashRoute.Handler, viewer, searchv0.KindTrashQuery, strings.Repeat("*", repeatedAsterisks))
		t.Logf("trash search status=%d elapsed=%s", status, elapsed)
		require.Less(t, elapsed, wildcardStallLimit, "trash search compiled a caller text wildcard into an expensive automaton")
	})
}

func viewerRequester() *user.SignedInUser {
	return &user.SignedInUser{
		UserID:    7,
		OrgID:     1,
		OrgRole:   org.RoleViewer,
		Namespace: "default",
		// Same delegated permissions AccessClaimsHook installs for a session
		// that has no upstream access token.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func authorizeDashboardSearch(ctx context.Context, viewer identity.Requester) (authorizer.Decision, string, error) {
	authz := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	gv := schema.GroupVersion{Group: dashboardv0.GROUP, Version: dashboardv0.VERSION}
	authz.Register(gv, (&dashboardapi.DashboardsAPIBuilder{}).GetAuthorizer())

	path := "/apis/" + gv.String() + "/namespaces/default/search"
	info, err := (&request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}).NewRequestInfo(httptest.NewRequest(http.MethodGet, path, nil))
	if err != nil {
		return authorizer.DecisionDeny, "", err
	}
	ctx = identity.WithRequester(ctx, viewer)
	return authz.Authorize(ctx, authorizer.AttributesRecord{
		User:            viewer,
		Verb:            info.Verb,
		Namespace:       info.Namespace,
		APIGroup:        info.APIGroup,
		APIVersion:      info.APIVersion,
		Resource:        info.Resource,
		Name:            info.Name,
		ResourceRequest: info.IsResourceRequest,
		Path:            path,
	})
}

func doDashboardSearch(t *testing.T, handler *dashboardapi.SearchHandler, viewer identity.Requester, query string) (int, time.Duration) {
	t.Helper()
	params := url.Values{}
	params.Set("query", query)
	req := httptest.NewRequest(http.MethodGet, "/apis/dashboard.grafana.app/v0alpha1/namespaces/default/search?"+params.Encode(), nil)
	req = req.WithContext(identity.WithRequester(req.Context(), viewer))
	rr := httptest.NewRecorder()
	start := time.Now()
	handler.DoSearch(rr, req)
	return rr.Code, time.Since(start)
}

func doKindSearch(t *testing.T, handler http.HandlerFunc, viewer identity.Requester, kind, text string) (int, time.Duration) {
	t.Helper()
	body := `{"apiVersion":"` + searchv0.APIVERSION + `","kind":"` + kind + `","where":{"text":{"value":"` + text + `"}}}`
	req := httptest.NewRequest(http.MethodPost, "/search", strings.NewReader(body))
	ctx := identity.WithRequester(req.Context(), viewer)
	ctx = request.WithNamespace(ctx, "default")
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()
	start := time.Now()
	handler(rr, req)
	return rr.Code, time.Since(start)
}

// bleveSearchClient is the index the apiserver search server calls after it
// has resolved federation. Query text is not rewritten here.
type bleveSearchClient struct {
	resourcepb.ResourceStoreClient
	resourcepb.ResourceStatsClient
	resourcepb.ResourceIndexClient
	resourcepb.ManagedObjectIndexClient
	resourcepb.BulkStoreClient
	resourcepb.BlobStoreClient
	resourcepb.DiagnosticsClient
	resourcepb.QuotasClient
	dashboards resource.ResourceIndex
	folders    resource.ResourceIndex
}

func (c *bleveSearchClient) Search(ctx context.Context, req *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	primary := c.dashboards
	if req.GetOptions().GetKey().GetResource() == folderv1.RESOURCE {
		primary = c.folders
	}
	federate := make([]resource.ResourceIndex, len(req.Federated))
	for i, key := range req.Federated {
		if key.GetResource() == folderv1.RESOURCE {
			federate[i] = c.folders
			continue
		}
		federate[i] = c.dashboards
	}
	return primary.Search(ctx, nil, req, federate, nil)
}

func newFolderIndex(t *testing.T) resource.ResourceIndex {
	t.Helper()
	backend, err := search.NewBleveBackend(search.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: threshold,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	ctx := identity.WithRequester(context.Background(), &user.SignedInUser{Namespace: "default"})
	index, err := backend.BuildIndex(ctx, resource.NamespacedResource{
		Namespace: "default",
		Group:     folderv1.GROUP,
		Resource:  folderv1.RESOURCE,
	}, 2, "test", noop, nil, false, time.Time{}, 0)
	require.NoError(t, err)
	return index
}
