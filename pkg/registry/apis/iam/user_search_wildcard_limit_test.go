package iam

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authnlib "github.com/grafana/authlib/authn"
	authlib "github.com/grafana/authlib/types"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	k8sauthorizer "k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	iamapis "github.com/grafana/grafana/apps/iam/pkg/apis"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/iam/team"
	"github.com/grafana/grafana/pkg/registry/apis/iam/user"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	gfauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	legacyuser "github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	unifiedsearch "github.com/grafana/grafana/pkg/storage/unified/search"
	"github.com/grafana/grafana/pkg/storage/unified/search/builders"
)

// maxForwardedUserSearchText is the most caller text user or team search may
// turn into a leading wildcard or a SQL LIKE pattern. A few hundred characters
// covers a name, email, or login. Anything longer must be rejected, or
// truncated to a prefix of what the caller sent, before the index or the
// database sees it.
const maxForwardedUserSearchText = 512

func TestViewerCanSearchUsersButLongQueryDoesNotReachIndex(t *testing.T) {
	viewer := viewerWithoutDirectoryRead()
	_, canReadDirectory := viewer.GetPermissions()[accesscontrol.ActionOrgUsersRead]
	require.False(t, canReadDirectory, "viewer must not already be allowed to read the user directory")

	attr := attributesForRequest(t, http.MethodGet, "/apis/iam.grafana.app/v0alpha1/namespaces/default/searchUsers")
	require.Equal(t, "searchUsers", attr.GetResource())
	require.Equal(t, "list", attr.GetVerb())
	require.Equal(t, "iam.grafana.app", attr.GetAPIGroup())

	ctx := identity.WithRequester(context.Background(), viewer)
	decision, reason, err := grafanaAuthorizerForIAM(t).Authorize(ctx, attr)
	require.NoError(t, err)
	require.Equal(t, k8sauthorizer.DecisionAllow, decision, "reason: %s", reason)

	index := buildUserIndex(t)
	recorder := &recordingSearchClient{
		index:  index,
		access: authlib.FixedAccessClient(false),
	}
	legacy := &recordingSearchClient{}
	handler := newUnifiedUserSearchHandler(t, recorder, legacy)

	needle := strings.Repeat("a", 4096)
	rr := httptest.NewRecorder()
	handler.DoSearch(rr, userSearchRequest(ctx, needle))

	require.Empty(t, legacy.queries, "unified read mode must search the user index")
	require.LessOrEqual(t, len(recorder.queries), 1)
	if len(recorder.queries) == 0 {
		require.GreaterOrEqual(t, rr.Code, 400)
		require.Less(t, rr.Code, 500)
		return
	}

	literal := wrappedLiteral(recorder.queries[0])
	require.NotEmpty(t, literal, "dropping the caller text still runs a match-all wildcard")
	require.LessOrEqualf(t, len(literal), maxForwardedUserSearchText,
		"index ran leading wildcard %q (len %d, queryCost %v, totalHits %d, searchErr %v, resultErr %v) for a viewer who cannot read the directory",
		trimForMessage(recorder.queries[0]), len(recorder.queries[0]), recorder.queryCost, recorder.totalHits, recorder.searchErr, errorResult(recorder.resultErr),
	)
	require.Truef(t, strings.HasPrefix(needle, literal),
		"forwarded text %q is not a prefix of the caller query", trimForMessage(literal))
	require.Truef(t, strings.HasPrefix(recorder.queries[0], "*") && strings.HasSuffix(recorder.queries[0], "*"),
		"user search must keep substring search, got %q", trimForMessage(recorder.queries[0]))
}

func TestShortUserSearchStillHitsIndexedUser(t *testing.T) {
	viewer := viewerWithoutDirectoryRead()
	ctx := identity.WithRequester(context.Background(), viewer)
	index := buildUserIndex(t)
	recorder := &recordingSearchClient{index: index}
	handler := newUnifiedUserSearchHandler(t, recorder, &recordingSearchClient{})

	rr := httptest.NewRecorder()
	handler.DoSearch(rr, userSearchRequest(ctx, "ada"))

	require.Len(t, recorder.queries, 1)
	require.Equal(t, "*ada*", recorder.queries[0])
	require.NoError(t, recorder.searchErr)
	require.Nil(t, recorder.resultErr)
	require.Greater(t, recorder.totalHits, int64(0))
	require.Equal(t, http.StatusOK, rr.Code)
}

func TestLongUserSearchLegacySQLQueryIsBounded(t *testing.T) {
	needle := strings.Repeat("b", 4096)
	mockOrg := orgtest.NewMockService(t)
	client := user.NewUserLegacySearchClient(mockOrg, tracing.InitializeTracerForTest(), &setting.Cfg{})
	ctx := identity.WithRequester(context.Background(), viewerWithoutDirectoryRead())

	var got *org.SearchOrgUsersQuery
	mockOrg.On("SearchOrgUsers", mock.Anything, mock.MatchedBy(func(q *org.SearchOrgUsersQuery) bool {
		got = q
		return true
	})).Return(&org.SearchOrgUsersQueryResult{}, nil)

	_, err := client.Search(ctx, &resourcepb.ResourceSearchRequest{
		Query: "*" + needle + "*",
		Limit: 1,
		Page:  1,
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{Namespace: "default"},
		},
	})
	if got == nil {
		require.Error(t, err)
		return
	}
	require.NotEmpty(t, got.Query, "clearing the text searches every user the caller can see")
	require.LessOrEqualf(t, len(got.Query), maxForwardedUserSearchText,
		"legacy search copied %d characters into the query that becomes a LIKE pattern", len(got.Query))
	require.True(t, strings.HasPrefix(needle, got.Query))
}

func TestLongTeamSearchWildcardIsBounded(t *testing.T) {
	viewer := viewerWithoutDirectoryRead()
	ctx := identity.WithRequester(context.Background(), viewer)
	recorder := &recordingSearchClient{}
	handler := team.NewSearchHandler(tracing.NewNoopTracerService(), recorder, nil)

	body := strings.Repeat("c", 4096)
	rr := httptest.NewRecorder()
	handler.DoTeamSearch(rr, teamSearchRequest(ctx, "*"+body))

	if len(recorder.queries) == 0 {
		require.GreaterOrEqual(t, rr.Code, 400)
		require.Less(t, rr.Code, 500)
		return
	}
	forwarded := strings.Trim(recorder.queries[0], "*")
	require.NotEmpty(t, forwarded, "dropping the caller text still runs a match-all wildcard")
	require.LessOrEqualf(t, len(forwarded), maxForwardedUserSearchText,
		"team search forwarded %q (len %d) to the index", trimForMessage(recorder.queries[0]), len(recorder.queries[0]))
	require.Truef(t, strings.HasPrefix(body, forwarded),
		"forwarded text %q is not a prefix of the caller query", trimForMessage(forwarded))
}

func viewerWithoutDirectoryRead() *legacyuser.SignedInUser {
	return &legacyuser.SignedInUser{
		UserID:    42,
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Login:     "viewer",
		Namespace: "default",
		Permissions: map[int64]map[string][]string{
			1: {},
		},
		// Same claims AccessClaimsHook writes onto a session that has no access token.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func grafanaAuthorizerForIAM(t *testing.T) k8sauthorizer.Authorizer {
	t.Helper()
	iamAuthz := newIAMAuthorizer(
		nil,
		nil,
		&NoopApiInstaller[*iamv0.Role]{},
		&NoopApiInstaller[*iamv0.GlobalRole]{},
		&NoopApiInstaller[*iamv0.TeamLBACRule]{},
		&NoopApiInstaller[*iamv0.RoleBinding]{},
	)
	ga := gfauthorizer.NewGrafanaBuiltInSTAuthorizer()
	ga.Register(schema.GroupVersion{Group: iamv0.GROUP, Version: iamv0.VERSION}, iamAuthz)
	return ga
}

func attributesForRequest(t *testing.T, method, path string) k8sauthorizer.Attributes {
	t.Helper()
	factory := &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}
	req, err := http.NewRequest(method, path, nil)
	require.NoError(t, err)
	info, err := factory.NewRequestInfo(req)
	require.NoError(t, err)
	require.True(t, info.IsResourceRequest)
	return k8sauthorizer.AttributesRecord{
		Verb:            info.Verb,
		Namespace:       info.Namespace,
		APIGroup:        info.APIGroup,
		APIVersion:      info.APIVersion,
		Resource:        info.Resource,
		Subresource:     info.Subresource,
		Name:            info.Name,
		ResourceRequest: info.IsResourceRequest,
		Path:            path,
	}
}

func newUnifiedUserSearchHandler(t *testing.T, unified, legacy resourcepb.ResourceIndexClient) *user.SearchHandler {
	t.Helper()
	cfg := &setting.Cfg{
		UnifiedStorage: map[string]setting.UnifiedStorageConfig{
			"users.iam.grafana.app": {DualWriterMode: rest.Mode5},
		},
	}
	dual := dualwrite.ProvideServiceForTests(cfg)
	client := resource.NewSearchClient(
		dualwrite.NewSearchAdapter(dual),
		iamv0.UserResourceInfo.GroupResource(),
		unified,
		legacy,
	)
	return user.NewSearchHandler(tracing.NewNoopTracerService(), client, cfg, nil)
}

func buildUserIndex(t *testing.T) resource.ResourceIndex {
	t.Helper()
	manifest := iamapis.LocalManifest()
	providers, err := resource.SearchFieldProviders(manifest.ManifestData)
	require.NoError(t, err)

	backend, err := unifiedsearch.NewBleveBackend(unifiedsearch.BleveOptions{
		Root:          t.TempDir(),
		FileThreshold: 100,
		SearchFields:  resource.NewSearchFieldsRegistry(nil, nil, providers),
	}, nil)
	require.NoError(t, err)
	t.Cleanup(backend.Stop)

	userGR := iamv0.UserResourceInfo.GroupResource()
	key := resource.NamespacedResource{Namespace: "default", Group: userGR.Group, Resource: userGR.Resource}
	index, err := backend.BuildIndex(t.Context(), key, 0, "test", func(resource.ResourceIndex) (int64, error) {
		return 0, nil
	}, nil, false, time.Time{}, 0)
	require.NoError(t, err)

	items := make([]*resource.BulkIndexItem, 0, 32)
	items = append(items, userIndexItem(key, 1, "ada-lovelace", "Ada Lovelace", "ada@example.com"))
	for i := 2; i <= 32; i++ {
		login := "user-" + strings.Repeat("n", 4) + "-" + string(rune('a'+(i%26)))
		items = append(items, userIndexItem(key, int64(i), login, "User "+login, login+"@example.com"))
	}
	require.NoError(t, index.BulkIndex(&resource.BulkIndexRequest{Items: items}))
	return index
}

func userIndexItem(key resource.NamespacedResource, rv int64, login, title, email string) *resource.BulkIndexItem {
	return &resource.BulkIndexItem{
		Action: resource.ActionIndex,
		Doc: &resource.IndexableDocument{
			RV:      rv,
			Name:    login,
			Title:   title,
			Created: 1_700_000_000_000,
			Key: &resourcepb.ResourceKey{
				Namespace: key.Namespace,
				Group:     key.Group,
				Resource:  key.Resource,
				Name:      login,
			},
			Fields: map[string]any{
				builders.USER_EMAIL: email,
				builders.USER_LOGIN: login,
				builders.USER_ROLE:  "Viewer",
			},
		},
	}
}

func userSearchRequest(ctx context.Context, query string) *http.Request {
	values := url.Values{}
	values.Set("query", query)
	values.Set("limit", "1")
	req := httptest.NewRequest(http.MethodGet, "/apis/iam.grafana.app/v0alpha1/namespaces/default/searchUsers?"+values.Encode(), nil)
	return req.WithContext(ctx)
}

func teamSearchRequest(ctx context.Context, query string) *http.Request {
	values := url.Values{}
	values.Set("query", query)
	values.Set("limit", "1")
	req := httptest.NewRequest(http.MethodGet, "/apis/iam.grafana.app/v0alpha1/namespaces/default/searchTeams?"+values.Encode(), nil)
	return req.WithContext(ctx)
}

type recordingSearchClient struct {
	resourcepb.ResourceIndexClient
	index     resource.ResourceIndex
	access    authlib.AccessClient
	queries   []string
	queryCost float64
	totalHits int64
	searchErr error
	resultErr *resourcepb.ErrorResult
}

func (c *recordingSearchClient) Search(ctx context.Context, in *resourcepb.ResourceSearchRequest, _ ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	query := ""
	if in != nil {
		query = in.Query
	}
	c.queries = append(c.queries, query)
	if c.index == nil {
		return &resourcepb.ResourceSearchResponse{}, nil
	}
	resp, err := c.index.Search(ctx, c.access, in, nil, resource.NewSearchStats("user-search-limit"))
	c.searchErr = err
	if resp != nil {
		c.queryCost = resp.QueryCost
		c.totalHits = resp.TotalHits
		c.resultErr = resp.Error
	}
	return resp, err
}

func wrappedLiteral(query string) string {
	if strings.HasPrefix(query, "*") && strings.HasSuffix(query, "*") && len(query) >= 2 {
		return query[1 : len(query)-1]
	}
	return query
}

func trimForMessage(value string) string {
	if len(value) <= 80 {
		return value
	}
	return value[:40] + "..." + value[len(value)-20:]
}

func errorResult(err *resourcepb.ErrorResult) string {
	if err == nil {
		return ""
	}
	return err.Message
}
