package user_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apis/iam/user"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	legacyuser "github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/legacysql/dualwrite"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const (
	hiddenLogin = "ada-hidden"
	hiddenEmail = "ada-hidden@example.com"
	hiddenName  = "Ada Hidden"
)

// failIfCalledSearchClient is the unified-storage side of the search router.
// Default dual-writer mode reads the legacy database, so a call here means the
// request never reached the code under test.
type failIfCalledSearchClient struct {
	resourcepb.ResourceIndexClient
	t *testing.T
}

func (c failIfCalledSearchClient) Search(context.Context, *resourcepb.ResourceSearchRequest, ...grpc.CallOption) (*resourcepb.ResourceSearchResponse, error) {
	c.t.Helper()
	c.t.Fatal("user search used unified storage; the default mode reads the legacy database")
	return nil, nil
}

func TestIntegrationLegacyUserSearchHiddenHitCount(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	cfg := setting.NewCfg()
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1
	cfg.AutoAssignOrgRole = "Viewer"
	cfg.HiddenUsers = map[string]struct{}{hiddenLogin: {}}

	store := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))
	sql := legacysql.NewDatabaseProvider(store)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), sql, cfgProvider)
	orgService, err := orgimpl.ProvideService(sql, cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		sql, orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	ctx := context.Background()
	createdOrg, err := orgService.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "Main"})
	require.NoError(t, err)
	for _, cmd := range []*legacyuser.CreateUserCommand{
		{Login: "org-admin", Email: "org-admin@example.com", Name: "Org Admin", OrgID: createdOrg.ID},
		{Login: "ada-visible", Email: "ada-visible@example.com", Name: "Ada Visible", OrgID: createdOrg.ID},
		{Login: hiddenLogin, Email: hiddenEmail, Name: hiddenName, OrgID: createdOrg.ID},
	} {
		_, err := userService.Create(ctx, cmd)
		require.NoError(t, err)
	}

	legacyClient := user.NewUserLegacySearchClient(orgService, tracing.InitializeTracerForTest(), cfg)
	// An unset users.iam.grafana.app dual-writer mode is legacy, which is what
	// the Kubernetes user API uses until an operator migrates the resource.
	searchClient := resource.NewSearchClient(
		dualwrite.NewSearchAdapter(dualwrite.ProvideServiceForTests(cfg)),
		iamv0.UserResourceInfo.GroupResource(),
		failIfCalledSearchClient{t: t},
		legacyClient,
	)
	handler := user.NewSearchHandler(tracing.InitializeTracerForTest(), searchClient, cfg, nil)

	orgAdmin := &legacyuser.SignedInUser{
		Login: "org-admin",
		OrgID: createdOrg.ID,
		Permissions: map[int64]map[string][]string{
			createdOrg.ID: {accesscontrol.ActionOrgUsersRead: {accesscontrol.ScopeUsersAll}},
		},
	}

	t.Run("exact hidden login does not change the hit count", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "query="+hiddenLogin+"&limit=50")
		require.Empty(t, resp.Hits)
		require.Zero(t, resp.TotalHits)
	})

	t.Run("exact hidden email does not change the hit count", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "query="+hiddenEmail+"&limit=50")
		require.Empty(t, resp.Hits)
		require.Zero(t, resp.TotalHits)
	})

	t.Run("exact hidden name does not change the hit count", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "query=Ada+Hidden&limit=50")
		require.Empty(t, resp.Hits)
		require.Zero(t, resp.TotalHits)
	})

	t.Run("shared prefix counts only visible matches", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "query=ada&limit=50")
		require.Equal(t, int64(1), resp.TotalHits)
		require.Len(t, resp.Hits, 1)
		require.Equal(t, "ada-visible", resp.Hits[0].Login)
	})

	t.Run("empty query counts only visible users", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "limit=50")
		require.Equal(t, int64(2), resp.TotalHits)
		require.Len(t, resp.Hits, 2)
		for _, hit := range resp.Hits {
			require.NotEqual(t, hiddenLogin, hit.Login)
		}
	})

	t.Run("paged query reports the full visible count", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "limit=1&page=1")
		require.Equal(t, int64(2), resp.TotalHits)
		require.Len(t, resp.Hits, 1)
		require.NotEqual(t, hiddenLogin, resp.Hits[0].Login)
	})

	t.Run("visible login is still returned", func(t *testing.T) {
		resp := searchUsers(t, handler, orgAdmin, "query=ada-visible&limit=50")
		require.Equal(t, int64(1), resp.TotalHits)
		require.Len(t, resp.Hits, 1)
		require.Equal(t, "ada-visible", resp.Hits[0].Login)
	})

	t.Run("grafana server admin still sees the hidden account", func(t *testing.T) {
		admin := &legacyuser.SignedInUser{
			Login:          "org-admin",
			OrgID:          createdOrg.ID,
			IsGrafanaAdmin: true,
			Permissions: map[int64]map[string][]string{
				createdOrg.ID: {accesscontrol.ActionOrgUsersRead: {accesscontrol.ScopeUsersAll}},
			},
		}
		resp := searchUsers(t, handler, admin, "query="+hiddenLogin+"&limit=50")
		require.Equal(t, int64(1), resp.TotalHits)
		require.Len(t, resp.Hits, 1)
		require.Equal(t, hiddenLogin, resp.Hits[0].Login)
	})

	t.Run("hidden account can still find itself", func(t *testing.T) {
		self := &legacyuser.SignedInUser{
			Login: hiddenLogin,
			OrgID: createdOrg.ID,
			Permissions: map[int64]map[string][]string{
				createdOrg.ID: {accesscontrol.ActionOrgUsersRead: {accesscontrol.ScopeUsersAll}},
			},
		}
		resp := searchUsers(t, handler, self, "query="+hiddenLogin+"&limit=50")
		require.Equal(t, int64(1), resp.TotalHits)
		require.Len(t, resp.Hits, 1)
		require.Equal(t, hiddenLogin, resp.Hits[0].Login)
	})
}

func searchUsers(t *testing.T, handler *user.SearchHandler, requester identity.Requester, rawQuery string) iamv0.GetSearchUsersResponse {
	t.Helper()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/apis/iam.grafana.app/v0alpha1/namespaces/default/searchUsers?"+rawQuery, nil)
	req = req.WithContext(identity.WithRequester(req.Context(), requester))
	handler.DoSearch(rr, req)
	require.Equal(t, 200, rr.Code, rr.Body.String())

	var resp iamv0.GetSearchUsersResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	return resp
}
