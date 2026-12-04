package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apiserver/pkg/admission"
	k8sauthorizer "k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/grafana/grafana/pkg/api/routing"
	common "github.com/grafana/grafana/pkg/apimachinery/apis/common/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/dashboardimport"
	dashboardimportapi "github.com/grafana/grafana/pkg/services/dashboardimport/api"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardservice "github.com/grafana/grafana/pkg/services/dashboards/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/web/webtest"

	authtypes "github.com/grafana/authlib/types"
	dashv1 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v1"
)

// These tests pin the dashboard quota check to the caller's organization.
// They fail while Count lists every organization and aborts on the first stats error.

const (
	quotaOrgLimit    int64 = 100
	quotaGlobalLimit int64 = -1
)

type statsMode int

const (
	statsOK statsMode = iota
	statsFailOthers
	statsBlockOthers
	statsFailCaller
)

type recordingStats struct {
	client.K8sHandler
	calls  []int64
	caller int64
	counts map[int64]int64
	mode   statsMode
}

func (s *recordingStats) GetStats(ctx context.Context, orgID int64) (*resourcepb.ResourceStatsResponse, error) {
	s.calls = append(s.calls, orgID)
	if orgID != s.caller {
		switch s.mode {
		case statsFailOthers:
			return nil, errors.New("stats failed for an unrelated organization")
		case statsBlockOthers:
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	if orgID == s.caller && s.mode == statsFailCaller {
		return nil, errors.New("stats failed for the caller organization")
	}
	count := s.counts[orgID]
	return &resourcepb.ResourceStatsResponse{
		Stats: []*resourcepb.ResourceStatsResponse_Stats{{Count: count}},
	}, nil
}

func (s *recordingStats) GetWithPreferredAPIVersion(context.Context, string, int64, metav1.GetOptions, string, ...string) (*unstructured.Unstructured, error) {
	return nil, errors.New("unused")
}

func (s *recordingStats) orgIDs() []int64 {
	return append([]int64(nil), s.calls...)
}

type quotaScanEnv struct {
	t         *testing.T
	callerOrg int64
	orgs      []*org.OrgDTO
	stats     *recordingStats
	quota     quota.Service
	builder   *DashboardsAPIBuilder
}

func newQuotaScanEnv(t *testing.T, enabled bool, mode statsMode, counts map[int64]int64) *quotaScanEnv {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.Quota.Enabled = enabled
	cfg.Quota.Org.Dashboard = quotaOrgLimit
	cfg.Quota.Global.Dashboard = quotaGlobalLimit

	store := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaSvc := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(store), cfgProvider)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaSvc)
	require.NoError(t, err)

	for _, name := range []string{"quota-scan-org-a", "quota-scan-org-b"} {
		_, err := orgSvc.CreateWithMember(context.Background(), &org.CreateOrgCommand{Name: name, UserID: 1})
		require.NoError(t, err)
	}
	orgs, err := orgSvc.Search(context.Background(), &org.SearchOrgsQuery{})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(orgs), 2, "the database must contain the caller's org and an unrelated org, got %#v", orgs)

	caller := orgs[0].ID
	stats := &recordingStats{caller: caller, counts: counts, mode: mode}
	dashSvc, err := dashboardservice.ProvideDashboardServiceImpl(
		cfg,
		store,
		featuremgmt.WithFeatures(),
		nil,
		actest.FakeAccessControl{},
		nil,
		&foldertest.FakeService{},
		prometheus.NewRegistry(),
		quotaSvc,
		orgSvc,
		nil,
		nil,
		nil,
		nil,
		stats,
	)
	require.NoError(t, err)

	return &quotaScanEnv{
		t:         t,
		callerOrg: caller,
		orgs:      orgs,
		stats:     stats,
		quota:     quotaSvc,
		builder: &DashboardsAPIBuilder{
			dashboardService: dashSvc,
			QuotaService:     quotaSvc,
		},
	}
}

func (e *quotaScanEnv) sessionUser(role org.RoleType, permissions map[string][]string) *user.SignedInUser {
	e.t.Helper()
	ns := authtypes.OrgNamespaceFormatter(e.callerOrg)
	ident := &authn.Identity{
		ID:        "1",
		Type:      authtypes.TypeUser,
		OrgID:     e.callerOrg,
		Namespace: ns,
		Login:     "quota-scan-user",
		OrgRoles:  map[int64]org.RoleType{e.callerOrg: role},
		Permissions: map[int64]map[string][]string{
			e.callerOrg: permissions,
		},
	}
	require.NoError(e.t, sync.AccessClaimsHook(context.Background(), ident, nil))
	return ident.SignedInUser()
}

func (e *quotaScanEnv) createDashboard(ctx context.Context, usr *user.SignedInUser) error {
	e.t.Helper()
	obj := &dashv1.Dashboard{
		TypeMeta: metav1.TypeMeta{APIVersion: dashv1.APIVERSION, Kind: "Dashboard"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "editor-dash",
			Namespace: usr.GetNamespace(),
		},
		Spec: common.Unstructured{Object: map[string]any{"title": "Editor dashboard"}},
	}
	ctx = identity.WithRequester(ctx, usr)
	return e.builder.Validate(ctx, admission.NewAttributesRecord(
		obj,
		nil,
		dashv1.DashboardResourceInfo.GroupVersionKind(),
		usr.GetNamespace(),
		obj.Name,
		dashv1.DashboardResourceInfo.GroupVersionResource(),
		"",
		admission.Create,
		nil,
		false,
		usr,
	), nil)
}

func (e *quotaScanEnv) requireOnlyCallerStats() {
	e.t.Helper()
	require.NotEmpty(e.t, e.stats.orgIDs(), "quota check did not count the caller's dashboards")
	for _, id := range e.stats.orgIDs() {
		require.Equal(e.t, e.callerOrg, id, "quota check requested stats for organization %d while admitting a create in organization %d; orgs=%v calls=%v", id, e.callerOrg, orgIDs(e.orgs), e.stats.orgIDs())
	}
}

func orgIDs(orgs []*org.OrgDTO) []int64 {
	ids := make([]int64, 0, len(orgs))
	for _, o := range orgs {
		ids = append(ids, o.ID)
	}
	return ids
}

func TestDashboardQuotaSignedInViewerReachesCreateAuthorization(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsOK, nil)
	usr := env.sessionUser(org.RoleViewer, map[string][]string{
		dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsAll},
	})
	ctx := identity.WithRequester(context.Background(), usr)
	chain := authorizer.NewGrafanaBuiltInSTAuthorizer()
	chain.Register(dashv1.DashboardResourceInfo.GroupVersion(), env.builder.GetAuthorizer())

	decision, reason, err := chain.Authorize(ctx, k8sauthorizer.AttributesRecord{
		User:            usr,
		Verb:            "create",
		Namespace:       usr.GetNamespace(),
		APIGroup:        dashv1.DashboardResourceInfo.GroupVersion().Group,
		APIVersion:      dashv1.DashboardResourceInfo.GroupVersion().Version,
		Resource:        dashv1.DASHBOARD_RESOURCE,
		Name:            "editor-dash",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, k8sauthorizer.DecisionAllow, decision, "reason: %s", reason)
}

func TestDashboardQuotaCreateDoesNotScanOtherOrganizations(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsOK, map[int64]int64{})
	usr := env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	})
	require.NoError(t, env.createDashboard(context.Background(), usr))
	env.requireOnlyCallerStats()
}

func TestDashboardQuotaCreateIgnoresUnrelatedOrganizationStatsFailure(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsFailOthers, map[int64]int64{})
	usr := env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	})
	err := env.createDashboard(context.Background(), usr)
	require.NoError(t, err)
	env.requireOnlyCallerStats()
}

func TestDashboardQuotaCreateDoesNotWaitOnUnrelatedOrganization(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsBlockOthers, map[int64]int64{})
	usr := env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	err := env.createDashboard(ctx, usr)
	elapsed := time.Since(started)
	require.NoError(t, err)
	require.Less(t, elapsed, 500*time.Millisecond)
	env.requireOnlyCallerStats()
}

func TestDashboardQuotaCreateStillEnforcesCallerOrgLimit(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsOK, nil)
	env.stats.counts = map[int64]int64{env.callerOrg: quotaOrgLimit}
	usr := env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	})
	err := env.createDashboard(context.Background(), usr)
	require.Error(t, err)
	require.Contains(t, err.Error(), dashboards.ErrQuotaReached.Error())
	env.requireOnlyCallerStats()
}

func TestDashboardQuotaCreateStillFailsWhenCallerStatsFail(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsFailCaller, nil)
	usr := env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	})
	err := env.createDashboard(context.Background(), usr)
	require.Error(t, err)
	require.NotContains(t, err.Error(), dashboards.ErrQuotaReached.Error())
}

func TestDashboardQuotaDisabledCreateDoesNotCount(t *testing.T) {
	env := newQuotaScanEnv(t, false, statsFailOthers, nil)
	usr := env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	})
	require.NoError(t, env.createDashboard(context.Background(), usr))
	require.Empty(t, env.stats.orgIDs())
}

func TestDashboardQuotaImportDoesNotScanOtherOrganizations(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsFailOthers, nil)
	imported := &importStub{}
	api := dashboardimportapi.New(imported, env.quota, nil, acimpl.ProvideAccessControl(featuremgmt.WithFeatures()), featuremgmt.WithFeatures())
	routeRegister := routing.NewRouteRegister()
	api.RegisterAPIEndpoints(routeRegister)
	server := webtest.NewServer(t, routeRegister)

	body, err := json.Marshal(dashboardimport.ImportDashboardRequest{Dashboard: simplejson.New()})
	require.NoError(t, err)
	req := server.NewPostRequest("/api/dashboards/import", bytes.NewReader(body))
	webtest.RequestWithSignedInUser(req, env.sessionUser(org.RoleEditor, map[string][]string{
		dashboards.ActionDashboardsCreate: {dashboards.ScopeDashboardsAll},
	}))
	resp, err := server.SendJSON(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, imported.called)
	env.requireOnlyCallerStats()
}

func TestDashboardQuotaImportViewerDoesNotCount(t *testing.T) {
	env := newQuotaScanEnv(t, true, statsFailOthers, nil)
	imported := &importStub{}
	api := dashboardimportapi.New(imported, env.quota, nil, acimpl.ProvideAccessControl(featuremgmt.WithFeatures()), featuremgmt.WithFeatures())
	routeRegister := routing.NewRouteRegister()
	api.RegisterAPIEndpoints(routeRegister)
	server := webtest.NewServer(t, routeRegister)

	body, err := json.Marshal(dashboardimport.ImportDashboardRequest{Dashboard: simplejson.New()})
	require.NoError(t, err)
	req := server.NewPostRequest("/api/dashboards/import", bytes.NewReader(body))
	webtest.RequestWithSignedInUser(req, env.sessionUser(org.RoleViewer, map[string][]string{
		dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsAll},
	}))
	resp, err := server.SendJSON(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.False(t, imported.called)
	require.Empty(t, env.stats.orgIDs())
}

func TestDashboardQuotaReadDoesNotScanOtherOrganizations(t *testing.T) {
	const wantUsed int64 = 7
	env := newQuotaScanEnv(t, true, statsFailOthers, nil)
	env.stats.counts = map[int64]int64{env.callerOrg: wantUsed}
	quotas, err := env.quota.GetQuotasByScope(context.Background(), quota.OrgScope, env.callerOrg)
	require.NoError(t, err)
	var used int64
	var found bool
	for _, q := range quotas {
		if q.Target == string(dashboards.QuotaTarget) && q.Scope == string(quota.OrgScope) {
			used = q.Used
			found = true
		}
	}
	require.True(t, found)
	require.Equal(t, wantUsed, used)
	env.requireOnlyCallerStats()
}

type importStub struct {
	called bool
}

func (s *importStub) ImportDashboard(context.Context, *dashboardimport.ImportDashboardRequest) (*dashboardimport.ImportDashboardResponse, error) {
	s.called = true
	return &dashboardimport.ImportDashboardResponse{}, nil
}

func (s *importStub) InterpolateDashboard(context.Context, *dashboardimport.ImportDashboardRequest) (*simplejson.Json, error) {
	return simplejson.New(), nil
}
