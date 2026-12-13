package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	badger "github.com/dgraph-io/badger/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	authlib "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	sdkresource "github.com/grafana/grafana-app-sdk/resource"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	grafanauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/search"

	quotasv0alpha1 "github.com/grafana/grafana/apps/quotas/pkg/apis/quotas/v0alpha1"
)

const (
	usageNamespace = "default"
	usageOrgID     = int64(1)

	secretGroup    = "secret.grafana.app"
	secretResource = "securevalues"
	secretCount    = 4

	advisorGroup    = "advisor.grafana.app"
	advisorResource = "checks"
	advisorCount    = 7

	dashboardGroup    = "dashboard.grafana.app"
	dashboardResource = "dashboards"
	dashboardCount    = 2
)

// TestQuotaUsageDoesNotDiscloseUnlistedKinds stores objects of three kinds and
// asks the quota usage route, as a signed-in viewer, for each kind.
//
// The viewer may list dashboards. The product's permission mapper does not
// grant that viewer list on secure values or advisor checks. The usage
// response must not report the stored count of a kind the caller cannot list,
// and must still report the stored count of a kind they can list. An
// administrator who holds list permission for the restricted kinds still
// receives those counts. The same property is required of GetQuotaUsage, which
// is the count the route forwards.
func TestQuotaUsageDoesNotDiscloseUnlistedKinds(t *testing.T) {
	mapper := rbac.NewMapperRegistry()
	viewer := newUsageRequester(identity.RoleViewer, map[string][]string{
		"dashboards:read": {"dashboards:uid:*"},
	})
	admin := newUsageRequester(identity.RoleAdmin, map[string][]string{
		"dashboards:read":          {"dashboards:uid:*"},
		"secret.securevalues:read": {"secret.securevalues:uid:*"},
		"advisor.checks:read":      {"advisor.checks:uid:*"},
	})

	require.True(t, callerCanList(mapper, viewer, dashboardGroup, dashboardResource))
	require.False(t, callerCanList(mapper, viewer, secretGroup, secretResource))
	require.False(t, callerCanList(mapper, viewer, advisorGroup, advisorResource))
	require.True(t, callerCanList(mapper, admin, secretGroup, secretResource))
	require.True(t, callerCanList(mapper, admin, advisorGroup, advisorResource))

	viewerCtx := identity.WithRequester(context.Background(), viewer)
	adminCtx := identity.WithRequester(context.Background(), admin)

	// The quotas route is authorized as a list on quotas.grafana.app. The
	// org-role authorizer allows that list for every viewer. The kind being
	// counted is only a query parameter and is not part of that decision.
	usageAttr := attributesFor(t, http.MethodGet, "/apis/quotas.grafana.app/v0alpha1/namespaces/"+usageNamespace+"/usage")
	require.Equal(t, utils.VerbList, usageAttr.GetVerb())
	require.Equal(t, "usage", usageAttr.GetResource())
	require.Equal(t, "quotas.grafana.app", usageAttr.GetAPIGroup())
	decision, _, err := usageAuthorizer().Authorize(viewerCtx, usageAttr)
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)

	handler, srv, access := newUsageStack(t)
	seedKind(t, srv, adminCtx, secretGroup, secretResource, "SecureValue", secretCount)
	seedKind(t, srv, adminCtx, advisorGroup, advisorResource, "Check", advisorCount)
	seedKind(t, srv, adminCtx, dashboardGroup, dashboardResource, "Dashboard", dashboardCount)
	// Match production: the storage access client allows kinds that are not on
	// its RBAC allow-list before it asks the underlying permission client.
	// Secure values and advisor checks are not on that list.
	access.set(resource.NewAuthzLimitedClient(newKindAccessClient(), resource.AuthzOptions{
		Registry: prometheus.NewRegistry(),
	}))

	assertRouteCount(t, handler, adminCtx, secretGroup, secretResource, secretCount, true)
	assertRouteCount(t, handler, adminCtx, advisorGroup, advisorResource, advisorCount, true)
	assertRouteCount(t, handler, adminCtx, dashboardGroup, dashboardResource, dashboardCount, true)
	assertRouteCount(t, handler, viewerCtx, dashboardGroup, dashboardResource, dashboardCount, true)
	assertRouteCount(t, handler, viewerCtx, secretGroup, secretResource, secretCount, false)
	assertRouteCount(t, handler, viewerCtx, advisorGroup, advisorResource, advisorCount, false)

	assertRPCCount(t, srv, adminCtx, secretGroup, secretResource, secretCount, true)
	assertRPCCount(t, srv, adminCtx, advisorGroup, advisorResource, advisorCount, true)
	assertRPCCount(t, srv, viewerCtx, dashboardGroup, dashboardResource, dashboardCount, true)
	assertRPCCount(t, srv, viewerCtx, secretGroup, secretResource, secretCount, false)
	assertRPCCount(t, srv, viewerCtx, advisorGroup, advisorResource, advisorCount, false)
}

func newUsageRequester(role identity.RoleType, permissions map[string][]string) *identity.StaticRequester {
	return &identity.StaticRequester{
		Type:      authlib.TypeUser,
		UserID:    42,
		UserUID:   "user-42",
		OrgID:     usageOrgID,
		OrgRole:   role,
		Namespace: usageNamespace,
		Permissions: map[int64]map[string][]string{
			usageOrgID: permissions,
		},
	}
}

// callerCanList applies the nameless-list rule from rbac.Service.checkPermissionWithMapping:
// list is allowed when the mapper has a list action and the caller holds that action.
func callerCanList(reg rbac.MapperRegistry, user identity.Requester, group, res string) bool {
	mapping, ok := reg.Get(group, res, "")
	if !ok {
		return false
	}
	action, ok := mapping.Action(utils.VerbList)
	if !ok {
		return false
	}
	scopes := user.GetPermissions()[action]
	if mapping.Scope("") == "*" {
		for _, scope := range scopes {
			if scope == "*" {
				return true
			}
		}
		return false
	}
	return len(scopes) > 0
}

func usageAuthorizer() *grafanauthorizer.GrafanaAuthorizer {
	authz := grafanauthorizer.NewGrafanaBuiltInSTAuthorizer()
	authz.Register(schema.GroupVersion{Group: "quotas.grafana.app", Version: "v0alpha1"}, grafanauthorizer.NewRoleAuthorizer())
	return authz
}

func attributesFor(t *testing.T, method, path string) authorizer.Attributes {
	t.Helper()
	factory := &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString(),
	}
	req, err := http.NewRequest(method, path, nil)
	require.NoError(t, err)
	info, err := factory.NewRequestInfo(req)
	require.NoError(t, err)
	return authorizer.AttributesRecord{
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

func newKindAccessClient() authlib.AccessClient {
	return accesscontrol.NewLegacyAccessClient(
		acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		accesscontrol.ResourceAuthorizerOptions{Resource: dashboardResource},
		accesscontrol.ResourceAuthorizerOptions{
			Resource: secretResource,
			Mapping: map[string]string{
				utils.VerbGet:    "secret.securevalues:read",
				utils.VerbList:   "secret.securevalues:read",
				utils.VerbCreate: "secret.securevalues:create",
			},
		},
		accesscontrol.ResourceAuthorizerOptions{
			Resource: advisorResource,
			Mapping: map[string]string{
				utils.VerbGet:    "advisor.checks:read",
				utils.VerbList:   "advisor.checks:read",
				utils.VerbCreate: "advisor.checks:create",
			},
		},
	)
}

func newUsageStack(t *testing.T) (*QuotasHandler, resource.ResourceServer, *switchingAccessClient) {
	t.Helper()

	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true).WithLogger(nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	kv := resource.NewBadgerKV(db)
	backend, err := resource.NewKVStorageBackend(resource.KVBackendOptions{KvStore: kv, Holder: "quota-usage-test"})
	require.NoError(t, err)

	cfg := setting.NewCfg()
	cfg.EnableSearch = true
	cfg.IndexFileThreshold = 1000
	cfg.IndexPath = t.TempDir()
	cfg.DataPath = t.TempDir()
	searchOpts, err := search.NewSearchOptions(cfg, &resource.TestDocumentBuilderSupplier{
		GroupsResources: map[string]string{
			secretGroup:    secretResource,
			advisorGroup:   advisorResource,
			dashboardGroup: dashboardResource,
		},
	}, nil, nil, nil)
	require.NoError(t, err)

	overridesPath := filepath.Join(t.TempDir(), "overrides.yaml")
	require.NoError(t, os.WriteFile(overridesPath, []byte(`overrides:
  default:
    quotas:
      secret.grafana.app/securevalues:
        limit: 40
      advisor.grafana.app/checks:
        limit: 70
      dashboard.grafana.app/dashboards:
        limit: 20
`), 0o644))
	overridesSvc, err := resource.NewOverridesService(t.Context(), log.NewNopLogger(), prometheus.NewRegistry(), tracing.NewNoopTracerService(), resource.ReloadOptions{
		FilePath: overridesPath,
	})
	require.NoError(t, err)

	access := &switchingAccessClient{inner: authlib.FixedAccessClient(true)}
	srv, err := resource.NewResourceServer(resource.ResourceServerOptions{
		Backend:          backend,
		Search:           searchOpts,
		OverridesService: overridesSvc,
		AccessClient:     access,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Stop(stopCtx)
	})

	handler := NewQuotasHandler(&QuotasAppConfig{ResourceClient: resource.NewLocalResourceClient(srv)})
	return handler, srv, access
}

type switchingAccessClient struct {
	mu    sync.Mutex
	inner authlib.AccessClient
}

func (s *switchingAccessClient) set(inner authlib.AccessClient) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner = inner
}

func (s *switchingAccessClient) current() authlib.AccessClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner
}

func (s *switchingAccessClient) Check(ctx context.Context, id authlib.AuthInfo, req authlib.CheckRequest, folder string) (authlib.CheckResponse, error) {
	return s.current().Check(ctx, id, req, folder)
}

func (s *switchingAccessClient) Compile(ctx context.Context, id authlib.AuthInfo, req authlib.ListRequest) (authlib.ItemChecker, authlib.Zookie, error) {
	return s.current().Compile(ctx, id, req)
}

func (s *switchingAccessClient) BatchCheck(ctx context.Context, id authlib.AuthInfo, req authlib.BatchCheckRequest) (authlib.BatchCheckResponse, error) {
	return s.current().BatchCheck(ctx, id, req)
}

func seedKind(t *testing.T, srv resource.ResourceServer, ctx context.Context, group, res, kind string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("%s-%d", res, i)
		value := fmt.Sprintf(`{"apiVersion":"%s/v0alpha1","kind":"%s","metadata":{"name":"%s","namespace":"%s"},"spec":{"title":"%s"}}`, group, kind, name, usageNamespace, name)
		created, err := srv.Create(ctx, &resourcepb.CreateRequest{
			Key: &resourcepb.ResourceKey{
				Namespace: usageNamespace,
				Group:     group,
				Resource:  res,
				Name:      name,
			},
			Value: []byte(value),
		})
		require.NoError(t, err)
		require.Nilf(t, created.Error, "create %s/%s/%s: %s", group, res, name, created.GetError().GetMessage())
	}
}

func assertRouteCount(t *testing.T, handler *QuotasHandler, ctx context.Context, group, res string, stored int64, allowed bool) {
	t.Helper()
	endpoint := fmt.Sprintf("http://localhost/apis/quotas.grafana.app/v0alpha1/namespaces/%s/usage?group=%s&resource=%s", usageNamespace, url.QueryEscape(group), url.QueryEscape(res))
	parsed, err := url.Parse(endpoint)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	callErr := handler.GetQuota(ctx, recorder, &app.CustomRouteRequest{
		URL:    parsed,
		Method: http.MethodGet,
		ResourceIdentifier: sdkresource.FullIdentifier{
			Namespace: usageNamespace,
			Group:     "quotas.grafana.app",
			Version:   "v0alpha1",
		},
	})

	var body quotasv0alpha1.GetUsageResponse
	decodeErr := json.Unmarshal(recorder.Body.Bytes(), &body)
	success := callErr == nil && decodeErr == nil && (recorder.Code == 0 || recorder.Code == http.StatusOK)
	if allowed {
		require.NoError(t, callErr)
		require.NoError(t, decodeErr)
		require.Equal(t, group, body.Group)
		require.Equal(t, res, body.Resource)
		require.Equal(t, stored, body.Usage, "caller who can list %s/%s did not receive the stored count", group, res)
		return
	}
	disclosed := success && body.Group == group && body.Resource == res && body.Usage == stored
	require.False(t, disclosed, "caller who cannot list %s/%s learned that %d objects are stored", group, res, stored)
}

func assertRPCCount(t *testing.T, srv resource.ResourceServer, ctx context.Context, group, res string, stored int64, allowed bool) {
	t.Helper()
	rsp, err := srv.GetQuotaUsage(ctx, &resourcepb.QuotaUsageRequest{
		Key: &resourcepb.ResourceKey{
			Namespace: usageNamespace,
			Group:     group,
			Resource:  res,
		},
	})
	require.NoError(t, err)
	require.NotNil(t, rsp)
	if allowed {
		require.Nil(t, rsp.Error)
		require.Equal(t, stored, rsp.Usage, "caller who can list %s/%s did not receive the stored count", group, res)
		return
	}
	if rsp.Error == nil {
		require.NotEqual(t, stored, rsp.Usage, "caller who cannot list %s/%s learned that %d objects are stored", group, res, stored)
	}
}
