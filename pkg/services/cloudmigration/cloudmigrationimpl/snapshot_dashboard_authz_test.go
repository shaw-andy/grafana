package cloudmigrationimpl

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/fullstorydev/grpchan/inprocgrpc"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	authenticatorfactory "k8s.io/apiserver/pkg/authentication/authenticatorfactory"
	"k8s.io/apiserver/pkg/authentication/request/union"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	k8sfilters "k8s.io/apiserver/pkg/endpoints/filters"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/rest"

	authnlib "github.com/grafana/authlib/authn"
	authzlib "github.com/grafana/authlib/authz"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"

	dashboardv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	grafanafilters "github.com/grafana/grafana/pkg/apiserver/endpoints/filters"
	grafanaresponsewriter "github.com/grafana/grafana/pkg/apiserver/endpoints/responsewriter"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	grafanaauthenticator "github.com/grafana/grafana/pkg/services/apiserver/auth/authenticator"
	grafanaauthorizer "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	grafanaapiserveroptions "github.com/grafana/grafana/pkg/services/apiserver/options"
	"github.com/grafana/grafana/pkg/services/cloudmigration"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardservice "github.com/grafana/grafana/pkg/services/dashboards/service"
	dashboardclient "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/search/sort"
	secretsfakes "github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	grafanauser "github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	visibleDashboardUID = "visible-dash"
	privateDashboardUID = "private-dash"
	publicFolderUID     = "public-folder"
	privateFolderUID    = "private-folder"
	visibleQueryMarker  = "visible-dashboard-query"
	privateQueryMarker  = "private-dashboard-query"

	visibleDatasourceUID    = "visible-ds"
	restrictedDatasourceUID = "restricted-ds"
	restrictedSecretMarker  = "placeholder"
)

// TestMigrationSnapshotExportsDashboardsOutsideCallerFolderAccess builds a
// dashboard snapshot the way CreateSnapshot does. The context has no requester,
// because the snapshot goroutine keeps only the trace span, and the list goes
// through the loopback client. A caller who can migrate and can read one folder
// must not receive a dashboard from another folder, including the query stored
// on it. The dashboard they can read must still be exported.
func TestMigrationSnapshotExportsDashboardsOutsideCallerFolderAccess(t *testing.T) {
	caller := migrationCaller()
	svc := &Service{
		log:              log.New("cloudmigration.test"),
		cfg:              &setting.Cfg{},
		tracer:           tracing.InitializeTracerForTest(),
		dashboardService: dashboardServiceListingThroughLoopback(t, caller),
		folderService:    &foldertest.FakeService{},
	}

	// CreateSnapshot builds the snapshot on a background context that does not
	// carry the signed-in user. The user is only an argument.
	data, err := svc.getMigrationDataJSON(context.Background(), caller, cloudmigration.ResourceTypes{
		cloudmigration.DashboardDataType: {},
	})
	require.NoError(t, err)

	encoded, err := json.Marshal(data.Items)
	require.NoError(t, err)
	body := string(encoded)

	require.Contains(t, body, visibleDashboardUID)
	require.Contains(t, body, visibleQueryMarker)
	require.NotContains(t, body, privateDashboardUID)
	require.NotContains(t, body, privateQueryMarker)
}

// TestMigrationSnapshotExportsDatasourcesOutsideCallerAccess covers the same
// snapshot builder. Requesting dashboards also requires datasources, and the
// datasource command lists every datasource in the organization. A datasource
// the caller cannot read, including its decrypted secure JSON, must stay out.
// A datasource they can read must still be exported.
func TestMigrationSnapshotExportsDatasourcesOutsideCallerAccess(t *testing.T) {
	sqlStore := sqlstore.NewTestStore(t)
	dsStore := datasourceservice.CreateStore(sqlStore, log.New("datasource.test"))
	ctx := context.Background()

	_, err := dsStore.AddDataSource(ctx, &datasources.AddDataSourceCommand{
		OrgID: 1,
		Name:  "visible",
		UID:   visibleDatasourceUID,
		Type:  "prometheus",
		URL:   "http://visible.example",
	})
	require.NoError(t, err)
	_, err = dsStore.AddDataSource(ctx, &datasources.AddDataSourceCommand{
		OrgID: 1,
		Name:  "restricted",
		UID:   restrictedDatasourceUID,
		Type:  "prometheus",
		URL:   "http://restricted.example",
		// Stored the way AddDataSource persists encrypted secure JSON. The
		// value is an obvious placeholder, not a credential.
		EncryptedSecureJsonData: map[string][]byte{"token": []byte(restrictedSecretMarker)},
	})
	require.NoError(t, err)

	caller := migrationCaller()
	svc := &Service{
		log:            log.New("cloudmigration.test"),
		cfg:            &setting.Cfg{},
		tracer:         tracing.InitializeTracerForTest(),
		dsService:      &datasourceservice.Service{SQLStore: dsStore},
		secretsService: secretsfakes.NewFakeSecretsService(),
	}

	cmds, err := svc.getDataSourceCommands(ctx, caller)
	require.NoError(t, err)

	encoded, err := json.Marshal(cmds)
	require.NoError(t, err)
	body := string(encoded)

	require.Contains(t, body, visibleDatasourceUID)
	require.NotContains(t, body, restrictedDatasourceUID)
	require.NotContains(t, body, restrictedSecretMarker)
}

func migrationCaller() *grafanauser.SignedInUser {
	return &grafanauser.SignedInUser{
		UserID:    42,
		UserUID:   "migrator-user",
		OrgID:     1,
		OrgRole:   identity.RoleViewer,
		Login:     "migrator",
		Name:      "migrator",
		Namespace: types.OrgNamespaceFormatter(1),
		Permissions: map[int64]map[string][]string{
			1: {
				cloudmigration.ActionMigrate: {""},
				dashboards.ActionDashboardsRead: {
					dashboards.ScopeDashboardsPrefix + visibleDashboardUID,
				},
				// Folder view grants dashboard read on that folder through the
				// dashboard action sets, the same way a folder VIEW permission does.
				"dashboards:view": {folder.ScopeFoldersPrefix + publicFolderUID},
				"folders:view":    {folder.ScopeFoldersPrefix + publicFolderUID},
				folder.ActionFoldersRead: {
					folder.ScopeFoldersPrefix + publicFolderUID,
				},
				datasources.ActionRead: {
					datasources.ScopeProvider.GetResourceScopeUID(visibleDatasourceUID),
				},
			},
		},
		// Session users receive these delegated permissions from AccessClaimsHook
		// so the API server can authorize the list and then check the user.
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
}

func dashboardServiceListingThroughLoopback(t *testing.T, caller *grafanauser.SignedInUser) dashboards.DashboardService {
	t.Helper()

	cfg := &setting.Cfg{}
	k8sClient := dashboardclient.NewK8sClientWithFallback(
		cfg,
		restConfigProvider{cfg: loopbackConfig(t, caller)},
		&usertest.FakeUserService{},
		nil,
		sort.Service{},
		nil,
		prometheus.NewRegistry(),
		featuremgmt.WithFeatures(),
	)

	svc := &dashboardservice.DashboardServiceImpl{}
	setUnexported(svc, "k8sclient", k8sClient)
	return svc
}

type restConfigProvider struct {
	cfg *rest.Config
}

func (p restConfigProvider) GetRestConfig(_ context.Context) (*rest.Config, error) {
	return p.cfg, nil
}

func loopbackConfig(t *testing.T, caller *grafanauser.SignedInUser) *rest.Config {
	t.Helper()

	// Generated at runtime, the same way the apiserver fills LoopbackClientConfig.
	// It is not a credential that belongs in source.
	token := uuid.NewString()
	audiences := authenticator.Audiences{"grafana"}
	tokenAuth := authenticatorfactory.NewFromTokens(map[string]*user.DefaultInfo{
		token: {
			Name:   user.APIServerUser,
			UID:    "loopback",
			Groups: []string{user.AllAuthenticated, user.SystemPrivilegedGroup},
		},
	}, audiences)
	// AuthorizeClientBearerToken tries the loopback token before the Grafana
	// identity authenticator. An identity already on the request still wins
	// inside WithRequester, which returns before replacing it.
	authn := union.New(tokenAuth, grafanaauthenticator.NewAuthenticator())

	ga := grafanaauthorizer.NewGrafanaBuiltInSTAuthorizer()
	ga.Register(
		schema.GroupVersion{Group: dashboardv0.GROUP, Version: dashboardv0.VERSION},
		grafanaauthorizer.NewServiceAuthorizer(),
	)

	access := newDashboardAccessClient(t, caller)
	list := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/dashboards") {
			http.Error(w, "unexpected path "+r.URL.RequestURI(), http.StatusNotFound)
			return
		}
		stored := []storedDashboard{
			{uid: visibleDashboardUID, folder: publicFolderUID, title: "Visible", query: visibleQueryMarker},
			{uid: privateDashboardUID, folder: privateFolderUID, title: "Private", query: privateQueryMarker},
		}
		kept, err := authorizeDashboardList(r.Context(), access, stored)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		list := &unstructured.UnstructuredList{}
		list.SetAPIVersion(dashboardv0.GROUP + "/" + dashboardv0.VERSION)
		list.SetKind("DashboardList")
		list.Items = kept
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(list); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	var handler http.Handler = list
	handler = grafanafilters.WithRequester(handler)
	handler = withAuthorizer(handler, ga)
	handler = k8sfilters.WithAuthentication(handler, authn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}), audiences, nil)
	handler = k8sfilters.WithRequestInfo(handler, &request.RequestInfoFactory{
		APIPrefixes:          sets.NewString("apis"),
		GrouplessAPIPrefixes: sets.NewString("api"),
	})

	return &rest.Config{
		Host:        "http://127.0.0.1",
		BearerToken: token,
		QPS:         50,
		Burst:       100,
		Transport: &grafanaapiserveroptions.RoundTripperFunc{
			Fn: grafanaresponsewriter.WrapHandler(handler),
		},
	}
}

func withAuthorizer(next http.Handler, authz authorizer.Authorizer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attrs, err := k8sfilters.GetAuthorizerAttributes(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		decision, reason, err := authz.Authorize(r.Context(), attrs)
		if decision == authorizer.DecisionAllow {
			next.ServeHTTP(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Error(w, reason, http.StatusForbidden)
	})
}

type storedDashboard struct {
	uid    string
	folder string
	title  string
	query  string
}

func authorizeDashboardList(ctx context.Context, access types.AccessClient, stored []storedDashboard) ([]unstructured.Unstructured, error) {
	seq := func(yield func(storedDashboard) bool) {
		for _, dash := range stored {
			if !yield(dash) {
				return
			}
		}
	}
	extract := func(dash storedDashboard) authzlib.BatchCheckItem {
		return authzlib.BatchCheckItem{
			Name:      dash.uid,
			Folder:    dash.folder,
			Verb:      utils.VerbGet,
			Group:     dashboardv0.GROUP,
			Resource:  "dashboards",
			Namespace: types.OrgNamespaceFormatter(1),
		}
	}

	kept := make([]unstructured.Unstructured, 0, len(stored))
	for dash, err := range authzlib.FilterAuthorized(ctx, access, seq, extract) {
		if err != nil {
			return nil, err
		}
		kept = append(kept, dashboardObject(dash))
	}
	return kept, nil
}

func dashboardObject(dash storedDashboard) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": dashboardv0.GROUP + "/" + dashboardv0.VERSION,
		"kind":       "Dashboard",
		"metadata": map[string]any{
			"name":       dash.uid,
			"namespace":  types.OrgNamespaceFormatter(1),
			"generation": int64(1),
			"annotations": map[string]any{
				utils.AnnoKeyFolder: dash.folder,
			},
		},
		"spec": map[string]any{
			"title": dash.title,
			"panels": []any{
				map[string]any{
					"targets": []any{
						map[string]any{"expr": dash.query},
					},
				},
			},
		},
	}}
}

func newDashboardAccessClient(t *testing.T, caller *grafanauser.SignedInUser) types.AccessClient {
	t.Helper()
	channel := &inprocgrpc.Channel{}
	authzv1.RegisterAuthzServiceServer(channel, &dashboardFolderACL{caller: caller})
	return authzlib.NewClient(channel)
}

// dashboardFolderACL is the dashboard branch of the RBAC batch check:
// dashboards:read, plus the dashboard view action sets, allow a dashboard by
// its own uid or by folders:uid of its folder or an ancestor.
type dashboardFolderACL struct {
	authzv1.UnimplementedAuthzServiceServer
	caller *grafanauser.SignedInUser
}

func (s *dashboardFolderACL) BatchCheck(_ context.Context, req *authzv1.BatchCheckRequest) (*authzv1.BatchCheckResponse, error) {
	results := make(map[string]*authzv1.BatchCheckResult, len(req.GetChecks()))
	for _, item := range req.GetChecks() {
		allowed := false
		if req.GetSubject() == s.caller.GetUID() {
			allowed = dashboardReadAllowed(s.caller.GetPermissions(), item.GetName(), item.GetFolder(), nil)
		}
		results[item.GetCorrelationId()] = &authzv1.BatchCheckResult{Allowed: allowed}
	}
	return &authzv1.BatchCheckResponse{Results: results}, nil
}

func dashboardReadAllowed(perms map[string][]string, name, folderUID string, ancestors []string) bool {
	scopeMap := scopeMapForDashboardRead(perms)
	if scopeMap["*"] {
		return true
	}
	if name != "" && scopeMap[dashboards.ScopeDashboardsPrefix+name] {
		return true
	}
	if folderUID == "" {
		return false
	}
	if scopeMap[folder.ScopeFoldersPrefix+folderUID] {
		return true
	}
	for _, ancestor := range ancestors {
		if scopeMap[folder.ScopeFoldersPrefix+ancestor] {
			return true
		}
	}
	return false
}

func scopeMapForDashboardRead(perms map[string][]string) map[string]bool {
	actions := []string{dashboards.ActionDashboardsRead, "dashboards:view", "folders:view"}
	out := map[string]bool{}
	for _, action := range actions {
		for _, scope := range perms[action] {
			kind, attribute, identifier := splitScope(scope)
			if kind == "*" || attribute == "*" || identifier == "*" {
				return map[string]bool{"*": true}
			}
			out[scope] = true
		}
	}
	return out
}

func splitScope(scope string) (string, string, string) {
	parts := strings.SplitN(scope, ":", 3)
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	return parts[0], parts[1], parts[2]
}

func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}
