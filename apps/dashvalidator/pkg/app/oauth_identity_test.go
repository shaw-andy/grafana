package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana-app-sdk/resource"
	sdkhttpclient "github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/apps/dashvalidator/pkg/cache"
	"github.com/grafana/grafana/apps/dashvalidator/pkg/validator"
	promvalidator "github.com/grafana/grafana/apps/dashvalidator/pkg/validator/prometheus"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	dssvc "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/secrets/kvstore"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	// Obvious placeholders. The product reads the password from the datasource
	// secret store and the access token from the signed-in requester.
	placeholderBasicUser   = "placeholder-basic-user"
	placeholderBasicSecret = "placeholder-basic-secret"
	callerAToken           = "placeholder-caller-a-token"
	callerBToken           = "placeholder-caller-b-token"

	publicMetricName    = "public_metric"
	storedOnlyMetric    = "stored_credential_only_metric"
	callerBOnlyMetric   = "caller_b_only_metric"
	authorizedDSUID     = "prom-ds"
	authorizedDSName    = "prom-shared"
	datasourceNamespace = "default"
)

// TestOAuthPassThruCheckDoesNotDiscloseStoredCredentialMetrics posts a dashboard
// whose queries name a metric that exists only for the datasource stored basic-auth
// credential. With Forward OAuth Identity enabled, the check must not learn that
// name from that credential.
func TestOAuthPassThruCheckDoesNotDiscloseStoredCredentialMetrics(t *testing.T) {
	upstream := newMetricNameUpstream(t, map[string][]string{
		callerAToken: {publicMetricName},
	}, []string{publicMetricName, storedOnlyMetric})
	defer upstream.Close()

	handler, _ := newCheckHandler(t, upstream.URL, true)
	user := requesterWithToken(1, callerAToken, authorizedDSUID)

	status, body := postCheck(t, handler, user, dashboardNaming(authorizedDSUID, publicMetricName, storedOnlyMetric))

	require.False(t, upstream.sawStoredCredential(), "compatibility check authenticated to Prometheus with the datasource stored basic-auth credential")
	if status == http.StatusOK {
		require.NotEmpty(t, upstream.calls(), "a successful check must have called Prometheus")
		for _, call := range upstream.calls() {
			require.Equal(t, callerAToken, call.bearer, "Prometheus must see the signed-in user's access token")
			require.Equal(t, authorizedDSUID, call.datasourceUID)
			require.Equal(t, "/api/v1/label/__name__/values", call.path)
		}
		var resp checkResponse
		require.NoError(t, json.Unmarshal(body, &resp))
		require.Len(t, resp.DatasourceResults, 1)
		require.Equal(t, authorizedDSUID, resp.DatasourceResults[0].UID)
		require.Contains(t, resp.DatasourceResults[0].MissingMetrics, storedOnlyMetric)
		require.NotContains(t, resp.DatasourceResults[0].MissingMetrics, publicMetricName)
	}
}

// TestOAuthPassThruMetricsCacheDoesNotCrossCallers runs two callers against one
// organization and datasource. The second caller must not reuse a metric list
// fetched for the first caller or for the stored credential.
func TestOAuthPassThruMetricsCacheDoesNotCrossCallers(t *testing.T) {
	upstream := newMetricNameUpstream(t, map[string][]string{
		callerAToken: {publicMetricName},
		callerBToken: {publicMetricName, callerBOnlyMetric},
	}, []string{publicMetricName, storedOnlyMetric, callerBOnlyMetric})
	defer upstream.Close()

	handler, _ := newCheckHandler(t, upstream.URL, true)
	userA := requesterWithToken(1, callerAToken, authorizedDSUID)
	userB := requesterWithToken(2, callerBToken, authorizedDSUID)

	statusA, bodyA := postCheck(t, handler, userA, dashboardNaming(authorizedDSUID, publicMetricName, storedOnlyMetric))
	statusB, bodyB := postCheck(t, handler, userB, dashboardNaming(authorizedDSUID, publicMetricName, storedOnlyMetric, callerBOnlyMetric))

	require.False(t, upstream.sawStoredCredential(), "compatibility check authenticated to Prometheus with the datasource stored basic-auth credential")
	if statusA == http.StatusOK {
		assertCallerView(t, bodyA, callerAToken, upstream, []string{storedOnlyMetric}, []string{publicMetricName})
	}
	if statusB == http.StatusOK {
		assertCallerView(t, bodyB, callerBToken, upstream, []string{storedOnlyMetric}, []string{publicMetricName, callerBOnlyMetric})
	}
}

// TestStoredCredentialUsedWhenOAuthPassThruDisabled guards the configured
// behavior: without Forward OAuth Identity, the stored basic-auth credential is
// what Prometheus is supposed to see.
func TestStoredCredentialUsedWhenOAuthPassThruDisabled(t *testing.T) {
	upstream := newMetricNameUpstream(t, map[string][]string{
		callerAToken: {publicMetricName},
	}, []string{publicMetricName, storedOnlyMetric})
	defer upstream.Close()

	handler, _ := newCheckHandler(t, upstream.URL, false)
	user := requesterWithToken(1, callerAToken, authorizedDSUID)

	status, body := postCheck(t, handler, user, dashboardNaming(authorizedDSUID, publicMetricName, storedOnlyMetric))
	require.Equal(t, http.StatusOK, status)
	require.True(t, upstream.sawStoredCredential(), "without Forward OAuth Identity the stored basic-auth credential is the datasource credential")

	var resp checkResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	require.Len(t, resp.DatasourceResults, 1)
	require.NotContains(t, resp.DatasourceResults[0].MissingMetrics, storedOnlyMetric)
	require.NotContains(t, resp.DatasourceResults[0].MissingMetrics, publicMetricName)
}

func assertCallerView(t *testing.T, body []byte, token string, upstream *metricNameUpstream, missing, present []string) {
	t.Helper()
	var matched bool
	for _, call := range upstream.calls() {
		if call.bearer == token {
			matched = true
			require.Equal(t, authorizedDSUID, call.datasourceUID)
		}
	}
	require.True(t, matched, "Prometheus did not receive this caller's access token")

	var resp checkResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	require.Len(t, resp.DatasourceResults, 1)
	require.Equal(t, authorizedDSUID, resp.DatasourceResults[0].UID)
	for _, name := range missing {
		require.Contains(t, resp.DatasourceResults[0].MissingMetrics, name)
	}
	for _, name := range present {
		require.NotContains(t, resp.DatasourceResults[0].MissingMetrics, name)
	}
}

func requesterWithToken(userID int64, accessToken, dsUID string) *identity.StaticRequester {
	scope := datasources.ScopeProvider.GetResourceScopeUID(dsUID)
	return &identity.StaticRequester{
		Type:        "user",
		UserID:      userID,
		OrgID:       1,
		OrgRole:     identity.RoleEditor,
		Login:       "placeholder-user",
		AccessToken: accessToken,
		Permissions: map[int64]map[string][]string{
			1: {
				datasources.ActionRead:            {scope},
				datasources.ActionQuery:           {scope},
				dashboards.ActionDashboardsCreate: {"dashboards:*"},
			},
		},
	}
}

func dashboardNaming(dsUID string, metrics ...string) map[string]any {
	targets := make([]any, 0, len(metrics))
	for i, metric := range metrics {
		targets = append(targets, map[string]any{
			"refId": string(rune('A' + i)),
			"expr":  metric,
			"datasource": map[string]any{
				"type": "prometheus",
				"uid":  dsUID,
			},
		})
	}
	return map[string]any{
		"title": "compatibility",
		"panels": []any{
			map[string]any{
				"id":    1,
				"title": "panel",
				"type":  "timeseries",
				"datasource": map[string]any{
					"type": "prometheus",
					"uid":  dsUID,
				},
				"targets": targets,
			},
		},
	}
}

func postCheck(t *testing.T, handler func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, user identity.Requester, dashboard map[string]any) (int, []byte) {
	t.Helper()
	payload, err := json.Marshal(checkRequest{
		DashboardJSON: dashboard,
		DatasourceMappings: []datasourceMapping{{
			UID:  authorizedDSUID,
			Type: datasources.DS_PROMETHEUS,
		}},
	})
	require.NoError(t, err)

	req := &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: datasourceNamespace},
		Path:               "check",
		Method:             http.MethodPost,
		Headers:            http.Header{"Content-Type": []string{"application/json"}},
		Body:               io.NopCloser(bytes.NewReader(payload)),
	}
	recorder := httptest.NewRecorder()
	err = handler(identity.WithRequester(context.Background(), user), recorder, req)
	require.NoError(t, err)
	return recorder.Code, recorder.Body.Bytes()
}

func newCheckHandler(t *testing.T, datasourceURL string, oauthPassThru bool) (func(context.Context, app.CustomRouteResponseWriter, *app.CustomRouteRequest) error, *acimpl.AccessControl) {
	t.Helper()
	ds := &datasources.DataSource{
		ID:            42,
		UID:           authorizedDSUID,
		Name:          authorizedDSName,
		Type:          datasources.DS_PROMETHEUS,
		OrgID:         1,
		URL:           datasourceURL,
		BasicAuth:     true,
		BasicAuthUser: placeholderBasicUser,
		JsonData:      simplejson.NewFromAny(map[string]any{"oauthPassThru": oauthPassThru}),
		Updated:       time.Unix(1_700_000_000, 0).UTC(),
	}
	secret, err := json.Marshal(map[string]string{"basicAuthPassword": placeholderBasicSecret})
	require.NoError(t, err)

	real := &dssvc.Service{SecretsStore: &memSecrets{orgID: ds.OrgID, namespace: ds.Name, typ: kvstore.DataSourceSecretType, value: string(secret)}}
	setUnexported(real, "cfg", &setting.Cfg{})
	setUnexported(real, "logger", log.New("datasources"))
	initTransportCache(real)

	// Same middleware the datasource HTTP provider installs. It copies the stored
	// basic-auth user and password onto Authorization when that header is empty.
	provider := httpclient.NewProvider(sdkhttpclient.ProviderOptions{
		Middlewares: []sdkhttpclient.Middleware{
			sdkhttpclient.BasicAuthenticationMiddleware(),
			sdkhttpclient.CustomHeadersMiddleware(),
		},
	})

	svc := &recordingDataSourceService{
		FakeDataSourceService: dsfakes.FakeDataSourceService{DataSources: []*datasources.DataSource{ds}},
		real:                  real,
		seenUIDs:              map[string]struct{}{},
	}

	metricsCache := cache.NewMetricsCache()
	metricsCache.RegisterProvider(datasources.DS_PROMETHEUS, promvalidator.NewPrometheusProvider(cache.DefaultMetricsCacheTTL))
	validators := map[string]validator.DatasourceValidator{
		datasources.DS_PROMETHEUS: promvalidator.NewValidator(metricsCache),
	}
	ac := acimpl.ProvideAccessControl(nil)
	return handleCheckRoute(logging.DefaultLogger, svc, provider, validators, ac), ac
}

type recordingDataSourceService struct {
	dsfakes.FakeDataSourceService
	real     *dssvc.Service
	mu       sync.Mutex
	seenUIDs map[string]struct{}
}

func (s *recordingDataSourceService) GetDataSourceInNamespace(ctx context.Context, namespace, name, group string) (*datasources.DataSource, error) {
	ds, err := s.FakeDataSourceService.GetDataSourceInNamespace(ctx, namespace, name, group)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.seenUIDs[ds.UID] = struct{}{}
	s.mu.Unlock()
	return ds, nil
}

func (s *recordingDataSourceService) GetHTTPTransport(ctx context.Context, ds *datasources.DataSource, provider httpclient.Provider, customMiddlewares ...sdkhttpclient.Middleware) (http.RoundTripper, error) {
	s.mu.Lock()
	s.seenUIDs[ds.UID] = struct{}{}
	s.mu.Unlock()
	// Production transport: decrypts the stored basic-auth password and lets the
	// provider middleware apply it. It does not read the requester.
	return s.real.GetHTTPTransport(ctx, ds, provider, customMiddlewares...)
}

type upstreamCall struct {
	path          string
	bearer        string
	datasourceUID string
	storedBasic   bool
}

type metricNameUpstream struct {
	*httptest.Server
	mu              sync.Mutex
	recorded        []upstreamCall
	byBearer        map[string][]string
	storedMetrics   []string
	authorizedDSUID string
}

func newMetricNameUpstream(t *testing.T, byBearer map[string][]string, storedMetrics []string) *metricNameUpstream {
	t.Helper()
	up := &metricNameUpstream{
		byBearer:        byBearer,
		storedMetrics:   storedMetrics,
		authorizedDSUID: authorizedDSUID,
	}
	up.Server = httptest.NewServer(http.HandlerFunc(up.serve))
	return up
}

func (u *metricNameUpstream) serve(w http.ResponseWriter, r *http.Request) {
	call := upstreamCall{path: r.URL.Path, datasourceUID: u.authorizedDSUID}
	user, _, ok := r.BasicAuth()
	if ok && user == placeholderBasicUser {
		call.storedBasic = true
	}
	const bearerPrefix = "Bearer "
	if len(r.Header.Get("Authorization")) > len(bearerPrefix) && r.Header.Get("Authorization")[:len(bearerPrefix)] == bearerPrefix {
		call.bearer = r.Header.Get("Authorization")[len(bearerPrefix):]
	}
	u.mu.Lock()
	u.recorded = append(u.recorded, call)
	u.mu.Unlock()

	var names []string
	switch {
	case call.storedBasic:
		names = u.storedMetrics
	case call.bearer != "":
		var known bool
		names, known = u.byBearer[call.bearer]
		if !known {
			http.Error(w, "unknown caller", http.StatusUnauthorized)
			return
		}
	default:
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": names})
}

func (u *metricNameUpstream) calls() []upstreamCall {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]upstreamCall, len(u.recorded))
	copy(out, u.recorded)
	return out
}

func (u *metricNameUpstream) sawStoredCredential() bool {
	for _, call := range u.calls() {
		if call.storedBasic {
			return true
		}
	}
	return false
}

type memSecrets struct {
	orgID     int64
	namespace string
	typ       string
	value     string
}

func (m *memSecrets) Get(_ context.Context, orgID int64, namespace, typ string) (string, bool, error) {
	if orgID == m.orgID && namespace == m.namespace && typ == m.typ {
		return m.value, true, nil
	}
	return "", false, nil
}

func (m *memSecrets) Set(context.Context, int64, string, string, string) error { return nil }
func (m *memSecrets) Del(context.Context, int64, string, string) error         { return nil }
func (m *memSecrets) Keys(context.Context, int64, string, string) ([]kvstore.Key, error) {
	return nil, nil
}
func (m *memSecrets) Rename(context.Context, int64, string, string, string) error { return nil }
func (m *memSecrets) GetAll(context.Context) ([]kvstore.Item, error)              { return nil, nil }

func setUnexported(target any, name string, value any) {
	field := reflect.ValueOf(target).Elem().FieldByName(name)
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
}

func initTransportCache(svc *dssvc.Service) {
	ptc := reflect.ValueOf(svc).Elem().FieldByName("ptc")
	cacheField := ptc.FieldByName("cache")
	reflect.NewAt(cacheField.Type(), unsafe.Pointer(cacheField.UnsafeAddr())).Elem().Set(reflect.MakeMap(cacheField.Type()))
}
