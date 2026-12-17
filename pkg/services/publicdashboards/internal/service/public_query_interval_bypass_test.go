package service

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	fakeDatasources "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/dsquerierclient"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	publicdashboards "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	publicdashboardsapi "github.com/grafana/grafana/pkg/services/publicdashboards/internal/api"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/service/intervalv2"
	"github.com/grafana/grafana/pkg/services/query"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tsdb/graphite"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

const (
	publicQueryDatasourceUID = "graphite-uid"
	// Larger than the public-dashboard safe resolution. Graphite consolidates a
	// series only when maxDataPoints is smaller than the number of stored points.
	unboundedMaxDataPoints int64 = 50_000_000
	// Coarser than the interval implied by a 12h range divided into the public
	// dashboard safe resolution, so the interval check treats the request as safe.
	coarseIntervalMs int64 = 24 * 60 * 60 * 1000
)

var graphiteSeriesBody = []byte(`[{"target":"apps.grafana.cpu","datapoints":[[1,1661990400],[2,1661994000]]}]`)

// TestPublicDashboardAnonymousQueryDoesNotForwardUnboundedGraphitePoints checks
// that an anonymous caller who only has the share link cannot make Grafana ask
// Graphite to render an unconsolidated series. A coarse interval must not carry
// the caller's maxDataPoints onto the render request.
func TestPublicDashboardAnonymousQueryDoesNotForwardUnboundedGraphitePoints(t *testing.T) {
	cfg := publicDashboardsConfigFromDefaults(t)
	require.True(t, cfg.PublicDashboardsEnabled, "public dashboards are enabled in the default configuration")

	recorder := &renderRecorder{}
	graphiteServer := httptest.NewServer(recorder)
	t.Cleanup(graphiteServer.Close)

	queryService := newGraphiteQueryService(t, graphiteServer.URL)
	anonymous := &user.SignedInUser{IsAnonymous: true}

	t.Run("schema v1 panel", func(t *testing.T) {
		assertCoarseIntervalStaysWithinFineIntervalBudget(t, cfg, queryService, anonymous, recorder, legacyGraphiteDashboard())
	})

	t.Run("schema v2 panel", func(t *testing.T) {
		assertCoarseIntervalStaysWithinFineIntervalBudget(t, cfg, queryService, anonymous, recorder, v2GraphiteDashboard())
	})
}

func assertCoarseIntervalStaysWithinFineIntervalBudget(t *testing.T, cfg *setting.Cfg, queryService query.Service, anonymous *user.SignedInUser, recorder *renderRecorder, dash *dashboards.Dashboard) {
	t.Helper()

	token := newShareToken(t)
	server := newAnonymousPublicQueryServer(t, cfg, queryService, anonymous, token, dash)

	// A negative point count is rejected before any datasource request.
	before := recorder.count()
	negativeStatus, negativeCall, negativeCalled := postPublicQuery(t, server, recorder, token, coarseIntervalMs, -1)
	require.Falsef(t, negativeCalled, "Graphite was contacted before an invalid maxDataPoints was rejected: %s", negativeCall.responseBody)
	require.Equal(t, before, recorder.count())
	require.GreaterOrEqual(t, negativeStatus, 400)

	// Ordinary public queries still run.
	modestStatus, modestCall, modestCalled := postPublicQuery(t, server, recorder, token, 1, 100)
	require.Truef(t, modestCalled, "modest public query did not reach Graphite (status %d): %s", modestStatus, modestCall.responseBody)
	require.Equalf(t, http.StatusOK, modestStatus, "modest public query failed: %s", modestCall.responseBody)

	// A too-fine interval is the path that already applies the public point budget.
	ceilingStatus, ceilingCall, ceilingCalled := postPublicQuery(t, server, recorder, token, 1, unboundedMaxDataPoints)
	require.Truef(t, ceilingCalled, "fine-interval public query did not reach Graphite (status %d): %s", ceilingStatus, ceilingCall.responseBody)
	require.Equalf(t, http.StatusOK, ceilingStatus, "fine-interval public query failed: %s", ceilingCall.responseBody)
	require.Less(t, ceilingCall.maxDataPoints, unboundedMaxDataPoints, "fine-interval path forwarded the caller's point count")
	require.NotContains(t, ceilingCall.form, "interval", "Graphite render is not given an interval; maxDataPoints is the consolidation control")
	require.Contains(t, ceilingCall.path, "render")

	attackStatus, attackCall, attackCalled := postPublicQuery(t, server, recorder, token, coarseIntervalMs, unboundedMaxDataPoints)
	if !attackCalled {
		require.NotEqualf(t, http.StatusOK, attackStatus, "coarse-interval query was accepted without contacting Graphite: %s", attackCall.responseBody)
		return
	}
	require.NotContains(t, attackCall.form, "interval")
	require.Contains(t, attackCall.path, "render")
	require.LessOrEqualf(t, attackCall.maxDataPoints, ceilingCall.maxDataPoints,
		"coarse interval forwarded maxDataPoints=%d to Graphite /render; the fine-interval path on the same dashboard forwarded %d",
		attackCall.maxDataPoints, ceilingCall.maxDataPoints)
}

func publicDashboardsConfigFromDefaults(t *testing.T) *setting.Cfg {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	defaultsPath := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "..", "..", "conf", "defaults.ini"))
	raw, err := os.ReadFile(defaultsPath)
	require.NoError(t, err)

	cfg, err := setting.NewCfgFromBytes(raw)
	require.NoError(t, err)

	// An absent key uses the same default as an explicit enabled=true.
	absent, err := setting.NewCfgFromBytes(nil)
	require.NoError(t, err)
	require.True(t, absent.PublicDashboardsEnabled)

	return cfg
}

func newShareToken(t *testing.T) string {
	t.Helper()
	token, err := GenerateAccessToken()
	require.NoError(t, err)
	return token
}

func newAnonymousPublicQueryServer(t *testing.T, cfg *setting.Cfg, queryService query.Service, anonymous *user.SignedInUser, token string, dash *dashboards.Dashboard) *web.Mux {
	t.Helper()

	pub := &models.PublicDashboard{
		Uid:          "pub-" + dash.UID,
		DashboardUid: dash.UID,
		OrgId:        dash.OrgID,
		IsEnabled:    true,
		AccessToken:  token,
		Share:        models.PublicShareType,
	}

	store := &publicdashboards.FakePublicDashboardStore{}
	store.On("FindByAccessToken", mock.Anything, token).Return(pub, nil)

	dashSvc := &dashboards.FakeDashboardService{}
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil)

	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", mock.Anything).Return(false)

	pd := &PublicDashboardServiceImpl{
		log:                log.New("test.publicdashboards"),
		cfg:                cfg,
		features:           featuremgmt.WithFeatures(),
		store:              store,
		intervalCalculator: intervalv2.NewCalculator(),
		QueryDataService:   queryService,
		dashboardService:   dashSvc,
		license:            license,
	}

	rr := routing.NewRouteRegister()
	m := web.New()
	m.Use(func(c *web.Context) {
		reqCtx := &contextmodel.ReqContext{
			Context:      c,
			SignedInUser: anonymous,
			IsSignedIn:   false,
			Logger:       log.New("test.publicdashboards.api"),
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})

	publicdashboardsapi.ProvideApi(
		pd,
		rr,
		acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		featuremgmt.WithFeatures(),
		publicdashboardsapi.ProvideMiddleware(),
		cfg,
		license,
	)
	rr.Register(m.Router)
	return m
}

func postPublicQuery(t *testing.T, server *web.Mux, recorder *renderRecorder, token string, intervalMs, maxDataPoints int64) (int, renderCall, bool) {
	t.Helper()

	before := recorder.count()
	body := strings.NewReader(fmt.Sprintf(`{"intervalMs":%d,"maxDataPoints":%d}`, intervalMs, maxDataPoints))
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("/api/public/dashboards/%s/panels/1/query", token), body)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)

	calls := recorder.since(before)
	if len(calls) == 0 {
		return resp.Code, renderCall{responseBody: resp.Body.String()}, false
	}
	call := calls[len(calls)-1]
	call.responseBody = resp.Body.String()
	return resp.Code, call, true
}

func legacyGraphiteDashboard() *dashboards.Dashboard {
	uid := util.GenerateShortUID()
	dash := dashboards.NewDashboardFromJson(simplejson.NewFromAny(map[string]any{
		"uid":   uid,
		"title": "public graphite",
		"time": map[string]any{
			"from": "2022-09-01T00:00:00.000Z",
			"to":   "2022-09-01T12:00:00.000Z",
		},
		"panels": []any{
			map[string]any{
				"id": int64(1),
				"datasource": map[string]any{
					"type": datasources.DS_GRAPHITE,
					"uid":  publicQueryDatasourceUID,
				},
				"targets": []any{
					map[string]any{
						"refId":  "A",
						"target": "apps.grafana.cpu",
						"datasource": map[string]any{
							"type": datasources.DS_GRAPHITE,
							"uid":  publicQueryDatasourceUID,
						},
					},
				},
			},
		},
	}))
	dash.OrgID = 1
	return dash
}

func v2GraphiteDashboard() *dashboards.Dashboard {
	uid := util.GenerateShortUID()
	dash := dashboards.NewDashboardFromJson(simplejson.NewFromAny(map[string]any{
		"uid":   uid,
		"title": "public graphite v2",
		"timeSettings": map[string]any{
			"from": "2022-09-01T00:00:00.000Z",
			"to":   "2022-09-01T12:00:00.000Z",
		},
		"elements": map[string]any{
			"panel-1": map[string]any{
				"spec": map[string]any{
					"id": int64(1),
					"data": map[string]any{
						"spec": map[string]any{
							"queries": []any{
								map[string]any{
									"spec": map[string]any{
										"query": map[string]any{
											"group": datasources.DS_GRAPHITE,
											"spec": map[string]any{
												"refId":  "A",
												"target": "apps.grafana.cpu",
												"datasource": map[string]any{
													"type": datasources.DS_GRAPHITE,
													"uid":  publicQueryDatasourceUID,
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}))
	dash.OrgID = 1
	return dash
}

type renderCall struct {
	maxDataPoints int64
	form          url.Values
	path          string
	responseBody  string
}

type renderRecorder struct {
	mu    sync.Mutex
	calls []renderCall
}

func (r *renderRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	points, err := strconv.ParseInt(form.Get("maxDataPoints"), 10, 64)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	r.mu.Lock()
	r.calls = append(r.calls, renderCall{
		maxDataPoints: points,
		form:          form,
		path:          req.URL.Path,
	})
	r.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(graphiteSeriesBody)
}

func (r *renderRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *renderRecorder) since(n int) []renderCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > len(r.calls) {
		return nil
	}
	out := make([]renderCall, len(r.calls)-n)
	copy(out, r.calls[n:])
	return out
}

type graphiteBridge struct {
	plugins.Client
	svc *graphite.Service
}

func (b graphiteBridge) QueryData(ctx context.Context, req *backend.QueryDataRequest) (*backend.QueryDataResponse, error) {
	return b.svc.QueryData(ctx, req)
}

type graphiteUIDCache struct {
	ds *datasources.DataSource
}

func (c graphiteUIDCache) GetDatasource(context.Context, int64, identity.Requester, bool) (*datasources.DataSource, error) {
	return nil, fmt.Errorf("datasource id lookup is not used")
}

func (c graphiteUIDCache) GetDatasourceByUID(_ context.Context, datasourceUID string, _ identity.Requester, _ bool) (*datasources.DataSource, error) {
	if c.ds != nil && c.ds.UID == datasourceUID {
		return c.ds, nil
	}
	return nil, fmt.Errorf("datasource %s not found", datasourceUID)
}

func newGraphiteQueryService(t *testing.T, graphiteURL string) *query.ServiceImpl {
	t.Helper()

	ds := &datasources.DataSource{
		ID:   1,
		UID:  publicQueryDatasourceUID,
		Type: datasources.DS_GRAPHITE,
		Name: "graphite",
		URL:  graphiteURL,
	}
	cfg := setting.NewCfg()
	pluginStore := &pluginstore.FakePluginStore{
		PluginList: []pluginstore.Plugin{{
			JSONData: plugins.JSONData{ID: datasources.DS_GRAPHITE},
		}},
	}
	pCtx := plugincontext.ProvideService(
		cfg,
		localcache.ProvideService(),
		pluginStore,
		graphiteUIDCache{ds: ds},
		&fakeDatasources.FakeDataSourceService{},
		nil,
		pluginconfig.NewFakePluginRequestConfigProvider(),
	)
	bridge := graphiteBridge{
		svc: graphite.ProvideService(httpclient.NewProvider(), noop.NewTracerProvider().Tracer("public-dashboard-graphite")),
	}
	return query.ProvideService(
		cfg,
		graphiteUIDCache{ds: ds},
		nil,
		validations.ProvideValidator(),
		bridge,
		pCtx,
		dsquerierclient.NewNullQSDatasourceClientBuilder(),
	)
}
