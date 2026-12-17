package query

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/datasources"
	fakeDatasources "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/datasources/guardian"
	"github.com/grafana/grafana/pkg/services/dsquerierclient"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	testdatasource "github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource"
	"github.com/grafana/grafana/pkg/web"
)

// usaResultBudget matches maxUSAResults in the USA scenario. Both sizes used
// below sit on that budget so a clamp there cannot grow with the second list.
const usaResultBudget = 10_000

const usaTestDatasourceUID = "testdata-usa"

// TestUSAQueryRequestSeriesListsStayBounded drives the query service the same
// way POST /api/ds/query does: JSON bind, then QueryData, then the built-in
// TestData plugin. OSS datasource guardians allow the query. The states list
// in the body must not turn into one series per name once it passes the
// scenario result budget.
func TestUSAQueryRequestSeriesListsStayBounded(t *testing.T) {
	svc, viewer := newUSAQueryHarness(t)

	t.Run("viewer request with a short list still returns those states", func(t *testing.T) {
		got := queryUSA(t, svc, viewer, 3, "timeseries")
		require.NoError(t, got.err)
		require.NoError(t, got.refErr)
		require.Equal(t, 3, got.series)
	})

	low := queryUSA(t, svc, viewer, usaResultBudget, "timeseries")
	high := queryUSA(t, svc, viewer, usaResultBudget*2, "timeseries")
	t.Logf("low series=%d points=%d widest=%d alloc=%d err=%v refErr=%v", low.series, low.points, low.widest, low.alloc, low.err, low.refErr)
	t.Logf("high series=%d points=%d widest=%d alloc=%d err=%v refErr=%v", high.series, high.points, high.widest, high.alloc, high.err, high.refErr)

	require.NotErrorIs(t, high.err, datasources.ErrDataSourceAccessDenied)
	require.LessOrEqual(t, high.series, low.series)
	require.LessOrEqual(t, high.points, low.points)
	require.LessOrEqual(t, high.widest, low.widest)
	if high.alloc > low.alloc {
		extra := high.alloc - low.alloc
		require.Less(t, extra, uint64(usaResultBudget)*128)
	}
}

func newUSAQueryHarness(t *testing.T) (*ServiceImpl, identity.Requester) {
	t.Helper()
	ds := &datasources.DataSource{
		ID:    7,
		UID:   usaTestDatasourceUID,
		Name:  "TestData",
		Type:  "grafana-testdata-datasource",
		OrgID: 1,
	}
	plugin := testdatasource.ProvideService()
	pCtx := plugincontext.ProvideService(
		setting.NewCfg(),
		localcache.ProvideService(),
		&pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{{
			JSONData: plugins.JSONData{ID: ds.Type},
		}}},
		&fakeDatasources.FakeCacheService{DataSources: []*datasources.DataSource{ds}},
		&fakeDatasources.FakeDataSourceService{DataSources: []*datasources.DataSource{ds}},
		nil,
		pluginconfig.NewFakePluginRequestConfigProvider(),
	)
	svc := ProvideService(
		setting.NewCfg(),
		&ossGuardedCache{ds: ds},
		nil,
		validations.ProvideValidator(),
		plugin,
		pCtx,
		dsquerierclient.NewNullQSDatasourceClientBuilder(),
	)
	viewer := &user.SignedInUser{
		UserID:  42,
		OrgID:   1,
		Login:   "viewer",
		OrgRole: identity.RoleViewer,
	}
	return svc, viewer
}

// ossGuardedCache resolves the TestData datasource only after the OSS guardian
// allows the query, which is the same check the datasource cache performs.
type ossGuardedCache struct {
	ds *datasources.DataSource
}

func (c *ossGuardedCache) GetDatasource(ctx context.Context, datasourceID int64, user identity.Requester, skipCache bool) (*datasources.DataSource, error) {
	if c.ds == nil || datasourceID != c.ds.ID {
		return nil, datasources.ErrDataSourceNotFound
	}
	return c.allow(user)
}

func (c *ossGuardedCache) GetDatasourceByUID(ctx context.Context, datasourceUID string, user identity.Requester, skipCache bool) (*datasources.DataSource, error) {
	if c.ds == nil || datasourceUID != c.ds.UID {
		return nil, datasources.ErrDataSourceNotFound
	}
	return c.allow(user)
}

func (c *ossGuardedCache) allow(user identity.Requester) (*datasources.DataSource, error) {
	guard := guardian.ProvideGuardian().New(user.GetOrgID(), user, *c.ds)
	ok, err := guard.CanQuery(c.ds.ID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, datasources.ErrDataSourceAccessDenied
	}
	return c.ds, nil
}

type usaQueryLoad struct {
	series int
	points int
	widest int
	alloc  uint64
	err    error
	refErr error
}

func queryUSA(t *testing.T, svc *ServiceImpl, viewer identity.Requester, states int, mode string) usaQueryLoad {
	t.Helper()
	body := usaMetricBody(t, states, mode)
	req := httptest.NewRequest(http.MethodPost, "/api/ds/query", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	var dto dtos.MetricRequest
	require.NoError(t, web.Bind(req, &dto))

	var (
		resp *backend.QueryDataResponse
		err  error
	)
	alloc := usaAllocDuring(func() {
		resp, err = svc.QueryData(context.Background(), viewer, true, dto)
	})
	load := usaQueryLoad{alloc: alloc, err: err}
	if err != nil || resp == nil {
		return load
	}
	dr, ok := resp.Responses["A"]
	if !ok {
		return load
	}
	load.refErr = dr.Error
	for _, frame := range dr.Frames {
		if frame == nil {
			continue
		}
		for _, field := range frame.Fields {
			if field == nil || field.Type().Time() {
				continue
			}
			load.series++
			if n := field.Len(); n > load.widest {
				load.widest = n
			}
			if field.Type().Numeric() {
				load.points += field.Len()
			}
		}
	}
	return load
}

func usaMetricBody(t *testing.T, states int, mode string) string {
	t.Helper()
	names := make([]string, states)
	for i := range names {
		names[i] = "s" + strconv.Itoa(i)
	}
	payload := map[string]any{
		"from": "now-1h",
		"to":   "now",
		"queries": []any{
			map[string]any{
				"refId": "A",
				"datasource": map[string]any{
					"type": "grafana-testdata-datasource",
					"uid":  usaTestDatasourceUID,
				},
				"scenarioId":    "usa",
				"maxDataPoints": 100,
				"intervalMs":    1000,
				"usa": map[string]any{
					"mode":   mode,
					"period": "30m",
					"fields": []string{"foo"},
					"states": names,
				},
			},
		},
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	return string(raw)
}

func usaAllocDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}
