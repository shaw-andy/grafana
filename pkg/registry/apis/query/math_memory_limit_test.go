package query

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/k8s/apiserver"
	"github.com/grafana/grafana-plugin-sdk-go/backend"
	dataapi "github.com/grafana/grafana-plugin-sdk-go/experimental/apis/datasource/v0alpha1"
	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	queryapi "github.com/grafana/grafana/pkg/apis/datasource/v0alpha1"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/apiserver/builder"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	dsservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/dsquerierclient"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings/service"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	servicequery "github.com/grafana/grafana/pkg/services/query"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	testdatasource "github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource"
)

const (
	mathLimitTestDatasourceUID = "testdata"
	mathLimitChildEnv          = "GRAFANA_QUERY_API_MATH_LIMIT_CHILD"
	mathLimitSeriesEnv         = "GRAFANA_QUERY_API_MATH_LIMIT_SERIES"
)

// viewerWhoCanQueryTestData is a signed-in Viewer with the datasource query
// permission created for built-in roles when a datasource is added.
func viewerWhoCanQueryTestData() *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  7,
		OrgID:   1,
		OrgRole: identity.RoleViewer,
		Login:   "viewer",
		Name:    "Viewer",
		Email:   "viewer@example.com",
		Permissions: map[int64]map[string][]string{
			1: {
				datasources.ActionQuery: {"datasources:uid:" + mathLimitTestDatasourceUID},
			},
		},
	}
}

type mathLimitHarness struct {
	cfg      *setting.Cfg
	user     *user.SignedInUser
	plugin   plugins.Client
	builder  *QueryAPIBuilder
	cache    datasources.CacheService
	pctx     *plugincontext.Provider
	features featuremgmt.FeatureToggles
	tracer   tracing.Tracer
}

func newMathLimitHarness(t *testing.T, cfg *setting.Cfg) *mathLimitHarness {
	t.Helper()

	ds := &datasources.DataSource{
		ID:       1,
		OrgID:    1,
		UID:      mathLimitTestDatasourceUID,
		Name:     "TestData",
		Type:     datasources.DS_TESTDATA,
		JsonData: nil,
	}
	features := featuremgmt.WithFeatures()
	tracer := tracing.InitializeTracerForTest()
	plugin := testdatasource.ProvideService()
	var _ plugins.Client = plugin

	cache := &dsfakes.FakeCacheService{DataSources: []*datasources.DataSource{ds}}
	pctx := plugincontext.ProvideService(
		cfg,
		localcache.ProvideService(),
		&pluginstore.FakePluginStore{
			PluginList: []pluginstore.Plugin{{
				JSONData: plugins.JSONData{ID: datasources.DS_TESTDATA, Type: plugins.TypeDataSource},
			}},
		},
		cache,
		&dsfakes.FakeDataSourceService{DataSources: []*datasources.DataSource{ds}},
		service.ProvideService(nil, nil),
		pluginconfig.NewFakePluginRequestConfigProvider(),
	)

	viewer := viewerWhoCanQueryTestData()
	// queryService is off by default. Registration is the production gate that
	// exposes the query API, and it is what copies instance settings into the
	// expression service.
	features = featuremgmt.WithFeatures(featuremgmt.FlagQueryService)
	reg := prometheus.NewRegistry()
	apiBuilder, err := RegisterAPIService(
		cfg,
		features,
		nopAPIRegistrar{},
		&dsfakes.FakeDataSourceService{DataSources: []*datasources.DataSource{ds}},
		&pluginstore.FakePluginStore{
			PluginList: []pluginstore.Plugin{{
				JSONData: plugins.JSONData{ID: datasources.DS_TESTDATA, Type: plugins.TypeDataSource},
			}},
		},
		acimpl.ProvideAccessControlTest(),
		plugin,
		pctx,
		reg,
		tracer,
		&dsservice.NoopLegacyDataSourcLookup{
			Ref: &dataapi.DataSourceRef{UID: ds.UID, Type: ds.Type},
		},
		nil,
	)
	require.NoError(t, err)
	require.NotNil(t, apiBuilder, "queryService must register the query API")

	return &mathLimitHarness{
		cfg:      cfg,
		user:     viewer,
		plugin:   plugin,
		builder:  apiBuilder,
		cache:    cache,
		pctx:     pctx,
		features: features,
		tracer:   tracer,
	}
}

func loadMathLimitCfg(t *testing.T, ini string) *setting.Cfg {
	t.Helper()
	cfg, err := setting.NewCfgFromBytesWithoutJSValidation([]byte(ini))
	require.NoError(t, err)
	require.True(t, cfg.ExpressionsEnabled, "expression evaluation must stay enabled")
	require.Greater(t, cfg.MathExpressionMemoryLimit, int64(0), "the settings loader must install a non-zero math memory ceiling")
	return cfg
}

func mathQueryBody(seriesCount int, labels, alias string) string {
	query := func(ref string) string {
		return fmt.Sprintf(`{
			"refId": %q,
			"datasource": {"type": %q, "uid": %q},
			"queryType": "random_walk",
			"scenarioId": "random_walk",
			"seriesCount": %d,
			"labels": %q,
			"alias": %q,
			"intervalMs": 1000,
			"maxDataPoints": 10
		}`, ref, datasources.DS_TESTDATA, mathLimitTestDatasourceUID, seriesCount, labels, alias)
	}
	return fmt.Sprintf(`{
		"from": "now-1s",
		"to": "now",
		"queries": [
			%s,
			%s,
			{
				"refId": "C",
				"datasource": {"type": "__expr__", "uid": "__expr__"},
				"type": "math",
				"expression": "$A + $B"
			}
		]
	}`, query("A"), query("B"))
}

func (h *mathLimitHarness) requestContext() context.Context {
	ctx := identity.WithRequester(context.Background(), h.user)
	return claims.WithAuthInfo(ctx, &mockAuthInfo{})
}

func (h *mathLimitHarness) postQueryAPI(t *testing.T, body string) (int, *queryapi.QueryDataResponse, string) {
	t.Helper()
	ctx := h.requestContext()
	decision, _, err := h.builder.GetAuthorizer().Authorize(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision, "a signed-in viewer must be allowed to call the query API")

	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/apis/query.grafana.app/v0alpha1/query", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.builder.QueryDatasources(rr, req)

	raw := rr.Body.String()
	decoded := &queryapi.QueryDataResponse{}
	if raw != "" {
		_ = json.Unmarshal(rr.Body.Bytes(), decoded)
	}
	return rr.Code, decoded, raw
}

func (h *mathLimitHarness) ordinaryExpression(t *testing.T, body string) (*backend.QueryDataResponse, error) {
	t.Helper()
	// The main query endpoint builds one expression service from the process
	// settings. That is the path that already applies the math memory ceiling.
	exprSvc := expr.ProvideService(
		h.cfg,
		h.plugin,
		h.pctx,
		h.features,
		nil,
		h.tracer,
		dsquerierclient.NewNullQSDatasourceClientBuilder(),
	)
	parsed, err := metricRequestFromBody(body)
	require.NoError(t, err)
	ctx := h.requestContext()
	return servicequery.QueryData(ctx, log.New("query_test"), h.cache, exprSvc, parsed, dsquerierclient.NewNullQSDatasourceClientBuilder(), nil, 4)
}

func metricRequestFromBody(body string) (dtos.MetricRequest, error) {
	var raw struct {
		From    string            `json:"from"`
		To      string            `json:"to"`
		Queries []json.RawMessage `json:"queries"`
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		return dtos.MetricRequest{}, err
	}
	queries := make([]*simplejson.Json, 0, len(raw.Queries))
	for _, q := range raw.Queries {
		parsed, err := simplejson.NewJson(q)
		if err != nil {
			return dtos.MetricRequest{}, err
		}
		queries = append(queries, parsed)
	}
	return dtos.MetricRequest{From: raw.From, To: raw.To, Queries: queries}, nil
}

func mathFrames(resp *queryapi.QueryDataResponse) int {
	if resp == nil || resp.Responses == nil {
		return 0
	}
	n := 0
	for _, r := range resp.Responses {
		n += len(r.Frames)
	}
	return n
}

func queryAPIAllowedCartesianProduct(status int, resp *queryapi.QueryDataResponse, seriesCount int) bool {
	if status != http.StatusOK {
		return false
	}
	// A refused expression comes back as an error response, not as one frame
	// per matching pair. Anything at least as large as the full pair count
	// means the binary operation was evaluated.
	return mathFrames(resp) >= seriesCount*seriesCount
}

// TestQueryAPIMathMemoryLimitMatchesOrdinaryExpressionService posts the same
// TestData math expression a Viewer can send to the query API and to the
// ordinary query path. The query API must refuse a binary expression the
// ordinary path refuses for the configured math memory ceiling, and it must
// still evaluate an expression that stays under that ceiling.
func TestQueryAPIMathMemoryLimitMatchesOrdinaryExpressionService(t *testing.T) {
	const seriesCount = 100
	// Operator ceiling, well below the loader's 1 GiB default, and between the
	// cost of a 1:1 label match and the cost of an unlabeled cartesian product
	// of seriesCount series. The numeric value is only the fixture; the
	// assertion is that both entry points agree.
	cfg := loadMathLimitCfg(t, `
[expressions]
math_expression_memory_limit = 1048576
`)
	h := newMathLimitHarness(t, cfg)

	t.Run("matched labels stay under the ceiling", func(t *testing.T) {
		body := mathQueryBody(seriesCount, `id=$seriesIndex`, "")
		ordinaryResp, ordinaryErr := h.ordinaryExpression(t, body)
		require.NoError(t, ordinaryErr, "ordinary query path should evaluate a 1:1 label match under the configured ceiling")
		require.GreaterOrEqualf(t, len(ordinaryResp.Responses["C"].Frames), seriesCount, "testdata seriesCount did not reach the math expression (got %d frames)", len(ordinaryResp.Responses["C"].Frames))

		status, resp, raw := h.postQueryAPI(t, body)
		require.Equalf(t, http.StatusOK, status, "query API should evaluate the same expression the ordinary path allows\nbody: %s", truncate(raw, 2000))
		require.False(t, queryAPIAllowedCartesianProduct(status, resp, seriesCount), "a 1:1 match must not expand into the full pair count")
		math, ok := resp.Responses["C"]
		require.True(t, ok, "math expression result missing: %s", truncate(raw, 2000))
		require.Nil(t, math.Error)
		require.NotEmpty(t, math.Frames)
	})

	t.Run("unlabeled series are refused at the configured ceiling", func(t *testing.T) {
		// A shared alias keeps every series name identical. TestData otherwise
		// stamps a unique __name__ label on unlabeled series, and those names
		// do not match across queries. Identical names leave the labels empty,
		// so the binary expression pairs every series with every series.
		body := mathQueryBody(seriesCount, "", "s")
		ordinaryResp, ordinaryErr := h.ordinaryExpression(t, body)
		require.NoError(t, ordinaryErr)
		require.NotNil(t, ordinaryResp)
		require.Error(t, ordinaryResp.Responses["C"].Error, "fixture must be large enough that the ordinary query path refuses the unlabeled pair; otherwise this test does not exercise the ceiling")

		status, resp, _ := h.postQueryAPI(t, body)
		require.Falsef(t, queryAPIAllowedCartesianProduct(status, resp, seriesCount),
			"query API evaluated a binary math expression the ordinary path refuses (status %d, frames %d). A zero math memory limit skips the ceiling and allocates every unlabeled pair.",
			status, mathFrames(resp))
	})
}

// TestQueryAPIMathMemoryLimitUsesLoaderDefault covers the settings the
// product ships when math_expression_memory_limit is unset. The loader's
// ceiling must still stop an unlabeled pair on the query API. The child
// process is memory-capped by the parent so a missing ceiling, which
// allocates the cartesian product, fails the test instead of exhausting the
// machine.
func TestQueryAPIMathMemoryLimitUsesLoaderDefault(t *testing.T) {
	if os.Getenv(mathLimitChildEnv) == "1" {
		runMathLimitDefaultChild(t)
		return
	}

	cfg := loadMathLimitCfg(t, "")
	h := newMathLimitHarness(t, cfg)
	// Large enough that the shipped ceiling refuses the product even if the
	// per-pair estimate shrinks, while the input series themselves stay small.
	const seriesCount = 1700
	body := mathQueryBody(seriesCount, "", "s")
	ordinaryResp, ordinaryErr := h.ordinaryExpression(t, body)
	require.NoError(t, ordinaryErr)
	require.NotNil(t, ordinaryResp)
	require.Error(t, ordinaryResp.Responses["C"].Error, "the loader default ceiling should refuse this unlabeled pair on the ordinary query path")

	cmd := exec.Command(os.Args[0], "-test.run=^TestQueryAPIMathMemoryLimitUsesLoaderDefault$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(),
		mathLimitChildEnv+"=1",
		mathLimitSeriesEnv+"="+strconv.Itoa(seriesCount),
	)
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	cmd.Stdout = pw
	cmd.Stderr = pw
	require.NoError(t, cmd.Start())
	require.NoError(t, pw.Close())

	var output bytes.Buffer
	ready := make(chan int64, 1)
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			output.WriteString(line)
			output.WriteByte('\n')
			const marker = "MATH_LIMIT_READY "
			if i := strings.Index(line, marker); i >= 0 {
				n, convErr := strconv.ParseInt(strings.TrimSpace(line[i+len(marker):]), 10, 64)
				if convErr == nil {
					select {
					case ready <- n:
					default:
					}
				}
			}
		}
	}()

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	const rssGrowthLimitKB = 700 * 1024
	var baseline int64
	deadline := time.Now().Add(45 * time.Second)
	killedForMemory := false
	for {
		select {
		case err := <-done:
			if killedForMemory {
				t.Fatalf("query API allocated the unlabeled cartesian product instead of stopping at the loader's math memory ceiling (rss grew well past the input series)\n%s", output.String())
			}
			if err != nil {
				t.Fatalf("query API math-limit child failed: %v\n%s", err, output.String())
			}
			return
		case baseline = <-ready:
		default:
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("query API math-limit child timed out\n%s", output.String())
		}
		// Growth after the harness is built means the binary operation started
		// allocating pairs. The ceiling is supposed to return before that.
		if baseline > 0 && rssKB(cmd.Process.Pid) > baseline+rssGrowthLimitKB {
			killedForMemory = true
			_ = cmd.Process.Kill()
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type nopAPIRegistrar struct{}

func (nopAPIRegistrar) RegisterAPI(builder.APIGroupBuilder) {}

func (nopAPIRegistrar) RegisterAppInstaller(apiserver.AppInstaller) {}

func runMathLimitDefaultChild(t *testing.T) {
	seriesCount, err := strconv.Atoi(os.Getenv(mathLimitSeriesEnv))
	require.NoError(t, err)
	require.GreaterOrEqual(t, seriesCount, 2)
	cfg := loadMathLimitCfg(t, "")
	h := newMathLimitHarness(t, cfg)
	fmt.Fprintf(os.Stderr, "MATH_LIMIT_READY %d\n", rssKB(os.Getpid()))
	_ = os.Stderr.Sync()
	status, resp, raw := h.postQueryAPI(t, mathQueryBody(seriesCount, "", "s"))
	require.Falsef(t, queryAPIAllowedCartesianProduct(status, resp, seriesCount),
		"cartesian product was evaluated (status %d): %s", status, truncate(raw, 500))
}

func rssKB(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		n, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
