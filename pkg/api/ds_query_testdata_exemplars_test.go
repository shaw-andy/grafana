package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/grafana/grafana/pkg/infra/db/dbtest"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/backendplugin/coreplugin"
	pluginlog "github.com/grafana/grafana/pkg/plugins/log"
	pluginClient "github.com/grafana/grafana/pkg/plugins/manager/client"
	"github.com/grafana/grafana/pkg/plugins/manager/registry"
	"github.com/grafana/grafana/pkg/services/datasources"
	fakeDatasources "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/dsquerierclient"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	pluginSettings "github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings/service"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/query"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	testdatasource "github.com/grafana/grafana/pkg/tsdb/grafana-testdata-datasource"
	"github.com/grafana/grafana/pkg/web"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const testdataDatasourceUID = "testdata"

// TestDSQueryExemplarLabelsCannotExhaustMemory exercises POST /api/ds/query
// against the built-in TestData exemplars scenario.
//
// The scenario already limits how many rows it generates and how long each
// generated label value is. It does not limit how many caller-supplied label
// names become string columns. A signed-in user who can query data sources
// (the Viewer role on open-source Grafana, where data source permissions are
// not enforced) can send that list. These tests fail until one query can no
// longer turn a short label list into a response and an allocation that grow
// with every extra name.
func TestDSQueryExemplarLabelsCannotExhaustMemory(t *testing.T) {
	server := newTestdataQueryServer(t)
	viewer := viewerWhoCanQueryDatasources(t)

	t.Run("viewer without query permission is forbidden", func(t *testing.T) {
		body := exemplarQueryBody(t, 1, 1, 1)
		req := server.NewPostRequest("/api/ds/query", bytes.NewReader(body))
		webtest.RequestWithSignedInUser(req, &user.SignedInUser{
			UserID:  2,
			OrgID:   1,
			OrgRole: org.RoleViewer,
		})
		resp, err := server.SendJSON(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("a handful of labels is returned", func(t *testing.T) {
		body := exemplarQueryBody(t, 4, 8, 3)
		status, respBody := postQuery(t, server, viewer, body)
		require.Equal(t, http.StatusOK, status, "body: %s", truncate(respBody, 500))
		frames := decodeFrames(t, respBody)
		require.Len(t, frames, 1)
		require.Equal(t, []string{"l0", "l1", "l2"}, labelNames(frames[0]))
		columns := frameColumns(t, frames[0])
		require.Len(t, columns["Time"], 4)
		require.Len(t, columns["l0"], 4)
		require.Len(t, columns["l0"][0], 8)
	})

	// One column at the scenario's own row and value-length ceilings. Used as
	// the unit the attack is measured against, so the assertion does not depend
	// on a particular cap constant.
	controlBody := exemplarQueryBody(t, 100000, 100000, 1)
	require.Less(t, len(controlBody), web.MaxBindBodyBytes/1000, "control request is a small JSON body")
	_, controlStatus, controlResp := postQueryMeasured(t, server, viewer, controlBody)
	require.Equal(t, http.StatusOK, controlStatus, "body: %s", truncate(controlResp, 500))
	controlFrames := decodeFrames(t, controlResp)
	require.Len(t, controlFrames, 1)
	controlColumn := labelValueBytes(t, controlFrames[0])
	require.Positive(t, controlColumn)

	// Dozens of distinct names, each expanded to a full column at those same
	// ceilings. The JSON body stays far below the bind limit.
	const attackLabels = 48
	attackBody := exemplarQueryBody(t, 100000, 100000, attackLabels)
	require.Less(t, len(attackBody), web.MaxBindBodyBytes/100, "attack request is still a small JSON body")
	require.Less(t, len(attackBody), controlColumn, "the request itself is smaller than one generated column")

	attackAlloc, attackStatus, attackResp := postQueryMeasured(t, server, viewer, attackBody)
	require.NotContains(t, []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound}, attackStatus,
		"the query must be accepted far enough to run; body: %s", truncate(attackResp, 500))

	// A few dozen columns at the existing per-row and per-value ceilings is
	// the most label text one query may materialize. The multiplier covers
	// copies the handler and the JSON response make while building that text;
	// it is not a product constant. Refusing the query passes only when those
	// columns were not allocated first.
	const maxColumns = 24
	const allocCopies = 16
	budget := uint64(controlColumn) * maxColumns * allocCopies
	switch attackStatus {
	case http.StatusOK:
		frames := decodeFrames(t, attackResp)
		require.Len(t, frames, 1)
		names := labelNames(frames[0])
		require.Less(t, len(names), attackLabels, "every requested label became a column")
		require.LessOrEqual(t, len(names), maxColumns, "label columns still scale with the request")
		require.LessOrEqual(t, labelValueBytes(t, frames[0]), controlColumn*maxColumns)
		require.Less(t, attackAlloc, budget, "allocation grew with the uncapped label list")
	case http.StatusBadRequest, http.StatusInternalServerError:
		require.Less(t, len(attackResp), controlColumn, "error response still carried the generated columns")
		require.Less(t, attackAlloc, budget, "columns were allocated before the query was refused")
	default:
		t.Fatalf("unexpected status %d: %s", attackStatus, truncate(attackResp, 500))
	}
}

// viewerWhoCanQueryDatasources is a Viewer holding the data source query
// permission open-source Grafana grants when data source permission
// enforcement is off.
func viewerWhoCanQueryDatasources(t *testing.T) *user.SignedInUser {
	t.Helper()

	var queryScopes []string
	for _, reg := range FixedRoleRegistrations(false, false) {
		grantedToViewer := false
		for _, grant := range reg.Grants {
			if grant == string(org.RoleViewer) {
				grantedToViewer = true
				break
			}
		}
		if !grantedToViewer || reg.Role.Name != datasourcesReaderRoleName {
			continue
		}
		for _, perm := range reg.Role.Permissions {
			if perm.Action == datasources.ActionQuery {
				queryScopes = append(queryScopes, perm.Scope)
			}
		}
	}
	require.NotEmpty(t, queryScopes, "Viewer is not granted datasources:query while data source permissions are off")

	return &user.SignedInUser{
		UserID:  1,
		OrgID:   1,
		OrgRole: org.RoleViewer,
		Permissions: map[int64]map[string][]string{
			1: {datasources.ActionQuery: queryScopes},
		},
	}
}

func newTestdataQueryServer(t *testing.T) *webtest.Server {
	t.Helper()

	td := testdatasource.ProvideService()
	factory := coreplugin.New(backend.ServeOpts{QueryDataHandler: td})
	backendPlugin, err := factory(datasources.DS_TESTDATA, pluginlog.New("test.testdata"), trace.NewNoopTracerProvider().Tracer("test"), nil)
	require.NoError(t, err)

	p := &plugins.Plugin{
		JSONData: plugins.JSONData{
			ID:      datasources.DS_TESTDATA,
			Type:    plugins.TypeDataSource,
			Name:    "TestData",
			Backend: true,
		},
	}
	p.RegisterClient(backendPlugin)

	reg := registry.NewInMemory()
	require.NoError(t, reg.Add(t.Context(), p))

	ds := &datasources.DataSource{
		ID:    1,
		UID:   testdataDatasourceUID,
		OrgID: 1,
		Name:  "TestData",
		Type:  datasources.DS_TESTDATA,
	}
	cache := &fakeDatasources.FakeCacheService{DataSources: []*datasources.DataSource{ds}}
	dsService := &fakeDatasources.FakeDataSourceService{DataSources: []*datasources.DataSource{ds}}
	cfg := setting.NewCfg()

	return SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.log = log.New("test-logger")
		hs.queryDataService = query.ProvideService(
			cfg,
			cache,
			nil,
			&fakeDataSourceRequestValidator{},
			pluginClient.ProvideService(reg),
			plugincontext.ProvideService(
				cfg,
				localcache.ProvideService(),
				&pluginstore.FakePluginStore{PluginList: []pluginstore.Plugin{{
					JSONData: plugins.JSONData{
						ID:      datasources.DS_TESTDATA,
						Type:    plugins.TypeDataSource,
						Name:    "TestData",
						Backend: true,
					},
				}}},
				cache,
				dsService,
				pluginSettings.ProvideService(dbtest.NewFakeDB(), fakes.NewFakeSecretsService()),
				pluginconfig.NewFakePluginRequestConfigProvider(),
			),
			dsquerierclient.NewNullQSDatasourceClientBuilder(),
		)
	})
}

func exemplarQueryBody(t *testing.T, exemplarCount, valueLength, labels int) []byte {
	t.Helper()

	labelList := make([]map[string]any, labels)
	for i := range labelList {
		labelList[i] = map[string]any{
			"name":   fmt.Sprintf("l%d", i),
			"length": valueLength,
		}
	}
	payload := map[string]any{
		"from": "now-1m",
		"to":   "now",
		"queries": []any{map[string]any{
			"refId": "A",
			"datasource": map[string]any{
				"type": datasources.DS_TESTDATA,
				"uid":  testdataDatasourceUID,
			},
			"scenarioId":     "exemplars",
			"exemplarCount":  exemplarCount,
			"exemplarLabels": labelList,
			// Skip the reference random walk; the label columns are the cost.
			"min": 0,
			"max": 1,
		}},
	}
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	return body
}

func postQuery(t *testing.T, server *webtest.Server, viewer *user.SignedInUser, body []byte) (int, []byte) {
	t.Helper()
	_, status, respBody := postQueryMeasured(t, server, viewer, body)
	return status, respBody
}

func postQueryMeasured(t *testing.T, server *webtest.Server, viewer *user.SignedInUser, body []byte) (uint64, int, []byte) {
	t.Helper()

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	req := server.NewPostRequest("/api/ds/query", bytes.NewReader(body))
	webtest.RequestWithSignedInUser(req, viewer)
	resp, err := server.SendJSON(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, resp.StatusCode, respBody
}

type frameJSON struct {
	Schema struct {
		Name   string `json:"name"`
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
	} `json:"schema"`
	Data struct {
		Values []json.RawMessage `json:"values"`
	} `json:"data"`
}

func decodeFrames(t *testing.T, body []byte) []frameJSON {
	t.Helper()
	var parsed struct {
		Results map[string]struct {
			Error  string      `json:"error"`
			Frames []frameJSON `json:"frames"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(body, &parsed), "body: %s", truncate(body, 500))
	result, ok := parsed.Results["A"]
	require.True(t, ok, "missing ref A in %s", truncate(body, 500))
	require.Empty(t, result.Error, "query error: %s", result.Error)
	return result.Frames
}

func labelNames(frame frameJSON) []string {
	names := make([]string, 0, len(frame.Schema.Fields))
	for _, field := range frame.Schema.Fields {
		if field.Name == "Time" || field.Name == "Value" {
			continue
		}
		names = append(names, field.Name)
	}
	return names
}

func frameColumns(t *testing.T, frame frameJSON) map[string][]string {
	t.Helper()
	columns := make(map[string][]string, len(frame.Schema.Fields))
	for i, field := range frame.Schema.Fields {
		require.Less(t, i, len(frame.Data.Values))
		var values []string
		if field.Name == "Time" || field.Name == "Value" {
			var numeric []json.RawMessage
			require.NoError(t, json.Unmarshal(frame.Data.Values[i], &numeric))
			values = make([]string, len(numeric))
		} else {
			require.NoError(t, json.Unmarshal(frame.Data.Values[i], &values))
		}
		columns[field.Name] = values
	}
	return columns
}

func labelValueBytes(t *testing.T, frame frameJSON) int {
	t.Helper()
	total := 0
	for name, values := range frameColumns(t, frame) {
		if name == "Time" || name == "Value" {
			continue
		}
		for _, value := range values {
			total += len(value)
		}
	}
	require.Positive(t, total)
	return total
}

func truncate(b []byte, n int) string {
	s := strings.ReplaceAll(string(b), "\n", " ")
	if len(s) > n {
		return s[:n]
	}
	return s
}
