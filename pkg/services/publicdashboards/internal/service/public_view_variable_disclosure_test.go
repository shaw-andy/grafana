package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	publicdashboards "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	publicdashboardsapi "github.com/grafana/grafana/pkg/services/publicdashboards/internal/api"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// Placeholders stand in for query text and a hidden constant value. They are not secrets.
const (
	promVariableQuery       = "PROM_VARIABLE_QUERY"
	promVariableDefinition  = "PROM_VARIABLE_DEFINITION"
	sqlVariableQuery        = "SQL_VARIABLE_QUERY"
	hiddenConstantValue     = "HIDDEN_CONSTANT_VALUE"
	customVariableQuery     = "CUSTOM_VARIABLE_QUERY"
	intervalVariableQuery   = "INTERVAL_VARIABLE_QUERY"
	datasourceVariableQuery = "DATASOURCE_VARIABLE_QUERY"
	panelExpr               = "PANEL_EXPR_SHOULD_BE_STRIPPED"
	panelSQL                = "PANEL_SQL_SHOULD_BE_STRIPPED"
	v2VariableExpr          = "V2_VARIABLE_EXPR"
	v2VariableSQL           = "V2_VARIABLE_SQL"
	v2VariableDefinition    = "V2_VARIABLE_DEFINITION"
	v2LegacyStringQuery     = "V2_LEGACY_STRING_QUERY"
	v2HiddenConstantValue   = "V2_HIDDEN_CONSTANT_VALUE"
	v2CustomVariableQuery   = "V2_CUSTOM_VARIABLE_QUERY"
	rowVariableQuery        = "ROW_VARIABLE_QUERY"
	rowVariableDefinition   = "ROW_VARIABLE_DEFINITION"
	rowHiddenConstantValue  = "ROW_HIDDEN_CONSTANT_VALUE"
	tabVariableQuery        = "TAB_VARIABLE_QUERY"
	tabVariableDefinition   = "TAB_VARIABLE_DEFINITION"
	tabHiddenConstantValue  = "TAB_HIDDEN_CONSTANT_VALUE"
	v2PanelExpr             = "V2_PANEL_EXPR_SHOULD_BE_STRIPPED"
	otherDashboardTitle     = "other-public-dashboard"
	chosenQueryOption       = "chosen-option"
	chosenSQLOption         = "chosen-sql-option"
	chosenCustomOption      = "chosen-custom"
	chosenIntervalOption    = "5m"
	chosenDatasourceOption  = "prom-uid"
	chosenV2Option          = "chosen-v2-option"
	chosenV2LegacyOption    = "chosen-v2-legacy"
	chosenV2CustomOption    = "chosen-v2-custom"
	chosenRowOption         = "chosen-row-option"
	chosenTabOption         = "chosen-tab-option"
)

// accessToken is a synthetic public-dashboard token, not a credential.
const accessToken = "12345678-1234-4234-8234-123456789abc"
const otherAccessToken = "22345678-1234-4234-8234-123456789abc"

func TestPublicDashboardViewOmitsTemplateVariableQueries(t *testing.T) {
	t.Run("classic dashboard", func(t *testing.T) {
		for _, apiVersion := range []string{"", "v0alpha1", "v1alpha1"} {
			t.Run(apiVersionLabel(apiVersion), func(t *testing.T) {
				body := viewDashboard(t, classicDashboard(), apiVersion, accessToken)
				assertVariableQueriesHidden(t, body, classicExpectations())
				assertBoundToRequestedDashboard(t, body, "classic-public-dashboard")
			})
		}
	})

	t.Run("v2 dashboard with top-level, row, and tab variables", func(t *testing.T) {
		for _, apiVersion := range []string{"v2alpha1", "v2beta1"} {
			t.Run(apiVersion, func(t *testing.T) {
				body := viewDashboard(t, v2Dashboard(), apiVersion, accessToken)
				assertVariableQueriesHidden(t, body, v2Expectations())
				assertBoundToRequestedDashboard(t, body, "v2-public-dashboard")
			})
		}
	})

	t.Run("anonymous view endpoint returns the sanitized document", func(t *testing.T) {
		classicBody := viewDashboardHTTP(t, classicDashboard(), "", accessToken)
		require.Equal(t, http.StatusOK, classicBody.status)
		assertVariableQueriesHidden(t, classicBody.body, classicExpectations())
		assertBoundToRequestedDashboard(t, classicBody.body, "classic-public-dashboard")

		v2Body := viewDashboardHTTP(t, v2Dashboard(), "v2beta1", accessToken)
		require.Equal(t, http.StatusOK, v2Body.status)
		assertVariableQueriesHidden(t, v2Body.body, v2Expectations())
		assertBoundToRequestedDashboard(t, v2Body.body, "v2-public-dashboard")
	})
}

type variableExpectation struct {
	name           string
	selectedOption string
	hiddenValues   []string
}

func classicExpectations() []variableExpectation {
	return []variableExpectation{
		{name: "region", selectedOption: chosenQueryOption, hiddenValues: []string{promVariableQuery, promVariableDefinition}},
		{name: "host", selectedOption: chosenSQLOption, hiddenValues: []string{sqlVariableQuery}},
		{name: "custom", selectedOption: chosenCustomOption, hiddenValues: []string{customVariableQuery}},
		{name: "interval", selectedOption: chosenIntervalOption, hiddenValues: []string{intervalVariableQuery}},
		{name: "datasource", selectedOption: chosenDatasourceOption, hiddenValues: []string{datasourceVariableQuery}},
		{hiddenValues: []string{hiddenConstantValue}},
	}
}

func v2Expectations() []variableExpectation {
	return []variableExpectation{
		{name: "namespace", selectedOption: chosenV2Option, hiddenValues: []string{v2VariableExpr, v2VariableSQL, v2VariableDefinition}},
		{name: "legacy_query", selectedOption: chosenV2LegacyOption, hiddenValues: []string{v2LegacyStringQuery}},
		{name: "v2custom", selectedOption: chosenV2CustomOption, hiddenValues: []string{v2CustomVariableQuery}},
		{hiddenValues: []string{v2HiddenConstantValue}},
		{name: "row_query", selectedOption: chosenRowOption, hiddenValues: []string{rowVariableQuery, rowVariableDefinition}},
		{hiddenValues: []string{rowHiddenConstantValue}},
		{name: "tab_query", selectedOption: chosenTabOption, hiddenValues: []string{tabVariableQuery, tabVariableDefinition}},
		{hiddenValues: []string{tabHiddenConstantValue}},
	}
}

func assertVariableQueriesHidden(t *testing.T, body string, expectations []variableExpectation) {
	t.Helper()
	require.NotContains(t, body, panelExpr)
	require.NotContains(t, body, panelSQL)
	require.NotContains(t, body, v2PanelExpr)
	for _, exp := range expectations {
		if exp.name != "" {
			require.Contains(t, body, exp.name)
		}
		if exp.selectedOption != "" {
			require.Contains(t, body, exp.selectedOption)
		}
		for _, hidden := range exp.hiddenValues {
			require.NotContains(t, body, hidden)
		}
	}
}

func assertBoundToRequestedDashboard(t *testing.T, body string, title string) {
	t.Helper()
	require.Contains(t, body, title)
	require.NotContains(t, body, otherDashboardTitle)
}

func viewDashboard(t *testing.T, data map[string]any, apiVersion string, token string) string {
	t.Helper()
	dash := dashboardFromMap(t, data, apiVersion)
	other := dashboardFromMap(t, map[string]any{"title": otherDashboardTitle, "templating": map[string]any{"list": []any{}}}, "")
	other.UID = "other-dashboard"

	pub := &models.PublicDashboard{
		Uid:          "pub-1",
		DashboardUid: dash.UID,
		OrgId:        7,
		AccessToken:  token,
		IsEnabled:    true,
		Share:        models.PublicShareType,
	}
	otherPub := &models.PublicDashboard{
		Uid:          "pub-2",
		DashboardUid: other.UID,
		OrgId:        7,
		AccessToken:  otherAccessToken,
		IsEnabled:    true,
		Share:        models.PublicShareType,
	}

	fakeStore := &publicdashboards.FakePublicDashboardStore{}
	fakeStore.On("FindByAccessToken", mock.Anything, token).Return(pub, nil)
	fakeStore.On("FindByAccessToken", mock.Anything, otherAccessToken).Return(otherPub, nil)

	fakeDashboardService := &dashboards.FakeDashboardService{}
	fakeDashboardService.On("GetDashboard", mock.Anything, mock.MatchedBy(func(q *dashboards.GetDashboardQuery) bool {
		return q != nil && q.UID == dash.UID && q.OrgID == pub.OrgId
	})).Return(dash, nil)
	fakeDashboardService.On("GetDashboard", mock.Anything, mock.MatchedBy(func(q *dashboards.GetDashboardQuery) bool {
		return q != nil && q.UID == other.UID && q.OrgID == otherPub.OrgId
	})).Return(other, nil)

	svc, _, _ := newPublicDashboardServiceImpl(t, nil, nil, fakeStore, fakeDashboardService, nil)
	view, err := svc.GetPublicDashboardForView(t.Context(), token)
	require.NoError(t, err)

	encoded, err := json.Marshal(view)
	require.NoError(t, err)
	return string(encoded)
}

type httpResult struct {
	status int
	body   string
}

func viewDashboardHTTP(t *testing.T, data map[string]any, apiVersion string, token string) httpResult {
	t.Helper()
	dash := dashboardFromMap(t, data, apiVersion)
	pub := &models.PublicDashboard{
		Uid:          "pub-1",
		DashboardUid: dash.UID,
		OrgId:        7,
		AccessToken:  token,
		IsEnabled:    true,
		Share:        models.PublicShareType,
	}
	other := dashboardFromMap(t, map[string]any{"title": otherDashboardTitle}, "")
	other.UID = "other-dashboard"
	otherPub := &models.PublicDashboard{
		Uid:          "pub-2",
		DashboardUid: other.UID,
		OrgId:        7,
		AccessToken:  otherAccessToken,
		IsEnabled:    true,
		Share:        models.PublicShareType,
	}

	fakeStore := &publicdashboards.FakePublicDashboardStore{}
	fakeStore.On("FindByAccessToken", mock.Anything, token).Return(pub, nil)
	fakeStore.On("FindByAccessToken", mock.Anything, otherAccessToken).Return(otherPub, nil)
	fakeDashboardService := &dashboards.FakeDashboardService{}
	fakeDashboardService.On("GetDashboard", mock.Anything, mock.MatchedBy(func(q *dashboards.GetDashboardQuery) bool {
		return q != nil && q.UID == dash.UID && q.OrgID == pub.OrgId
	})).Return(dash, nil)
	fakeDashboardService.On("GetDashboard", mock.Anything, mock.MatchedBy(func(q *dashboards.GetDashboardQuery) bool {
		return q != nil && q.UID == other.UID && q.OrgID == otherPub.OrgId
	})).Return(other, nil)

	svc, _, cfg := newPublicDashboardServiceImpl(t, nil, nil, fakeStore, fakeDashboardService, nil)
	server := newAnonymousPublicDashboardServer(t, svc, cfg)

	recorder := callPublicView(t, server, "/api/public/dashboards/"+token)
	return httpResult{status: recorder.Code, body: recorder.Body.String()}
}

func newAnonymousPublicDashboardServer(t *testing.T, svc *PublicDashboardServiceImpl, cfg *setting.Cfg) *web.Mux {
	t.Helper()
	if cfg == nil {
		cfg = setting.NewCfg()
	}
	cfg.PublicDashboardsEnabled = true

	rr := routing.NewRouteRegister()
	ac := acimpl.ProvideAccessControl(featuremgmt.WithFeatures())
	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", models.FeaturePublicDashboardsEmailSharing).Return(false).Maybe()
	publicdashboardsapi.ProvideApi(svc, rr, ac, featuremgmt.WithFeatures(), &publicdashboardsapi.Middleware{}, cfg, license)

	m := web.New()
	m.Use(func(c *web.Context) {
		reqCtx := &contextmodel.ReqContext{
			Context:      c,
			SignedInUser: &user.SignedInUser{IsAnonymous: true},
			IsSignedIn:   false,
			Logger:       log.New("publicdashboards-test"),
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})
	rr.Register(m.Router)
	return m
}

func callPublicView(t *testing.T, server *web.Mux, path string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, path, nil)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)
	return recorder
}

func dashboardFromMap(t *testing.T, data map[string]any, apiVersion string) *dashboards.Dashboard {
	t.Helper()
	encoded, err := json.Marshal(data)
	require.NoError(t, err)
	parsed, err := simplejson.NewJson(encoded)
	require.NoError(t, err)
	return &dashboards.Dashboard{
		UID:        "dash-with-variables",
		OrgID:      7,
		Data:       parsed,
		APIVersion: apiVersion,
	}
}

func apiVersionLabel(apiVersion string) string {
	if apiVersion == "" {
		return "legacy"
	}
	return apiVersion
}

func classicDashboard() map[string]any {
	return map[string]any{
		"title": "classic-public-dashboard",
		"panels": []any{
			map[string]any{
				"id":   1,
				"type": "timeseries",
				"targets": []any{
					map[string]any{"refId": "A", "expr": panelExpr, "datasource": map[string]any{"type": "prometheus", "uid": "prom"}},
					map[string]any{"refId": "B", "rawSql": panelSQL, "query": panelSQL, "datasource": map[string]any{"type": "mysql", "uid": "mysql"}},
				},
			},
		},
		"templating": map[string]any{
			"list": []any{
				map[string]any{
					"name":       "region",
					"type":       "query",
					"query":      promVariableQuery,
					"definition": promVariableDefinition,
					"hide":       0,
					"current":    map[string]any{"text": chosenQueryOption, "value": chosenQueryOption},
				},
				map[string]any{
					"name": "host",
					"type": "query",
					"query": map[string]any{
						"refId":  "StandardVariableQuery",
						"rawSql": sqlVariableQuery,
					},
					"definition": sqlVariableQuery,
					"hide":       0,
					"current":    map[string]any{"text": chosenSQLOption, "value": chosenSQLOption},
				},
				map[string]any{
					"name":    "custom",
					"type":    "custom",
					"query":   customVariableQuery,
					"hide":    0,
					"current": map[string]any{"text": chosenCustomOption, "value": chosenCustomOption},
				},
				map[string]any{
					"name":    "interval",
					"type":    "interval",
					"query":   intervalVariableQuery,
					"hide":    0,
					"current": map[string]any{"text": chosenIntervalOption, "value": chosenIntervalOption},
				},
				map[string]any{
					"name":    "datasource",
					"type":    "datasource",
					"query":   datasourceVariableQuery,
					"hide":    0,
					"current": map[string]any{"text": chosenDatasourceOption, "value": chosenDatasourceOption},
				},
				map[string]any{
					"name":  "hidden_constant",
					"type":  "constant",
					"query": hiddenConstantValue,
					"hide":  2,
					"current": map[string]any{
						"text":  hiddenConstantValue,
						"value": hiddenConstantValue,
					},
					"options": []any{
						map[string]any{"text": hiddenConstantValue, "value": hiddenConstantValue, "selected": true},
					},
				},
			},
		},
	}
}

func v2Dashboard() map[string]any {
	return map[string]any{
		"title": "v2-public-dashboard",
		"elements": map[string]any{
			"panel-1": map[string]any{
				"kind": "Panel",
				"spec": map[string]any{
					"data": map[string]any{
						"kind": "QueryGroup",
						"spec": map[string]any{
							"queries": []any{
								map[string]any{
									"kind": "PanelQuery",
									"spec": map[string]any{
										"query": map[string]any{
											"kind": "DataQuery",
											"spec": map[string]any{"expr": v2PanelExpr, "refId": "A"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		"variables": []any{
			map[string]any{
				"kind": "QueryVariable",
				"spec": map[string]any{
					"name": "namespace",
					"current": map[string]any{
						"text":  chosenV2Option,
						"value": chosenV2Option,
					},
					"query": map[string]any{
						"kind": "DataQuery",
						"spec": map[string]any{
							"expr":   v2VariableExpr,
							"rawSql": v2VariableSQL,
							"refId":  "A",
						},
					},
					"definition": v2VariableDefinition,
					"hide":       "dontHide",
				},
			},
			map[string]any{
				"kind": "QueryVariable",
				"spec": map[string]any{
					"name": "legacy_query",
					"current": map[string]any{
						"text":  chosenV2LegacyOption,
						"value": chosenV2LegacyOption,
					},
					"query": map[string]any{
						"kind": "DataQuery",
						"spec": map[string]any{"__legacyStringValue": v2LegacyStringQuery},
					},
					"hide": "dontHide",
				},
			},
			map[string]any{
				"kind": "CustomVariable",
				"spec": map[string]any{
					"name":    "v2custom",
					"query":   v2CustomVariableQuery,
					"current": map[string]any{"text": chosenV2CustomOption, "value": chosenV2CustomOption},
					"hide":    "dontHide",
				},
			},
			map[string]any{
				"kind": "ConstantVariable",
				"spec": map[string]any{
					"name":  "hidden_constant",
					"query": v2HiddenConstantValue,
					"current": map[string]any{
						"text":  v2HiddenConstantValue,
						"value": v2HiddenConstantValue,
					},
					"hide": "hideVariable",
				},
			},
		},
		"layout": map[string]any{
			"kind": "RowsLayout",
			"spec": map[string]any{
				"rows": []any{
					map[string]any{
						"kind": "RowsLayoutRow",
						"spec": map[string]any{
							"title": "row",
							"variables": []any{
								map[string]any{
									"kind": "QueryVariable",
									"spec": map[string]any{
										"name":       "row_query",
										"definition": rowVariableDefinition,
										"query": map[string]any{
											"kind": "DataQuery",
											"spec": map[string]any{"expr": rowVariableQuery},
										},
										"current": map[string]any{"text": chosenRowOption, "value": chosenRowOption},
										"hide":    "dontHide",
									},
								},
								map[string]any{
									"kind": "ConstantVariable",
									"spec": map[string]any{
										"name":    "row_constant",
										"query":   rowHiddenConstantValue,
										"current": map[string]any{"text": rowHiddenConstantValue, "value": rowHiddenConstantValue},
										"hide":    "hideVariable",
									},
								},
							},
						},
					},
					map[string]any{
						"kind": "RowsLayoutRow",
						"spec": map[string]any{
							"title": "nested tabs",
							"layout": map[string]any{
								"kind": "TabsLayout",
								"spec": map[string]any{
									"tabs": []any{
										map[string]any{
											"kind": "TabsLayoutTab",
											"spec": map[string]any{
												"title": "tab",
												"variables": []any{
													map[string]any{
														"kind": "QueryVariable",
														"spec": map[string]any{
															"name":       "tab_query",
															"definition": tabVariableDefinition,
															"query": map[string]any{
																"kind": "DataQuery",
																"spec": map[string]any{"rawSql": tabVariableQuery},
															},
															"current": map[string]any{"text": chosenTabOption, "value": chosenTabOption},
															"hide":    "dontHide",
														},
													},
													map[string]any{
														"kind": "ConstantVariable",
														"spec": map[string]any{
															"name":    "tab_constant",
															"query":   tabHiddenConstantValue,
															"current": map[string]any{"text": tabHiddenConstantValue, "value": tabHiddenConstantValue},
															"hide":    "hideVariable",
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
			},
		},
	}
}
