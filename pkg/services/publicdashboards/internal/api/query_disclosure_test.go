package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	publicdashboards "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/service"
	"github.com/grafana/grafana/pkg/setting"
)

// placeholderAccessToken is a nil UUID. It stands in for a public-dashboard
// share token and is not a credential from any deployment.
const placeholderAccessToken = "00000000-0000-0000-0000-000000000000"

// Query text and resource identifiers the public view is written to hide.
// Each value is unique so a response that still carries one field fails on its own.
const (
	promExprMarker             = "prom-expr-marker"
	cloudWatchSQLMarker        = "cw-insights-sql-marker"
	cloudWatchMathMarker       = "cw-math-expression-marker"
	cloudWatchLogsMarker       = "cw-logs-expression-marker"
	cloudWatchLogGroupMarker   = "cw-log-group-marker"
	azureKustoMarker           = "azure-kusto-marker"
	azureResourceMarker        = "azure-resource-uri-marker"
	graphiteTargetMarker       = "graphite-target-marker"
	graphiteTargetFullMarker   = "graphite-target-full-marker"
	rowGraphiteTargetMarker    = "row-graphite-target-marker"
	annotationExprMarker       = "annotation-expr-marker"
	annotationTargetMarker     = "annotation-target-marker"
	templateQueryMarker        = "template-variable-query-marker"
	v2SQLMarker                = "v2-sql-expression-marker"
	v2MathMarker               = "v2-math-expression-marker"
	v2AzureKustoMarker         = "v2-azure-kusto-marker"
	v2AzureResourceMarker      = "v2-azure-resource-uri-marker"
	v2GraphiteTargetMarker     = "v2-graphite-target-marker"
	v2GraphiteTargetFullMarker = "v2-graphite-target-full-marker"
	v2TemplateQueryMarker      = "v2-template-variable-query-marker"
)

func TestPublicDashboardViewHidesDatasourceQueries(t *testing.T) {
	t.Run("legacy panels rows annotations and variables", func(t *testing.T) {
		dash := legacyDashboardWithHiddenQueries()
		body := viewPublicDashboard(t, dash, placeholderAccessToken)

		require.Contains(t, body, "Visible legacy panel")
		assertQueryTextHidden(t, body,
			promExprMarker,
			cloudWatchSQLMarker,
			cloudWatchMathMarker,
			cloudWatchLogsMarker,
			cloudWatchLogGroupMarker,
			azureKustoMarker,
			azureResourceMarker,
			graphiteTargetMarker,
			graphiteTargetFullMarker,
			rowGraphiteTargetMarker,
			annotationExprMarker,
			annotationTargetMarker,
			templateQueryMarker,
		)
	})

	t.Run("v2 elements and variables", func(t *testing.T) {
		dash := v2DashboardWithHiddenQueries()
		body := viewPublicDashboard(t, dash, placeholderAccessToken)

		require.Contains(t, body, "Visible v2 panel")
		assertQueryTextHidden(t, body,
			v2SQLMarker,
			v2MathMarker,
			v2AzureKustoMarker,
			v2AzureResourceMarker,
			v2GraphiteTargetMarker,
			v2GraphiteTargetFullMarker,
			v2TemplateQueryMarker,
		)
	})
}

func assertQueryTextHidden(t *testing.T, body string, markers ...string) {
	t.Helper()
	var leaked []string
	for _, marker := range markers {
		if strings.Contains(body, marker) {
			leaked = append(leaked, marker)
		}
	}
	require.Empty(t, leaked, "public dashboard view returned datasource query text or resource identifiers")
}

// viewPublicDashboard performs the unauthenticated public view request against
// the real handler and service. Storage returns the dashboard document the
// editor saved; the handler is what a token holder receives.
func viewPublicDashboard(t *testing.T, dash *dashboards.Dashboard, accessToken string) string {
	t.Helper()

	fakeStore := &publicdashboards.FakePublicDashboardStore{}
	fakeStore.On("FindByAccessToken", mock.Anything, accessToken).Return(&models.PublicDashboard{
		AccessToken:  accessToken,
		DashboardUid: dash.UID,
		OrgId:        dash.OrgID,
		IsEnabled:    true,
		Share:        models.PublicShareType,
	}, nil)

	fakeDashboardService := &dashboards.FakeDashboardService{}
	fakeDashboardService.On("GetDashboard", mock.Anything, mock.MatchedBy(func(q *dashboards.GetDashboardQuery) bool {
		return q != nil && q.UID == dash.UID && q.OrgID == dash.OrgID
	})).Return(dash, nil)

	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", models.FeaturePublicDashboardsEmailSharing).Return(false)

	cfg := setting.NewCfg()
	cfg.PublicDashboardsEnabled = true
	features := featuremgmt.WithFeatures()

	svc := service.ProvideService(
		cfg,
		features,
		fakeStore,
		nil,
		nil,
		acimpl.ProvideAccessControl(features),
		service.ProvideServiceWrapper(fakeStore),
		fakeDashboardService,
		license,
	)

	server := setupTestServer(t, cfg, svc, anonymousUser)
	resp := callAPI(server, http.MethodGet, "/api/public/dashboards/"+accessToken, nil, t)
	require.Equal(t, http.StatusOK, resp.Code)
	return resp.Body.String()
}

func legacyDashboardWithHiddenQueries() *dashboards.Dashboard {
	data := simplejson.NewFromAny(map[string]any{
		"title": "Shared overview",
		"annotations": map[string]any{
			"list": []any{
				map[string]any{
					"name": "Deployments",
					"datasource": map[string]any{
						"type": "prometheus",
						"uid":  "prom",
					},
					"enable":    true,
					"iconColor": "red",
					"expr":      "changes(app_build_info{cluster=\"" + annotationExprMarker + "\"}[1m])",
					"target":    "events." + annotationTargetMarker,
				},
			},
		},
		"templating": map[string]any{
			"list": []any{
				map[string]any{
					"name":  "namespace",
					"type":  "query",
					"query": "label_values(kube_pod_info{cluster=\"" + templateQueryMarker + "\"}, namespace)",
					"datasource": map[string]any{
						"type": "prometheus",
						"uid":  "prom",
					},
				},
			},
		},
		"panels": []any{
			map[string]any{
				"id":    1,
				"type":  "timeseries",
				"title": "Visible legacy panel",
				"targets": []any{
					map[string]any{
						"refId": "A",
						"datasource": map[string]any{
							"type": "prometheus",
							"uid":  "prom",
						},
						"expr": "up{job=\"" + promExprMarker + "\"}",
					},
					map[string]any{
						"refId": "B",
						"datasource": map[string]any{
							"type": "cloudwatch",
							"uid":  "cw",
						},
						"queryMode":       "Metrics",
						"metricQueryType": 1,
						"sqlExpression":   "SELECT AVG(CPUUtilization) FROM SCHEMA(\"AWS/EC2\", InstanceId) WHERE InstanceId = '" + cloudWatchSQLMarker + "'",
						"expression":      "SEARCH('{AWS/EC2,InstanceId} MetricName=\"CPUUtilization\" " + cloudWatchMathMarker + "', 'Average', 300)",
					},
					map[string]any{
						"refId": "C",
						"datasource": map[string]any{
							"type": "cloudwatch",
							"uid":  "cw",
						},
						"queryMode":  "Logs",
						"expression": "fields @timestamp, @message | filter @logStream like /" + cloudWatchLogsMarker + "/",
						"logGroups": []any{
							map[string]any{
								"arn":  "arn:aws:logs:us-east-1:111122223333:log-group:" + cloudWatchLogGroupMarker,
								"name": cloudWatchLogGroupMarker,
							},
						},
					},
					map[string]any{
						"refId": "D",
						"datasource": map[string]any{
							"type": "grafana-azure-monitor-datasource",
							"uid":  "az",
						},
						"azureLogAnalytics": map[string]any{
							"query": "AzureActivity | where ResourceGroup == \"" + azureKustoMarker + "\" | project Caller",
							"resources": []any{
								"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/" + azureResourceMarker + "/providers/Microsoft.Compute/virtualMachines/vm",
							},
						},
					},
					map[string]any{
						"refId": "E",
						"datasource": map[string]any{
							"type": "graphite",
							"uid":  "graphite",
						},
						"target":     "servers." + graphiteTargetMarker + ".cpu.usage",
						"targetFull": "servers." + graphiteTargetFullMarker + ".cpu.usage",
					},
				},
			},
			map[string]any{
				"id":        2,
				"type":      "row",
				"title":     "Collapsed row",
				"collapsed": true,
				"panels": []any{
					map[string]any{
						"id":    3,
						"type":  "timeseries",
						"title": "Panel inside a row",
						"targets": []any{
							map[string]any{
								"refId": "A",
								"datasource": map[string]any{
									"type": "graphite",
									"uid":  "graphite",
								},
								"target": "servers." + rowGraphiteTargetMarker + ".cpu.usage",
							},
						},
					},
				},
			},
		},
	})

	return &dashboards.Dashboard{
		UID:   "dashlegacy",
		OrgID: 1,
		Title: "Shared overview",
		Data:  data,
	}
}

func v2DashboardWithHiddenQueries() *dashboards.Dashboard {
	data := simplejson.NewFromAny(map[string]any{
		"title": "Shared overview",
		"elements": map[string]any{
			"panel-1": map[string]any{
				"kind": "Panel",
				"spec": map[string]any{
					"id":    1,
					"title": "Visible v2 panel",
					"data": map[string]any{
						"kind": "QueryGroup",
						"spec": map[string]any{
							"queries": []any{
								map[string]any{
									"kind": "PanelQuery",
									"spec": map[string]any{
										"refId": "A",
										"query": map[string]any{
											"kind": "cloudwatch",
											"spec": map[string]any{
												"sqlExpression": "SELECT AVG(CPUUtilization) FROM SCHEMA(\"AWS/EC2\", InstanceId) WHERE InstanceId = '" + v2SQLMarker + "'",
												"expression":    "SEARCH('{AWS/EC2,InstanceId} " + v2MathMarker + "', 'Average', 300)",
											},
										},
									},
								},
								map[string]any{
									"kind": "PanelQuery",
									"spec": map[string]any{
										"refId": "B",
										"query": map[string]any{
											"kind": "azuremonitor",
											"spec": map[string]any{
												"azureLogAnalytics": map[string]any{
													"query": "AzureActivity | where ResourceGroup == \"" + v2AzureKustoMarker + "\"",
													"resources": []any{
														"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/" + v2AzureResourceMarker,
													},
												},
											},
										},
									},
								},
								map[string]any{
									"kind": "PanelQuery",
									"spec": map[string]any{
										"refId": "C",
										"query": map[string]any{
											"kind": "graphite",
											"spec": map[string]any{
												"target":     "servers." + v2GraphiteTargetMarker + ".cpu",
												"targetFull": "servers." + v2GraphiteTargetFullMarker + ".cpu",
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
		"variables": []any{
			map[string]any{
				"kind": "QueryVariable",
				"spec": map[string]any{
					"name":  "namespace",
					"query": "label_values(kube_pod_info{cluster=\"" + v2TemplateQueryMarker + "\"}, namespace)",
				},
			},
		},
	})

	return &dashboards.Dashboard{
		UID:        "dashv2",
		OrgID:      1,
		Title:      "Shared overview",
		APIVersion: "v2beta1",
		Data:       data,
	}
}
