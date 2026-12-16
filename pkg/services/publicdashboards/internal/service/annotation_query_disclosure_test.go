package service

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/services/dashboards"
	publicdashboards "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
)

// Query text a public viewer must not be able to read. These are placeholders,
// not credentials.
const (
	annotationExprSentinel         = "annotation_expr_sentinel{customer=acct-annotation}"
	annotationQuerySentinel        = "annotation_query_sentinel"
	annotationNestedQuerySentinel  = "annotation_nested_query_sentinel"
	annotationRawSQLSentinel       = "annotation_rawsql_sentinel"
	annotationLegacyExprSentinel   = "annotation_legacy_expr_sentinel"
	annotationLegacyRawSQLSentinel = "annotation_legacy_rawsql_sentinel"
	panelExprSentinel              = "panel_expr_sentinel"
	panelQuerySentinel             = "panel_query_sentinel"
	panelRawSQLSentinel            = "panel_rawsql_sentinel"
)

// TestPublicDashboardViewOmitsAnnotationQueryText checks the public dashboard
// view that GET /api/public/dashboards/{accessToken} returns. A caller who only
// has the share token, with annotation display turned off on the share, must
// not receive query text stored on annotation queries. Panel query text is
// held to the same rule.
func TestPublicDashboardViewOmitsAnnotationQueryText(t *testing.T) {
	// Placeholder share token. The service looks the dashboard up by this value.
	const accessToken = "00000000-0000-4000-8000-000000000001"

	testCases := []struct {
		name       string
		apiVersion string
		dashboard  func() *simplejson.Json
		hidden     []string
	}{
		{
			name:       "classic dashboard annotations",
			apiVersion: "",
			dashboard:  classicDashboardWithAnnotationQueries,
			hidden: []string{
				annotationExprSentinel,
				annotationNestedQuerySentinel,
				annotationRawSQLSentinel,
				panelExprSentinel,
				panelQuerySentinel,
				panelRawSQLSentinel,
			},
		},
		{
			name:       "v1 api version uses classic annotation targets",
			apiVersion: "v1beta1",
			dashboard:  classicDashboardWithAnnotationQueries,
			hidden: []string{
				annotationExprSentinel,
				annotationNestedQuerySentinel,
				annotationRawSQLSentinel,
				panelExprSentinel,
				panelQuerySentinel,
				panelRawSQLSentinel,
			},
		},
		{
			name:       "schema v2 annotation query specs",
			apiVersion: "v2beta1",
			dashboard:  schemaV2DashboardWithAnnotationQueries,
			hidden: []string{
				annotationExprSentinel,
				annotationQuerySentinel,
				annotationRawSQLSentinel,
				annotationLegacyExprSentinel,
				annotationLegacyRawSQLSentinel,
				panelExprSentinel,
				panelQuerySentinel,
				panelRawSQLSentinel,
			},
		},
		{
			name:       "schema v2alpha1 annotation query specs",
			apiVersion: "v2alpha1",
			dashboard:  schemaV2DashboardWithAnnotationQueries,
			hidden: []string{
				annotationExprSentinel,
				annotationQuerySentinel,
				annotationRawSQLSentinel,
				annotationLegacyExprSentinel,
				annotationLegacyRawSQLSentinel,
				panelExprSentinel,
				panelQuerySentinel,
				panelRawSQLSentinel,
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			now := time.Now()
			dash := &dashboards.Dashboard{
				UID:        "shared-overview",
				OrgID:      1,
				Data:       testCase.dashboard(),
				Slug:       "shared-overview",
				Created:    now,
				Updated:    now,
				Version:    1,
				APIVersion: testCase.apiVersion,
			}

			fakeStore := &publicdashboards.FakePublicDashboardStore{}
			fakeStore.On("FindByAccessToken", mock.Anything, accessToken).Return(&models.PublicDashboard{
				AccessToken:          accessToken,
				IsEnabled:            true,
				AnnotationsEnabled:   false,
				TimeSelectionEnabled: false,
				Share:                models.PublicShareType,
				OrgId:                dash.OrgID,
				DashboardUid:         dash.UID,
			}, nil)

			fakeDashboardService := &dashboards.FakeDashboardService{}
			fakeDashboardService.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil)

			service, _, _ := newPublicDashboardServiceImpl(t, nil, nil, fakeStore, fakeDashboardService, nil)

			viewed, err := service.GetPublicDashboardForView(t.Context(), accessToken)
			require.NoError(t, err)
			require.NotNil(t, viewed)

			// Same encoder ViewPublicDashboard uses for the HTTP body.
			resp := response.JSON(http.StatusOK, viewed)
			require.Equal(t, http.StatusOK, resp.Status())
			body := string(resp.Body())

			require.Contains(t, body, "Shared overview")
			for _, queryText := range testCase.hidden {
				if strings.Contains(body, queryText) {
					t.Errorf("public dashboard view disclosed query text %q", queryText)
				}
			}
		})
	}
}

func classicDashboardWithAnnotationQueries() *simplejson.Json {
	return simplejson.NewFromAny(map[string]any{
		"title": "Shared overview",
		"panels": []any{
			map[string]any{
				"id":    1,
				"type":  "timeseries",
				"title": "Requests",
				"targets": []any{
					map[string]any{
						"expr":   panelExprSentinel,
						"query":  panelQuerySentinel,
						"rawSql": panelRawSQLSentinel,
						"refId":  "A",
					},
				},
			},
		},
		"annotations": map[string]any{
			"list": []any{
				map[string]any{
					"name":   "Disabled metric annotation",
					"enable": false,
					"hide":   true,
					"datasource": map[string]any{
						"type": "prometheus",
						"uid":  "prom",
					},
					"target": map[string]any{
						"expr":  annotationExprSentinel,
						"refId": "Anno",
					},
				},
				map[string]any{
					"name":   "Enabled query annotation",
					"enable": true,
					"hide":   false,
					"datasource": map[string]any{
						"type": "elasticsearch",
						"uid":  "es",
					},
					"target": map[string]any{
						"query": map[string]any{
							"query_string": map[string]any{
								"query": annotationNestedQuerySentinel,
							},
						},
						"rawSql": "SELECT " + annotationRawSQLSentinel + " FROM accounts",
						"refId":  "Anno",
					},
				},
			},
		},
	})
}

func schemaV2DashboardWithAnnotationQueries() *simplejson.Json {
	return simplejson.NewFromAny(map[string]any{
		"title": "Shared overview",
		"elements": map[string]any{
			"panel-1": map[string]any{
				"kind": "Panel",
				"spec": map[string]any{
					"title": "Requests",
					"data": map[string]any{
						"spec": map[string]any{
							"queries": []any{
								map[string]any{
									"spec": map[string]any{
										"query": map[string]any{
											"spec": map[string]any{
												"expr":   panelExprSentinel,
												"query":  panelQuerySentinel,
												"rawSql": panelRawSQLSentinel,
												"refId":  "A",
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
		"annotations": []any{
			map[string]any{
				"kind": "AnnotationQuery",
				"spec": map[string]any{
					"name":   "Disabled metric annotation",
					"enable": false,
					"hide":   true,
					"query": map[string]any{
						"kind":    "DataQuery",
						"group":   "prometheus",
						"version": "v0",
						"spec": map[string]any{
							"expr":  annotationExprSentinel,
							"refId": "Anno",
						},
					},
				},
			},
			map[string]any{
				"kind": "AnnotationQuery",
				"spec": map[string]any{
					"name":   "Enabled query annotation",
					"enable": true,
					"query": map[string]any{
						"kind":    "DataQuery",
						"group":   "elasticsearch",
						"version": "v0",
						"spec": map[string]any{
							"query":  annotationQuerySentinel,
							"rawSql": "SELECT " + annotationRawSQLSentinel + " FROM accounts",
							"refId":  "Anno",
						},
					},
					"legacyOptions": map[string]any{
						"expr":   annotationLegacyExprSentinel,
						"rawSql": annotationLegacyRawSQLSentinel,
					},
				},
			},
		},
	})
}
