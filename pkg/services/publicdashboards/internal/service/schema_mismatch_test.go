package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/gtime"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	publicdashboards "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/service/intervalv2"
	"github.com/grafana/grafana/pkg/services/query"
	"github.com/grafana/grafana/pkg/tsdb/grafanads"
)

// Markers planted in a classic dashboard document. They are not credentials.
const (
	publicAccessTokenPlaceholder = "public-dashboard-access-token-placeholder"
	visibleExpr                  = "visible_metric"
	visibleDatasourceUID         = "prom-visible"
	smuggledRawSQL               = "SELECT secret_marker FROM hidden_table"
	smuggledExpr                 = "smuggled_metric"
	smuggledQueryText            = "smuggled_query_text"
	smuggledDatasourceUID        = "restricted-ds"
	classicTimeFrom              = "2026-01-01T00:00:00.000Z"
	classicTimeTo                = "2026-01-01T01:00:00.000Z"
	widenedTimeFrom              = "2020-01-01T00:00:00.000Z"
	widenedTimeTo                = "2025-01-01T00:00:00.000Z"
)

// executedPublicQuery is one query the public query endpoint handed to the datasource layer.
type executedPublicQuery struct {
	rawSQL        string
	expr          string
	query         string
	datasourceUID string
	body          string
	// queryScopes are the datasources:query scopes of the requester used for that call.
	queryScopes []string
}

// TestPublicDashboardSchemaMismatch is the spec for the public-dashboard schema split.
// A classic dashboard (API version empty, v0, or v1) can store an elements object because
// the v0 spec is unstructured and admission keeps it. The view sanitizer then walks only
// panels, while the query builder treats any elements object as schema v2 and runs those
// queries as the internal service identity.
//
// These cases fail while that split is present. They pass once view sanitizing, query
// building, and annotation time all use one schema choice. On a classic dashboard the
// elements object is not returned with query text, is not executed, and does not select
// the annotation window. A v2 dashboard still sanitizes and still runs its element queries.
func TestPublicDashboardSchemaMismatch(t *testing.T) {
	for _, apiVersion := range []string{"", "v0alpha1", "v1alpha1", "v1beta1", "v1"} {
		t.Run("classic/"+apiVersionLabel(apiVersion), func(t *testing.T) {
			t.Run("view strips smuggled query text", func(t *testing.T) {
				dash := storedClassicDashboard(t, apiVersion)
				require.Contains(t, mustJSON(t, dash.Data), smuggledRawSQL)

				view, err := newSchemaMismatchService(t, dash, nil, nil).
					GetPublicDashboardForView(context.Background(), publicAccessTokenPlaceholder)
				require.NoError(t, err)

				body := mustJSON(t, view.Dashboard)
				require.NotContains(t, body, smuggledRawSQL)
				require.NotContains(t, body, smuggledExpr)
				require.NotContains(t, body, smuggledQueryText)
				require.NotContains(t, body, visibleExpr)
				require.Contains(t, body, "Visible panel")
			})

			t.Run("query runs the visible panel and not the elements object", func(t *testing.T) {
				fakeQuery, executed := newRecordingQueryService()
				svc := newSchemaMismatchService(t, storedClassicDashboard(t, apiVersion), fakeQuery, nil)

				visible, err := svc.GetQueryDataResponse(context.Background(), false, publicQueryDTO(), 2, publicAccessTokenPlaceholder)
				require.NoError(t, err)
				require.NotNil(t, visible)
				got := executed()
				require.Len(t, got, 1)
				require.Equal(t, visibleExpr, got[0].expr)
				require.Empty(t, got[0].rawSQL)
				require.Empty(t, got[0].query)
				require.Equal(t, visibleDatasourceUID, got[0].datasourceUID)
				require.NotContains(t, got[0].body, smuggledRawSQL)
				require.NotContains(t, got[0].body, smuggledDatasourceUID)
			})

			t.Run("query does not execute an elements-only panel", func(t *testing.T) {
				fakeQuery, executed := newRecordingQueryService()
				svc := newSchemaMismatchService(t, storedClassicDashboard(t, apiVersion), fakeQuery, nil)

				resp, err := svc.GetQueryDataResponse(context.Background(), false, publicQueryDTO(), 99, publicAccessTokenPlaceholder)
				// Recording the call is the failure even when the handler also returns an error.
				require.Emptyf(t, executed(), "public query issued elements queries: %+v", executed())
				require.Error(t, err)
				require.Nil(t, resp)
			})

			t.Run("elements panel id that collides with a visible panel does not replace it", func(t *testing.T) {
				fakeQuery, executed := newRecordingQueryService()
				svc := newSchemaMismatchService(t, storedClassicDashboard(t, apiVersion, withCollidingElementID(2)), fakeQuery, nil)

				resp, err := svc.GetQueryDataResponse(context.Background(), false, publicQueryDTO(), 2, publicAccessTokenPlaceholder)
				require.NoError(t, err)
				require.NotNil(t, resp)
				got := executed()
				require.Len(t, got, 1)
				require.Equal(t, visibleExpr, got[0].expr)
				require.Equal(t, visibleDatasourceUID, got[0].datasourceUID)
				require.NotContains(t, got[0].body, smuggledRawSQL)
				require.NotContains(t, got[0].body, smuggledExpr)
				require.NotContains(t, got[0].body, smuggledQueryText)
			})

			t.Run("annotations use the classic time range", func(t *testing.T) {
				prev := NewTimeRange
				t.Cleanup(func() { NewTimeRange = prev })
				NewTimeRange = gtime.NewTimeRange

				dash := storedClassicDashboard(t, apiVersion)
				annoType := "dashboard"
				dash = AddAnnotationsToDashboard(t, dash, []models.DashAnnotation{{
					Datasource: CreateDatasource("grafana", grafanads.DatasourceUID),
					Enable:     true,
					Name:       "builtin",
					Type:       &annoType,
				}})

				var captured *annotations.ItemQuery
				repo := &annotations.FakeAnnotationsRepo{}
				repo.On("Find", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
					captured = args.Get(1).(*annotations.ItemQuery)
				}).Return([]*annotations.ItemDTO{}, nil)

				_, err := newSchemaMismatchService(t, dash, nil, repo).
					FindAnnotations(context.Background(), models.AnnotationsQueryDTO{}, publicAccessTokenPlaceholder)
				require.NoError(t, err)
				require.NotNil(t, captured)

				from, to := classicRangeMillis(t)
				require.Equal(t, from, captured.From)
				require.Equal(t, to, captured.To)
			})
		})
	}

	t.Run("v2 dashboard still sanitizes and executes element queries", func(t *testing.T) {
		view, err := newSchemaMismatchService(t, storedClassicDashboard(t, "v2beta1"), nil, nil).
			GetPublicDashboardForView(context.Background(), publicAccessTokenPlaceholder)
		require.NoError(t, err)
		body := mustJSON(t, view.Dashboard)
		require.NotContains(t, body, smuggledRawSQL)
		require.NotContains(t, body, smuggledExpr)
		require.NotContains(t, body, smuggledQueryText)

		fakeQuery, executed := newRecordingQueryService()
		resp, err := newSchemaMismatchService(t, storedClassicDashboard(t, "v2beta1"), fakeQuery, nil).
			GetQueryDataResponse(context.Background(), false, publicQueryDTO(), 99, publicAccessTokenPlaceholder)
		require.NoError(t, err)
		require.NotNil(t, resp)
		got := executed()
		require.Len(t, got, 1)
		require.Equal(t, smuggledRawSQL, got[0].rawSQL)
		require.Equal(t, smuggledExpr, got[0].expr)
		require.Equal(t, smuggledQueryText, got[0].query)
		require.Equal(t, smuggledDatasourceUID, got[0].datasourceUID)
	})
}

type specOption func(map[string]any)

func withCollidingElementID(id int64) specOption {
	return func(spec map[string]any) {
		elements := spec["elements"].(map[string]any)
		hidden := elements["hidden"].(map[string]any)
		hiddenSpec := hidden["spec"].(map[string]any)
		hiddenSpec["id"] = id
	}
}

// storedClassicDashboard is the dashboard GetDashboard returns after a v0 document
// with an elements object is stored. The v0 spec is unstructured, so a JSON round
// trip keeps elements. apiVersion is the version segment stored on the legacy
// dashboard (empty, v0, or v1), which is what the public view sanitizer reads.
func storedClassicDashboard(t *testing.T, apiVersion string, opts ...specOption) *dashboards.Dashboard {
	t.Helper()

	spec := classicSpec()
	for _, opt := range opts {
		opt(spec)
	}

	// A classic body posted to /api/dashboards/db is rejected when elements sits at
	// the top of that body. The document under test is the v0 spec, which is not
	// rejected there.
	require.True(t, dashboards.LooksLikeV2Spec(spec))

	stored := roundTripV0Dashboard(t, spec)
	gv, err := schema.ParseGroupVersion(stored.APIVersion)
	require.NoError(t, err)
	require.Equal(t, "v0alpha1", gv.Version)
	_, hasElements := stored.Spec.Object["elements"]
	require.True(t, hasElements, "v0 spec dropped the elements object")

	return &dashboards.Dashboard{
		UID:        stored.Name,
		OrgID:      1,
		Title:      "Classic",
		Data:       simplejson.NewFromAny(stored.Spec.Object),
		APIVersion: apiVersion,
	}
}

func classicSpec() map[string]any {
	return map[string]any{
		"title":         "Classic",
		"schemaVersion": 41,
		"timezone":      "UTC",
		"time": map[string]any{
			"from": classicTimeFrom,
			"to":   classicTimeTo,
		},
		// A version check that looks for elements reads this wider window.
		"timeSettings": map[string]any{
			"from":     widenedTimeFrom,
			"to":       widenedTimeTo,
			"timezone": "UTC",
		},
		"panels": []any{
			map[string]any{
				"id":    int64(2),
				"type":  "timeseries",
				"title": "Visible panel",
				"datasource": map[string]any{
					"type": "prometheus",
					"uid":  visibleDatasourceUID,
				},
				"targets": []any{
					map[string]any{
						"refId": "A",
						"expr":  visibleExpr,
						"datasource": map[string]any{
							"type": "prometheus",
							"uid":  visibleDatasourceUID,
						},
					},
				},
			},
		},
		"elements": map[string]any{
			"hidden": map[string]any{
				"kind": "Panel",
				"spec": map[string]any{
					"id": int64(99),
					"data": map[string]any{
						"spec": map[string]any{
							"queries": []any{
								map[string]any{
									"spec": map[string]any{
										"query": map[string]any{
											"kind":  "DataQuery",
											"group": "mysql",
											"spec": map[string]any{
												"refId":  "A",
												"rawSql": smuggledRawSQL,
												"expr":   smuggledExpr,
												"query":  smuggledQueryText,
												"datasource": map[string]any{
													"type": "mysql",
													"uid":  smuggledDatasourceUID,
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

// roundTripV0Dashboard encodes the spec as a v0 dashboard and reads it back.
// v0 DashboardSpec is an unstructured map, so unknown fields such as elements survive.
func roundTripV0Dashboard(t *testing.T, spec map[string]any) *dashv0.Dashboard {
	t.Helper()

	dash := dashv0.NewDashboard()
	dash.APIVersion = dashv0.APIVERSION
	dash.Kind = "Dashboard"
	dash.Name = "dashuid"
	dash.Namespace = "default"
	dash.Spec.Object = spec

	raw, err := json.Marshal(dash)
	require.NoError(t, err)
	restored := &dashv0.Dashboard{}
	require.NoError(t, json.Unmarshal(raw, restored))
	require.NotNil(t, restored.Spec.Object)
	return restored
}

func newSchemaMismatchService(t *testing.T, dash *dashboards.Dashboard, querySvc *query.FakeQueryService, anno annotations.Repository) *PublicDashboardServiceImpl {
	t.Helper()

	if anno == nil {
		anno = &annotations.FakeAnnotationsRepo{}
	}
	store := &publicdashboards.FakePublicDashboardStore{}
	store.On("FindByAccessToken", mock.Anything, publicAccessTokenPlaceholder).Return(&models.PublicDashboard{
		Uid:                "pubdash",
		DashboardUid:       dash.UID,
		OrgId:              dash.OrgID,
		IsEnabled:          true,
		Share:              models.PublicShareType,
		AnnotationsEnabled: true,
		AccessToken:        publicAccessTokenPlaceholder,
	}, nil)

	dashboardService := &dashboards.FakeDashboardService{}
	dashboardService.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil)

	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", mock.Anything).Return(false)

	return &PublicDashboardServiceImpl{
		AnnotationsRepo:    anno,
		log:                log.New("test.publicdashboards.schema"),
		intervalCalculator: intervalv2.NewCalculator(),
		dashboardService:   dashboardService,
		store:              store,
		serviceWrapper:     ProvideServiceWrapper(store),
		license:            license,
		features:           featuremgmt.WithFeatures(),
		QueryDataService:   querySvc,
	}
}

func newRecordingQueryService() (*query.FakeQueryService, func() []executedPublicQuery) {
	fake := &query.FakeQueryService{}
	var executed []executedPublicQuery
	fake.On("QueryData", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			requester := args.Get(1).(identity.Requester)
			req := args.Get(3).(dtos.MetricRequest)
			scopes := append([]string(nil), requester.GetPermissions()[datasources.ActionQuery]...)
			for _, q := range req.Queries {
				body, err := q.MarshalJSON()
				if err != nil {
					body = []byte(err.Error())
				}
				executed = append(executed, executedPublicQuery{
					rawSQL:        q.Get("rawSql").MustString(),
					expr:          q.Get("expr").MustString(),
					query:         q.Get("query").MustString(),
					datasourceUID: q.Get("datasource").Get("uid").MustString(),
					body:          string(body),
					queryScopes:   scopes,
				})
			}
		}).
		Return(&backend.QueryDataResponse{}, nil)
	return fake, func() []executedPublicQuery { return executed }
}

func publicQueryDTO() models.PublicDashboardQueryDTO {
	return models.PublicDashboardQueryDTO{IntervalMs: 1000, MaxDataPoints: 100}
}

func classicRangeMillis(t *testing.T) (int64, int64) {
	t.Helper()
	timeRange := gtime.NewTimeRange(classicTimeFrom, classicTimeTo)
	from, err := timeRange.ParseFrom(gtime.WithLocation(time.UTC))
	require.NoError(t, err)
	to, err := timeRange.ParseTo(gtime.WithLocation(time.UTC))
	require.NoError(t, err)
	return from.UnixMilli(), to.UnixMilli()
}

func mustJSON(t *testing.T, j *simplejson.Json) string {
	t.Helper()
	raw, err := j.Encode()
	require.NoError(t, err)
	return string(raw)
}

func apiVersionLabel(apiVersion string) string {
	if apiVersion == "" {
		return "empty"
	}
	return apiVersion
}
