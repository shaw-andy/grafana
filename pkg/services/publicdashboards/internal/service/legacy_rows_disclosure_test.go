package service_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apiserver/pkg/admission"

	dashv0 "github.com/grafana/grafana/apps/dashboard/pkg/apis/dashboard/v0alpha1"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/log"
	dashboardapi "github.com/grafana/grafana/pkg/registry/apis/dashboard"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	dashsvc "github.com/grafana/grafana/pkg/services/dashboards"
	dashboardservice "github.com/grafana/grafana/pkg/services/dashboards/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	pdinternal "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	pdapi "github.com/grafana/grafana/pkg/services/publicdashboards/internal/api"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/service"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/apistore"
	"github.com/grafana/grafana/pkg/web"
)

const (
	legacyRowExprMarker       = "legacy_row_expr_marker"
	legacyRowQueryMarker      = "legacy_row_query_marker"
	legacyRowSQLMarker        = "SELECT legacy_row_sql_marker"
	legacyCollapsedExprMarker = "legacy_collapsed_expr_marker"
	modernPanelExprMarker     = "modern_panel_expr_marker"
	collapsedGridRowSQLMarker = "SELECT collapsed_grid_row_sql_marker"
	publicDashboardTitle      = "Legacy rows disclosure"
)

// TestPublicDashboardViewHidesQueriesFromLegacyRows stores a pre-grid dashboard through
// the v0 save path and loads it from the unauthenticated public dashboard view.
// Query text must not be present in that response.
func TestPublicDashboardViewHidesQueriesFromLegacyRows(t *testing.T) {
	document := legacyRowsDashboard()

	t.Run("provisioned dashboard body is stored as v0 and served without query text", func(t *testing.T) {
		// createDashboardJSON assigns the file contents with NewDashboardFromJson and does not
		// rewrite panels or rows. SaveProvisionedDashboard then stores that JSON through the v0 command.
		loaded := dashsvc.NewDashboardFromJson(document)
		loaded.OrgID = 1
		cmd := &dashsvc.SaveDashboardCommand{
			Dashboard: loaded.Data,
			OrgID:     loaded.OrgID,
			Overwrite: true,
		}
		obj, err := dashboardservice.LegacySaveCommandToUnstructured(cmd, "default")
		require.NoError(t, err)
		require.Equal(t, dashv0.APIVERSION, obj.GetAPIVersion())

		persisted := admitAndPersistV0(t, obj)
		body := viewPublicDashboard(t, persisted)
		assertQueryTextHidden(t, body)
	})

	t.Run("legacy dashboard save is stored as v0 and served without query text", func(t *testing.T) {
		spec, err := document.Map()
		require.NoError(t, err)
		obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
		obj.SetAPIVersion(dashv0.APIVERSION)
		obj.SetKind("Dashboard")
		obj.SetNamespace("default")
		obj.SetName("legrows1")
		unstructured.RemoveNestedField(obj.Object, "spec", "uid")
		unstructured.RemoveNestedField(obj.Object, "spec", "id")
		unstructured.RemoveNestedField(obj.Object, "spec", "version")

		persisted := admitAndPersistV0(t, obj)
		body := viewPublicDashboard(t, persisted)
		assertQueryTextHidden(t, body)
	})
}

func legacyRowsDashboard() *simplejson.Json {
	return simplejson.NewFromAny(map[string]any{
		"title":         publicDashboardTitle,
		"uid":           "legrows1",
		"schemaVersion": 14,
		"panels": []any{
			map[string]any{
				"id":    1,
				"type":  "timeseries",
				"title": "Modern panel",
				"targets": []any{
					map[string]any{"refId": "A", "expr": modernPanelExprMarker},
				},
			},
			map[string]any{
				"id":        2,
				"type":      "row",
				"title":     "Collapsed grid row",
				"collapsed": true,
				"panels": []any{
					map[string]any{
						"id":    3,
						"type":  "table",
						"title": "Nested grid panel",
						"targets": []any{
							map[string]any{"refId": "A", "rawSql": collapsedGridRowSQLMarker},
						},
					},
				},
			},
		},
		"rows": []any{
			map[string]any{
				"title":    "Old row",
				"collapse": false,
				"panels": []any{
					map[string]any{
						"id":    4,
						"type":  "graph",
						"title": "Old graph",
						"span":  12,
						"targets": []any{
							map[string]any{
								"refId":  "A",
								"expr":   legacyRowExprMarker,
								"query":  legacyRowQueryMarker,
								"rawSql": legacyRowSQLMarker,
							},
						},
					},
				},
			},
			map[string]any{
				"title":    "Collapsed old row",
				"collapse": true,
				"panels": []any{
					map[string]any{
						"id":    5,
						"type":  "graph",
						"title": "Collapsed old graph",
						"targets": []any{
							map[string]any{"refId": "A", "expr": legacyCollapsedExprMarker},
						},
					},
				},
			},
		},
	})
}

// admitAndPersistV0 runs v0 admission and the unified-storage serializer that keeps the
// object's own API version, then reads the spec back the way the legacy dashboard service does.
func admitAndPersistV0(t *testing.T, obj *unstructured.Unstructured) *dashsvc.Dashboard {
	t.Helper()

	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	stored := &dashv0.Dashboard{}
	require.NoError(t, json.Unmarshal(raw, stored))

	builder := &dashboardapi.DashboardsAPIBuilder{}
	err = builder.Mutate(context.Background(), admission.NewAttributesRecord(
		stored,
		nil,
		dashv0.DashboardResourceInfo.GroupVersionKind(),
		stored.Namespace,
		stored.Name,
		dashv0.DashboardResourceInfo.GroupVersionResource(),
		"",
		admission.Create,
		&metav1.CreateOptions{FieldValidation: metav1.FieldValidationIgnore},
		false,
		nil,
	), nil)
	require.NoError(t, err)

	encoded, err := apistore.JSONSerializer().Encode(context.Background(), stored)
	require.NoError(t, err)
	reloaded := &dashv0.Dashboard{}
	_, err = apistore.JSONSerializer().Decode(context.Background(), encoded, reloaded)
	require.NoError(t, err)

	spec := reloaded.Spec.UnstructuredContent()
	require.NotNil(t, spec)
	if reloaded.Name != "" {
		spec["uid"] = reloaded.Name
	}

	return &dashsvc.Dashboard{
		UID:        reloaded.Name,
		OrgID:      1,
		Title:      publicDashboardTitle,
		Data:       simplejson.NewFromAny(spec),
		APIVersion: strings.TrimPrefix(reloaded.APIVersion, dashv0.GROUP+"/"),
	}
}

func viewPublicDashboard(t *testing.T, dash *dashsvc.Dashboard) string {
	t.Helper()

	accessToken := uuid.NewString()
	store := pdinternal.NewFakePublicDashboardStore(t)
	store.On("FindByAccessToken", mock.Anything, accessToken).Return(&models.PublicDashboard{
		Uid:          "pubdash1",
		DashboardUid: dash.UID,
		OrgId:        dash.OrgID,
		AccessToken:  accessToken,
		IsEnabled:    true,
		Share:        models.PublicShareType,
	}, nil)

	dashboardService := dashsvc.NewFakeDashboardService(t)
	dashboardService.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil)

	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", mock.Anything).Return(false)

	cfg := setting.NewCfg()
	cfg.PublicDashboardsEnabled = true
	features := featuremgmt.WithFeatures()
	svc := service.ProvideService(
		cfg,
		features,
		store,
		nil,
		nil,
		acimpl.ProvideAccessControl(features),
		service.ProvideServiceWrapper(store),
		dashboardService,
		license,
	)

	rr := routing.NewRouteRegister()
	pdapi.ProvideApi(svc, rr, acimpl.ProvideAccessControl(features), features, &pdapi.Middleware{}, cfg, license)

	mux := web.New()
	mux.Use(func(c *web.Context) {
		reqCtx := &contextmodel.ReqContext{
			Context:      c,
			SignedInUser: &user.SignedInUser{IsAnonymous: true},
			IsSignedIn:   false,
			Logger:       log.New("publicdashboards-test"),
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})
	rr.Register(mux.Router)

	req := httptest.NewRequest(http.MethodGet, "/api/public/dashboards/"+accessToken, nil)
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)

	body, err := io.ReadAll(recorder.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, recorder.Code, string(body))
	return string(body)
}

func assertQueryTextHidden(t *testing.T, body string) {
	t.Helper()
	require.Contains(t, body, publicDashboardTitle)
	for _, marker := range []string{
		legacyRowExprMarker,
		legacyRowQueryMarker,
		legacyRowSQLMarker,
		legacyCollapsedExprMarker,
		modernPanelExprMarker,
		collapsedGridRowSQLMarker,
	} {
		require.NotContains(t, body, marker)
	}
}
