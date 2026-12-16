package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/kinds/dashboard"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	annotationac "github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	publicdashboardsapi "github.com/grafana/grafana/pkg/services/publicdashboards/internal/api"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/database"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/tag/tagimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

const (
	sharedDashboardNote   = "note stored on the shared dashboard"
	otherDashboardNote    = "note stored on a dashboard that was not shared"
	otherDashboardTagNote = "tagged note stored on a dashboard that was not shared"
	orgAnnotationNote     = "organization note that was not placed on the shared dashboard"
	orgTaggedNote         = "tagged organization note that was not placed on the shared dashboard"
	outsideOnlyNote       = "internal-only note stored on a dashboard that was not shared"
)

// TestIntegrationPublicDashboardTagAnnotationQueriesStayOnSharedDashboard checks that a
// public dashboard annotation query cannot return annotation text, tags, or dashboard
// identifiers from other dashboards or from organization annotations.
func TestIntegrationPublicDashboardTagAnnotationQueriesStayOnSharedDashboard(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	sqlStore, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg.AnnotationMaximumTagsLength = 500
	cfg.PublicDashboardsEnabled = true

	const (
		orgID             int64 = 1
		sharedDashboardID int64 = 10
		otherDashboardID  int64 = 20
		sharedUID               = "shareddash"
		otherUID                = "hiddendash"
	)

	sharedDash := dashboards.NewDashboard("shared")
	sharedDash.ID = sharedDashboardID
	sharedDash.UID = sharedUID
	sharedDash.OrgID = orgID
	sharedDash.Data.Set("time", map[string]any{"from": "now-6h", "to": "now"})
	sharedDash.Data.Set("timezone", "UTC")

	otherDash := dashboards.NewDashboard("hidden")
	otherDash.ID = otherDashboardID
	otherDash.UID = otherUID
	otherDash.OrgID = orgID

	known := map[string]*dashboards.Dashboard{
		sharedUID: sharedDash,
		otherUID:  otherDash,
	}

	dashSvc := dashboards.NewFakeDashboardService(t)
	dashSvc.On("GetDashboard", mock.Anything, mock.Anything).
		Return(func(_ context.Context, query *dashboards.GetDashboardQuery) *dashboards.Dashboard {
			return known[query.UID]
		}, func(_ context.Context, query *dashboards.GetDashboardQuery) error {
			if known[query.UID] == nil {
				return dashboards.ErrDashboardNotFound
			}
			return nil
		}).Maybe()
	// SearchDashboards is what annotation authorization uses to decide which dashboards
	// are visible. A requester with wildcard dashboards:read, including the service
	// identity used by public dashboards, can see every dashboard in the org.
	dashSvc.On("SearchDashboards", mock.Anything, mock.Anything).
		Return(func(_ context.Context, query *dashboards.FindPersistedDashboardsQuery) model.HitList {
			return dashboardsVisibleTo(query, []*dashboards.Dashboard{sharedDash, otherDash})
		}, error(nil)).Maybe()

	xormStore := annotationsimpl.NewXormStore(cfg, log.New("annotations.test"), sqlStore, tagimpl.ProvideService(sqlStore), prometheus.NewPedanticRegistry())
	annoRepo := annotationsimpl.NewRepositoryImpl(
		annotationac.NewAuthService(sqlStore, featuremgmt.WithFeatures(), dashSvc, cfg),
		featuremgmt.WithFeatures(),
		xormStore,
		xormStore,
	)
	pdService, _, _ := newPublicDashboardServiceImpl(t, sqlStore, cfg, nil, dashSvc, annoRepo)

	now := time.Now().UnixMilli()
	require.NoError(t, annoRepo.Save(context.Background(), &annotations.Item{
		OrgID:        orgID,
		DashboardID:  sharedDashboardID,
		DashboardUID: sharedUID,
		Text:         sharedDashboardNote,
		Epoch:        now,
		Tags:         []string{"incident"},
	}))
	require.NoError(t, annoRepo.Save(context.Background(), &annotations.Item{
		OrgID:        orgID,
		DashboardID:  otherDashboardID,
		DashboardUID: otherUID,
		Text:         otherDashboardNote,
		Epoch:        now,
	}))
	require.NoError(t, annoRepo.Save(context.Background(), &annotations.Item{
		OrgID:        orgID,
		DashboardID:  otherDashboardID,
		DashboardUID: otherUID,
		Text:         otherDashboardTagNote,
		Epoch:        now,
		Tags:         []string{"incident"},
	}))
	require.NoError(t, annoRepo.Save(context.Background(), &annotations.Item{
		OrgID: orgID,
		Text:  orgAnnotationNote,
		Epoch: now,
	}))
	require.NoError(t, annoRepo.Save(context.Background(), &annotations.Item{
		OrgID: orgID,
		Text:  orgTaggedNote,
		Epoch: now,
		Tags:  []string{"incident"},
	}))
	require.NoError(t, annoRepo.Save(context.Background(), &annotations.Item{
		OrgID:        orgID,
		DashboardID:  otherDashboardID,
		DashboardUID: otherUID,
		Text:         outsideOnlyNote,
		Epoch:        now,
		Tags:         []string{"internal-only"},
	}))

	window := models.AnnotationsQueryDTO{From: now - time.Hour.Milliseconds(), To: now + time.Hour.Milliseconds()}

	t.Run("empty tag filter", func(t *testing.T) {
		token := publishDashboard(t, sqlStore, cfg, sharedDash, tagAnnotationQuery(nil), true)
		events, err := pdService.FindAnnotations(context.Background(), window, token)
		require.NoError(t, err)
		assertAnnotationsStayOnSharedDashboard(t, events, sharedUID, otherUID)

		body := getPublicAnnotations(t, cfg, pdService, token, window)
		var decoded []models.AnnotationEvent
		require.NoError(t, json.Unmarshal(body, &decoded))
		assertAnnotationsStayOnSharedDashboard(t, decoded, sharedUID, otherUID)
	})

	t.Run("named tag filter", func(t *testing.T) {
		token := publishDashboard(t, sqlStore, cfg, sharedDash, tagAnnotationQuery([]string{"incident"}), true)
		events, err := pdService.FindAnnotations(context.Background(), window, token)
		require.NoError(t, err)
		assertAnnotationsStayOnSharedDashboard(t, events, sharedUID, otherUID)
	})

	t.Run("tag that exists only outside the shared dashboard", func(t *testing.T) {
		token := publishDashboard(t, sqlStore, cfg, sharedDash, tagAnnotationQuery([]string{"internal-only"}), true)
		events, err := pdService.FindAnnotations(context.Background(), window, token)
		require.NoError(t, err)
		require.NotContains(t, textsOf(events), outsideOnlyNote)
		for _, event := range events {
			require.NotEqual(t, otherUID, event.DashboardUID)
			require.NotEqual(t, otherDashboardID, event.DashboardId)
		}
	})

	t.Run("empty tag filter uses the dashboard time range when time selection is disabled", func(t *testing.T) {
		token := publishDashboard(t, sqlStore, cfg, sharedDash, tagAnnotationQuery(nil), false)
		events, err := pdService.FindAnnotations(context.Background(), models.AnnotationsQueryDTO{}, token)
		require.NoError(t, err)
		assertAnnotationsStayOnSharedDashboard(t, events, sharedUID, otherUID)
	})

	t.Run("dashboard filter does not include annotations from other dashboards", func(t *testing.T) {
		token := publishDashboard(t, sqlStore, cfg, sharedDash, dashboardAnnotationQuery(), true)
		events, err := pdService.FindAnnotations(context.Background(), window, token)
		require.NoError(t, err)
		assertAnnotationsStayOnSharedDashboard(t, events, sharedUID, otherUID)
	})
}

func tagAnnotationQuery(tags []string) models.DashAnnotation {
	return models.DashAnnotation{
		Datasource: CreateDatasource("grafana", "grafana"),
		Enable:     true,
		Name:       "tags",
		IconColor:  "red",
		Target: &dashboard.AnnotationTarget{
			Limit: 100,
			Tags:  tags,
			Type:  "tags",
		},
	}
}

func dashboardAnnotationQuery() models.DashAnnotation {
	kind := "dashboard"
	return models.DashAnnotation{
		Datasource: CreateDatasource("grafana", "grafana"),
		Enable:     true,
		Name:       "dashboard",
		IconColor:  "red",
		Type:       &kind,
		Target: &dashboard.AnnotationTarget{
			Limit: 100,
			Type:  "dashboard",
		},
	}
}

func publishDashboard(t *testing.T, sqlStore db.DB, cfg *setting.Cfg, dash *dashboards.Dashboard, query models.DashAnnotation, timeSelection bool) string {
	t.Helper()

	dash.Data.Set("annotations", simplejson.NewFromAny(map[string]any{
		"list": []models.DashAnnotation{query},
	}))

	token := uuid.NewString()
	pub := models.PublicDashboard{
		Uid:                  uuid.NewString(),
		DashboardUid:         dash.UID,
		OrgId:                dash.OrgID,
		AccessToken:          token,
		CreatedBy:            1,
		CreatedAt:            time.Now(),
		UpdatedAt:            time.Now(),
		IsEnabled:            true,
		AnnotationsEnabled:   true,
		TimeSelectionEnabled: timeSelection,
		Share:                models.PublicShareType,
		TimeSettings:         &models.TimeSettings{From: "now-6h", To: "now"},
	}
	_, err := database.ProvideStore(sqlStore, cfg, featuremgmt.WithFeatures()).Create(context.Background(), models.SavePublicDashboardCommand{PublicDashboard: pub})
	require.NoError(t, err)
	return token
}

func dashboardsVisibleTo(query *dashboards.FindPersistedDashboardsQuery, items []*dashboards.Dashboard) model.HitList {
	if query == nil || query.SignedInUser == nil || query.SignedInUser.IsNil() || query.Page > 1 {
		return model.HitList{}
	}

	allowed := accesscontrol.Checker(query.SignedInUser, dashboards.ActionDashboardsRead)
	hits := make(model.HitList, 0, len(items))
	for _, dash := range items {
		if query.OrgId != 0 && dash.OrgID != query.OrgId {
			continue
		}
		if len(query.DashboardUIDs) > 0 && !containsString(query.DashboardUIDs, dash.UID) {
			continue
		}
		if !allowed(dashboards.ScopeDashboardsPrefix + dash.UID) {
			continue
		}
		hits = append(hits, &model.Hit{ID: dash.ID, UID: dash.UID, OrgID: dash.OrgID})
	}
	if query.Limit > 0 && int64(len(hits)) > query.Limit {
		hits = hits[:query.Limit]
	}
	return hits
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func assertAnnotationsStayOnSharedDashboard(t *testing.T, events []models.AnnotationEvent, sharedUID, otherUID string) {
	t.Helper()

	texts := textsOf(events)
	require.Contains(t, texts, sharedDashboardNote)
	require.NotContains(t, texts, otherDashboardNote)
	require.NotContains(t, texts, otherDashboardTagNote)
	require.NotContains(t, texts, orgAnnotationNote)
	require.NotContains(t, texts, orgTaggedNote)
	require.NotContains(t, texts, outsideOnlyNote)

	for _, event := range events {
		require.NotEqual(t, otherUID, event.DashboardUID, "annotation %q identifies a dashboard that was not shared", event.Text)
		if event.DashboardUID != "" {
			require.Equal(t, sharedUID, event.DashboardUID)
		}
		for _, tag := range event.Tags {
			require.NotEqual(t, "internal-only", tag)
		}
	}
}

func textsOf(events []models.AnnotationEvent) []string {
	texts := make([]string, 0, len(events))
	for _, event := range events {
		texts = append(texts, event.Text)
	}
	return texts
}

func getPublicAnnotations(t *testing.T, cfg *setting.Cfg, service *PublicDashboardServiceImpl, token string, window models.AnnotationsQueryDTO) []byte {
	t.Helper()

	rr := routing.NewRouteRegister()
	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", models.FeaturePublicDashboardsEmailSharing).Return(false)
	publicdashboardsapi.ProvideApi(
		service,
		rr,
		acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		featuremgmt.WithFeatures(),
		publicdashboardsapi.ProvideMiddleware(),
		cfg,
		license,
	)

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

	path := "/api/public/dashboards/" + token + "/annotations?from=" + strconv.FormatInt(window.From, 10) + "&to=" + strconv.FormatInt(window.To, 10)
	req, err := http.NewRequest(http.MethodGet, path, nil)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, req)
	require.Equal(t, http.StatusOK, recorder.Code)

	body, err := io.ReadAll(recorder.Body)
	require.NoError(t, err)
	return body
}
