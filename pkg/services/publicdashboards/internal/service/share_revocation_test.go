package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	queryV0 "github.com/grafana/grafana/pkg/apis/datasource/v0alpha1"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/kinds/dashboard"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing/licensingtest"
	"github.com/grafana/grafana/pkg/services/org"
	publicdashboards "github.com/grafana/grafana/pkg/services/publicdashboards/internal"
	publicdashboardsapi "github.com/grafana/grafana/pkg/services/publicdashboards/internal/api"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/database"
	"github.com/grafana/grafana/pkg/services/publicdashboards/internal/models"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tsdb/grafanads"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// TestIntegrationRevokingShownShareStopsEveryPublicToken covers a publisher
// sending two creates for one dashboard before either insert is visible, then
// an administrator revoking only the share returned for that dashboard.
// Every access token from those creates, and every token still listed for the
// dashboard, must stop serving the public view, annotations, and panel query.
func TestIntegrationRevokingShownShareStopsEveryPublicToken(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	for _, action := range []string{"disable", "delete"} {
		t.Run(action, func(t *testing.T) {
			env := newShareRevocationEnv(t)
			tokens, createCodes := env.publishTwoShares(t)

			require.Truef(t, env.anyTokenServes(t, tokens), "one of the creates should publish a share before it is revoked (create statuses %v)", createCodes)

			shown := env.shownShare(t)
			env.revokeShownShare(t, shown, action)

			require.Falsef(t, env.tokenServes(t, shown.AccessToken), "the share returned for the dashboard should stop serving after it is revoked (create statuses %v)", createCodes)
			listed := env.listedShares(t)
			for _, share := range listed {
				require.Falsef(t, env.tokenServes(t, share.AccessToken), "a share still listed for this dashboard should not keep serving after the shown share is revoked")
			}
			require.Falsef(t, env.anyTokenServes(t, tokens), "revoking the share loaded for the dashboard should stop every public token, including one created by an overlapping request (create statuses %v, listed %d)", createCodes, len(listed))
		})
	}
}

type shareRevocationEnv struct {
	server    *web.Mux
	actor     *actorBox
	dashboard *dashboards.Dashboard
	publisher *user.SignedInUser
	reader    *user.SignedInUser
	anonymous *user.SignedInUser
}

func newShareRevocationEnv(t *testing.T) *shareRevocationEnv {
	t.Helper()

	const orgID int64 = 1
	dash := createTestDashboard(t, "shared", orgID, "", false, nil, nil)
	dash.ID = 42
	dash.Data.Set("id", dash.ID)
	annotationType := "dashboard"
	dash = AddAnnotationsToDashboard(t, dash, []models.DashAnnotation{{
		Datasource: CreateDatasource("grafana", grafanads.DatasourceUID),
		Enable:     true,
		Name:       "notes",
		IconColor:  "red",
		Target: &dashboard.AnnotationTarget{
			Limit: 100,
			Type:  "dashboard",
		},
		Type: &annotationType,
	}})

	sqlStore, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // same harness as the other public dashboard integration tests
	cfg.PublicDashboardsEnabled = true
	store := &overlapStore{Store: database.ProvideStore(sqlStore, cfg, featuremgmt.WithFeatures())}

	fakeDash := &dashboards.FakeDashboardService{}
	fakeDash.On("GetDashboard", mock.Anything, mock.Anything).Return(dash, nil)
	fakeDash.On("FindDashboards", mock.Anything, mock.Anything).Return([]dashboards.DashboardSearchProjection{{
		UID:   dash.UID,
		OrgID: dash.OrgID,
		Title: dash.Title,
		Slug:  dash.Slug,
	}}, nil)

	annotationsRepo := &annotations.FakeAnnotationsRepo{}
	annotationsRepo.On("Find", mock.Anything, mock.Anything).Return([]*annotations.ItemDTO{{
		ID:   11,
		Text: "shared-note",
		Time: 10,
	}}, nil).Maybe()

	svc, _, _ := newPublicDashboardServiceImpl(t, sqlStore, cfg, store, fakeDash, annotationsRepo)
	svc.QueryDataService = panelQueryService{}

	publisher := &user.SignedInUser{
		UserID:  7,
		OrgID:   orgID,
		OrgRole: org.RoleAdmin,
		Login:   "publisher",
		Permissions: map[int64]map[string][]string{
			orgID: {
				"dashboards.public:write":       {dashboards.ScopeDashboardsAll},
				dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsAll},
			},
		},
	}
	reader := &user.SignedInUser{
		UserID:  8,
		OrgID:   orgID,
		OrgRole: org.RoleViewer,
		Login:   "reader",
		Permissions: map[int64]map[string][]string{
			orgID: {
				dashboards.ActionDashboardsRead: {dashboards.ScopeDashboardsAll},
			},
		},
	}
	anonymous := &user.SignedInUser{IsAnonymous: true}

	actor := &actorBox{user: publisher}
	server := newPublicDashboardTestServer(t, cfg, svc, actor)

	return &shareRevocationEnv{
		server:    server,
		actor:     actor,
		dashboard: dash,
		publisher: publisher,
		reader:    reader,
		anonymous: anonymous,
	}
}

func (env *shareRevocationEnv) publishTwoShares(t *testing.T) ([]string, []int) {
	t.Helper()

	env.actor.set(env.publisher)
	enabled := true
	annotationsEnabled := true
	tokens := make([]string, 2)
	responses := make([]*httptest.ResponseRecorder, len(tokens))
	errs := make([]error, len(tokens))
	var wg sync.WaitGroup
	wg.Add(len(tokens))
	for i := range tokens {
		token, err := GenerateAccessToken()
		require.NoError(t, err)
		tokens[i] = token
		body := models.PublicDashboardDTO{
			Uid:                util.GenerateShortUID(),
			AccessToken:        token,
			IsEnabled:          &enabled,
			AnnotationsEnabled: &annotationsEnabled,
			Share:              models.PublicShareType,
		}
		go func(i int, body models.PublicDashboardDTO) {
			defer wg.Done()
			responses[i], errs[i] = env.postShare(body)
		}(i, body)
	}
	wg.Wait()
	codes := make([]int, len(tokens))
	for i := range tokens {
		require.NoError(t, errs[i])
		require.NotNil(t, responses[i])
		codes[i] = responses[i].Code
	}
	return tokens, codes
}

func (env *shareRevocationEnv) postShare(body models.PublicDashboardDTO) (*httptest.ResponseRecorder, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return env.call(env.publisher, http.MethodPost, "/api/dashboards/uid/"+env.dashboard.UID+"/public-dashboards", bytes.NewReader(payload))
}

func (env *shareRevocationEnv) shownShare(t *testing.T) models.PublicDashboard {
	t.Helper()
	resp, err := env.call(env.publisher, http.MethodGet, "/api/dashboards/uid/"+env.dashboard.UID+"/public-dashboards", nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.Code)
	var shown models.PublicDashboard
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &shown))
	require.NotEmpty(t, shown.Uid)
	return shown
}

func (env *shareRevocationEnv) revokeShownShare(t *testing.T, shown models.PublicDashboard, action string) {
	t.Helper()
	path := "/api/dashboards/uid/" + env.dashboard.UID + "/public-dashboards/" + shown.Uid
	var (
		resp *httptest.ResponseRecorder
		err  error
	)
	switch action {
	case "disable":
		disabled := false
		payload, err := json.Marshal(models.PublicDashboardDTO{IsEnabled: &disabled, Share: models.PublicShareType})
		require.NoError(t, err)
		resp, err = env.call(env.publisher, http.MethodPatch, path, bytes.NewReader(payload))
	case "delete":
		resp, err = env.call(env.publisher, http.MethodDelete, path, nil)
	default:
		t.Fatalf("unknown revoke action %s", action)
	}
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.Code)
}

func (env *shareRevocationEnv) listedShares(t *testing.T) []*models.PublicDashboardListResponse {
	t.Helper()
	resp, err := env.call(env.reader, http.MethodGet, "/api/dashboards/public-dashboards", nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.Code)
	var listed models.PublicDashboardListResponseWithPagination
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &listed))
	matched := make([]*models.PublicDashboardListResponse, 0, len(listed.PublicDashboards))
	for _, share := range listed.PublicDashboards {
		if share.DashboardUid == env.dashboard.UID {
			require.NotEmpty(t, share.AccessToken)
			matched = append(matched, share)
		}
	}
	return matched
}

func (env *shareRevocationEnv) anyTokenServes(t *testing.T, tokens []string) bool {
	t.Helper()
	for _, token := range tokens {
		if env.tokenServes(t, token) {
			return true
		}
	}
	return false
}

func (env *shareRevocationEnv) tokenServes(t *testing.T, token string) bool {
	t.Helper()
	view, err := env.call(env.anonymous, http.MethodGet, "/api/public/dashboards/"+token, nil)
	if err != nil {
		return false
	}
	if view.Code == http.StatusOK {
		return true
	}
	query, err := env.call(env.anonymous, http.MethodPost, "/api/public/dashboards/"+token+"/panels/2/query", bytes.NewReader([]byte(`{"intervalMs":1000,"maxDataPoints":100}`)))
	if err != nil {
		return false
	}
	if query.Code == http.StatusOK {
		return true
	}
	annotationsResp, err := env.call(env.anonymous, http.MethodGet, "/api/public/dashboards/"+token+"/annotations?from=0&to=2000000000000", nil)
	return err == nil && annotationsResp.Code == http.StatusOK
}

func (env *shareRevocationEnv) call(actor *user.SignedInUser, method, path string, body io.Reader) (*httptest.ResponseRecorder, error) {
	env.actor.set(actor)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	env.server.ServeHTTP(recorder, req)
	return recorder, nil
}

type actorBox struct {
	mu   sync.Mutex
	user *user.SignedInUser
}

func (a *actorBox) set(user *user.SignedInUser) {
	a.mu.Lock()
	a.user = user
	a.mu.Unlock()
}

func (a *actorBox) get() *user.SignedInUser {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.user
}

func newPublicDashboardTestServer(t *testing.T, cfg *setting.Cfg, svc publicdashboards.Service, actor *actorBox) *web.Mux {
	t.Helper()
	rr := routing.NewRouteRegister()
	features := featuremgmt.WithFeatures()
	license := licensingtest.NewFakeLicensing()
	license.On("FeatureEnabled", mock.Anything).Return(false)
	publicdashboardsapi.ProvideApi(svc, rr, acimpl.ProvideAccessControl(features), features, &publicdashboardsapi.Middleware{}, cfg, license)

	mux := web.New()
	mux.Use(func(c *web.Context) {
		actorUser := actor.get()
		reqCtx := &contextmodel.ReqContext{
			Context:      c,
			SignedInUser: actorUser,
			IsSignedIn:   actorUser != nil && !actorUser.IsAnonymous,
			Logger:       log.New("publicdashboards.share-revocation-test"),
		}
		c.Req = c.Req.WithContext(ctxkey.Set(c.Req.Context(), reqCtx))
	})
	rr.Register(mux.Router)
	return mux
}

// overlapStore lets two creates observe that no share exists, then holds both
// at the insert until each has reached it. A lookup repeated before the insert
// still sees no row, because neither insert has started.
type overlapStore struct {
	publicdashboards.Store
	findOnce sync.Once
	findGate overlapGate
	saveOnce sync.Once
	saveGate overlapGate
}

func (s *overlapStore) FindByDashboardUid(ctx context.Context, orgID int64, dashboardUID string) (*models.PublicDashboard, error) {
	found, err := s.Store.FindByDashboardUid(ctx, orgID, dashboardUID)
	if err != nil || found != nil {
		return found, err
	}
	s.findOnce.Do(func() { s.findGate.init() })
	if err := s.findGate.wait(ctx); err != nil {
		return nil, err
	}
	return nil, nil
}

func (s *overlapStore) Create(ctx context.Context, cmd models.SavePublicDashboardCommand) (int64, error) {
	s.saveOnce.Do(func() { s.saveGate.init() })
	if err := s.saveGate.wait(ctx); err != nil {
		return 0, err
	}
	return s.Store.Create(ctx, cmd)
}

// overlapGate releases once two goroutines are waiting, then lets later callers through.
type overlapGate struct {
	mu      sync.Mutex
	holders map[uint64]struct{}
	release chan struct{}
	opened  bool
}

func (g *overlapGate) init() {
	g.holders = map[uint64]struct{}{}
	g.release = make(chan struct{})
}

func (g *overlapGate) wait(ctx context.Context) error {
	g.mu.Lock()
	if !g.opened {
		g.holders[goroutineID()] = struct{}{}
		if len(g.holders) >= 2 {
			g.opened = true
			close(g.release)
		}
	}
	opened := g.opened
	release := g.release
	g.mu.Unlock()
	if opened {
		return nil
	}
	select {
	case <-release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func goroutineID() uint64 {
	buf := make([]byte, 64)
	buf = buf[:runtime.Stack(buf, false)]
	buf = bytes.TrimPrefix(buf, []byte("goroutine "))
	id, err := strconv.ParseUint(string(buf[:bytes.IndexByte(buf, ' ')]), 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// panelQueryService is the query service the public dashboard calls after it
// has accepted an access token. It returns data only when the dashboard panel
// query was actually submitted.
type panelQueryService struct{}

func (panelQueryService) Run(context.Context) error { return nil }

func (panelQueryService) QueryData(_ context.Context, _ identity.Requester, _ bool, req dtos.MetricRequest) (*backend.QueryDataResponse, error) {
	if len(req.Queries) == 0 || req.Queries[0].Get("refId").MustString() == "" {
		return nil, errNoPanelQuery
	}
	return &backend.QueryDataResponse{Responses: backend.Responses{
		"A": {Frames: data.Frames{data.NewFrame("panel-series", data.NewField("value", nil, []float64{1}))}},
	}}, nil
}

func (s panelQueryService) QueryDataNew(ctx context.Context, user identity.Requester, skipDSCache bool, req dtos.MetricRequest) (*backend.QueryDataResponse, error) {
	return s.QueryData(ctx, user, skipDSCache, req)
}

func (panelQueryService) GetSQLSchemas(context.Context, identity.Requester, dtos.MetricRequest) (queryV0.SQLSchemas, error) {
	return nil, nil
}

var errNoPanelQuery = errString("panel query was not submitted")

type errString string

func (e errString) Error() string { return string(e) }
