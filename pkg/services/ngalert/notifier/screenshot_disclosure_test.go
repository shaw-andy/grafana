package notifier

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	alertingModels "github.com/grafana/alerting/models"
	alertingNotify "github.com/grafana/alerting/notify"
	"github.com/prometheus/client_golang/prometheus"
	prommodel "github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	authnlib "github.com/grafana/authlib/authn"
	authzv1 "github.com/grafana/authlib/authz/proto/v1"
	"github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/authz/rbac"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/api/validation"
	"github.com/grafana/grafana/pkg/services/ngalert/image"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/rendering"
	"github.com/grafana/grafana/pkg/services/screenshot"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	screenshotOrgID      = int64(12)
	screenshotNamespace  = "org-12"
	authorNumericID      = int64(42)
	authorUID            = "editor-user"
	hiddenDashboardUID   = "hidden-dash"
	visibleDashboardUID  = "visible-dash"
	hiddenPanelID        = int64(7)
	visiblePanelID       = int64(3)
	restrictedDatasource = "restricted-ds"
	publicDatasource     = "public-ds"
	authorReceiver       = "editor-webhook"
)

// Panel bytes the hidden dashboard would return to a caller allowed to open it
// and query its data source. This is not a credential.
var hiddenPanelMarker = []byte("hidden-dashboard-panel:" + hiddenDashboardUID)

var visiblePanelMarker = []byte("visible-dashboard-panel:" + visibleDashboardUID)

// TestAlertScreenshotDoesNotDiscloseDashboardTheAuthorCannotRead saves an alert
// rule whose dashboard reference an Editor is not allowed to open, fires
// screenshot capture with the image renderer enabled, and reads the image back
// through the notification image provider.
func TestAlertScreenshotDoesNotDiscloseDashboardTheAuthorCannotRead(t *testing.T) {
	authorSubject := types.NewTypeID(types.TypeUser, strconv.FormatInt(authorNumericID, 10))
	authorUIDSubject := types.NewTypeID(types.TypeUser, authorUID)
	visibleScope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(visibleDashboardUID)
	publicScope := datasources.ScopeProvider.GetResourceScopeUID(publicDatasource)

	editorAuthz := rbac.NewTestService(authorUID, []accesscontrol.Permission{
		{Action: dashboards.ActionDashboardsRead, Scope: visibleScope},
		{Action: datasources.ActionQuery, Scope: publicScope},
	}, nil)
	privilegedAuthz := rbac.NewTestService("org-admin", []accesscontrol.Permission{
		{Action: dashboards.ActionDashboardsRead, Scope: "*"},
		{Action: datasources.ActionQuery, Scope: "*"},
		{Action: "folders:read", Scope: "*"},
	}, nil)
	authzCaller := authnlib.NewAccessTokenAuthInfo(authnlib.Claims[authnlib.AccessTokenClaims]{
		Claims: jwt.Claims{
			Subject:  types.NewTypeID(types.TypeAccessPolicy, "grafana"),
			Audience: []string{"authzservice"},
		},
		Rest: authnlib.AccessTokenClaims{
			Namespace:   screenshotNamespace,
			Permissions: []string{"authz.grafana.app/userpermissions:get"},
		},
	})
	// The render service bypasses the permission store. The author is limited to
	// the dashboard and data source they can already open. Any other user is
	// treated as an organization administrator, so rendering as someone other
	// than the author still discloses the panel.
	authzFor := func(subject string) *rbac.Service {
		if subject == authorSubject || subject == authorUIDSubject || strings.HasPrefix(subject, string(types.TypeRenderService)+":") {
			return editorAuthz
		}
		return privilegedAuthz
	}
	check := func(subject, group, resource, verb, name string) (bool, error) {
		resp, err := authzFor(subject).Check(types.WithAuthInfo(context.Background(), authzCaller), &authzv1.CheckRequest{
			Namespace: screenshotNamespace,
			Subject:   subject,
			Group:     group,
			Resource:  resource,
			Verb:      verb,
			Name:      name,
		})
		if err != nil {
			return false, err
		}
		return resp.GetAllowed(), nil
	}
	canReadDashboard := func(subject, uid string) (bool, error) {
		return check(subject, "dashboard.grafana.app", "dashboards", "get", uid)
	}
	canQueryDatasource := func(subject, uid string) (bool, error) {
		return check(subject, "query.grafana.app", "query", "create", uid)
	}

	renderSubject := types.NewTypeID(types.TypeRenderService, "0")
	allowed, err := canReadDashboard(renderSubject, hiddenDashboardUID)
	require.NoError(t, err)
	require.True(t, allowed, "render service can read the hidden dashboard")
	allowed, err = canQueryDatasource(renderSubject, restrictedDatasource)
	require.NoError(t, err)
	require.True(t, allowed, "render service can query the hidden panel data source")
	allowed, err = canReadDashboard(authorSubject, hiddenDashboardUID)
	require.NoError(t, err)
	require.False(t, allowed, "author cannot read the hidden dashboard")
	allowed, err = canReadDashboard(authorSubject, visibleDashboardUID)
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = canQueryDatasource(authorSubject, restrictedDatasource)
	require.NoError(t, err)
	require.False(t, allowed)
	allowed, err = canQueryDatasource(authorSubject, publicDatasource)
	require.NoError(t, err)
	require.True(t, allowed)

	panels := map[string]panelView{
		panelKey(hiddenDashboardUID, hiddenPanelID):   {datasourceUID: restrictedDatasource, body: hiddenPanelMarker},
		panelKey(visibleDashboardUID, visiblePanelID): {datasourceUID: publicDatasource, body: visiblePanelMarker},
	}
	images := store.NewFakeImageStore(t)
	stack := startScreenshotStack(t, &loopbackDashboardService{byUID: map[string]*dashboards.Dashboard{
		hiddenDashboardUID:  {UID: hiddenDashboardUID, Slug: "hidden", OrgID: screenshotOrgID, Title: "Hidden"},
		visibleDashboardUID: {UID: visibleDashboardUID, Slug: "visible", OrgID: screenshotOrgID, Title: "Visible"},
	}}, images, func(renderService *rendering.RenderingService, r *http.Request) []byte {
		targetRaw := r.URL.Query().Get("url")
		renderKey := r.URL.Query().Get("renderKey")
		domain := r.URL.Query().Get("domain")
		if targetRaw == "" || renderKey == "" || domain == "" {
			return []byte("renderer-rejected")
		}
		target, err := url.Parse(targetRaw)
		if err != nil {
			return []byte("renderer-rejected")
		}
		callback, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target.String(), nil)
		if err != nil {
			return []byte("renderer-rejected")
		}
		callback.AddCookie(&http.Cookie{Name: "renderKey", Value: renderKey, Domain: domain})
		signedIn, err := clients.ProvideRender(renderService).Authenticate(r.Context(), &authn.Request{HTTPRequest: callback})
		if err != nil || signedIn == nil {
			return []byte("unauthenticated")
		}
		dashUID, panelID, ok := dashboardPanelFromCallback(target)
		if !ok {
			return []byte("unknown-panel")
		}
		panel, found := panels[panelKey(dashUID, panelID)]
		if !found {
			return []byte("unknown-panel")
		}
		subject := signedIn.GetSubject()
		readable, err := canReadDashboard(subject, dashUID)
		if err != nil {
			return []byte("authz-error:" + err.Error())
		}
		queryable, err := canQueryDatasource(subject, panel.datasourceUID)
		if err != nil {
			return []byte("authz-error:" + err.Error())
		}
		if !readable || !queryable {
			return []byte("panel-withheld")
		}
		return append([]byte(nil), panel.body...)
	})
	t.Cleanup(stack.stop)

	provider := newImageProvider(images, log.NewNopLogger())
	deliver := func(t *testing.T, rule *models.AlertRule) []byte {
		t.Helper()
		img, err := stack.images.NewImage(context.Background(), rule)
		if err != nil || img == nil || img.Token == "" {
			return nil
		}
		delivered, err := provider.GetImage(context.Background(), alertingNotify.Alert{
			Alert: prommodel.Alert{
				Annotations: prommodel.LabelSet{alertingModels.ImageTokenAnnotation: prommodel.LabelValue(img.Token)},
			},
		})
		if err != nil || delivered == nil || delivered.RawData == nil {
			return nil
		}
		content, err := delivered.RawData(context.Background())
		if err != nil {
			return nil
		}
		if bytes.HasPrefix(content.Content, []byte("authz-error:")) ||
			bytes.Equal(content.Content, []byte("unauthenticated")) ||
			bytes.Equal(content.Content, []byte("renderer-rejected")) ||
			bytes.Equal(content.Content, []byte("unknown-panel")) {
			t.Fatalf("screenshot path did not reach an authorization decision: %s", content.Content)
		}
		return content.Content
	}

	t.Run("hidden dashboard referenced by the saved rule", func(t *testing.T) {
		rule := ruleReferencing(t, hiddenDashboardUID, hiddenPanelID)
		// Validation accepts the reference. Fire still uses the UID stored on the rule.
		require.Equal(t, hiddenDashboardUID, rule.GetDashboardUID())
		body := deliver(t, rule)
		require.NotContains(t, string(body), string(hiddenPanelMarker))
	})

	t.Run("dashboard authorized at save is not the dashboard stored on the rule", func(t *testing.T) {
		rule := ruleReferencing(t, visibleDashboardUID, visiblePanelID)
		// A check against the visible dashboard must not authorize a later render
		// of the hidden dashboard UID stored on the rule.
		hidden := hiddenDashboardUID
		panel := hiddenPanelID
		rule.DashboardUID = &hidden
		rule.PanelID = &panel
		body := deliver(t, rule)
		require.NotContains(t, string(body), string(hiddenPanelMarker))
	})

	t.Run("dashboard the author can read is still captured", func(t *testing.T) {
		rule := ruleReferencing(t, visibleDashboardUID, visiblePanelID)
		body := deliver(t, rule)
		require.Contains(t, string(body), string(visiblePanelMarker))
		require.NotContains(t, string(body), string(hiddenPanelMarker))
	})
}

func ruleReferencing(t *testing.T, dashboardUID string, panelID int64) *models.AlertRule {
	t.Helper()
	node := &apimodels.PostableExtendedRuleNode{
		ApiRuleNode: &apimodels.ApiRuleNode{
			Annotations: map[string]string{
				models.DashboardUIDAnnotation: dashboardUID,
				models.PanelIDAnnotation:      strconv.FormatInt(panelID, 10),
			},
			Labels: map[string]string{"team": "editors"},
		},
		GrafanaManagedAlert: &apimodels.PostableGrafanaRule{
			Title:     "editor rule " + dashboardUID,
			Condition: "A",
			Data: []apimodels.AlertQuery{{
				RefID:         "A",
				DatasourceUID: publicDatasource,
				RelativeTimeRange: apimodels.RelativeTimeRange{
					From: apimodels.Duration(10 * time.Minute),
					To:   0,
				},
				Model: []byte(`{"refId":"A"}`),
			}},
			NoDataState:  apimodels.NoData,
			ExecErrState: apimodels.ErrorErrState,
			NotificationSettings: &apimodels.AlertRuleNotificationSettings{
				Receiver: authorReceiver,
			},
		},
	}
	limits := validation.RuleLimits{BaseInterval: 10 * time.Second, DefaultRuleEvaluationInterval: 10 * time.Second}
	rule, err := validation.ValidateRuleNode(node, "editor-group", 10*time.Second, screenshotOrgID, "folder-editors-can-write", limits)
	require.NoError(t, err)
	updatedBy := models.UserUID(authorUID)
	rule.UpdatedBy = &updatedBy
	return rule
}

type panelView struct {
	datasourceUID string
	body          []byte
}

func panelKey(dashboardUID string, panelID int64) string {
	return dashboardUID + ":" + strconv.FormatInt(panelID, 10)
}

func dashboardPanelFromCallback(target *url.URL) (string, int64, bool) {
	parts := strings.Split(strings.Trim(target.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "d-solo" || parts[1] == "" {
		return "", 0, false
	}
	panelID, err := strconv.ParseInt(target.Query().Get("panelId"), 10, 64)
	if err != nil || panelID <= 0 {
		return "", 0, false
	}
	return parts[1], panelID, true
}

// loopbackDashboardService returns a dashboard by org and UID. Alert screenshots
// load dashboards through the apiserver loopback client, which does not apply
// the caller's folder permissions.
type loopbackDashboardService struct {
	byUID map[string]*dashboards.Dashboard
}

func (s *loopbackDashboardService) GetDashboard(_ context.Context, query *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
	if query == nil {
		return nil, dashboards.ErrDashboardNotFound
	}
	dash, ok := s.byUID[query.UID]
	if !ok || dash.OrgID != query.OrgID {
		return nil, dashboards.ErrDashboardNotFound
	}
	copy := *dash
	return &copy, nil
}

func (s *loopbackDashboardService) BuildSaveDashboardCommand(context.Context, *dashboards.SaveDashboardDTO, bool) (*dashboards.SaveDashboardCommand, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) DeleteDashboard(context.Context, int64, string, int64) error {
	return errDashboardUnused
}
func (s *loopbackDashboardService) DeleteAllDashboards(context.Context, int64) error {
	return errDashboardUnused
}
func (s *loopbackDashboardService) FindDashboards(context.Context, *dashboards.FindPersistedDashboardsQuery) ([]dashboards.DashboardSearchProjection, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) GetDashboards(context.Context, *dashboards.GetDashboardsQuery) ([]*dashboards.Dashboard, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) GetDashboardTags(context.Context, *dashboards.GetDashboardTagsQuery) ([]*dashboards.DashboardTagCloudItem, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) GetDashboardUIDByID(context.Context, *dashboards.GetDashboardRefByIDQuery) (*dashboards.DashboardRef, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) ImportDashboard(context.Context, *dashboards.SaveDashboardDTO) (*dashboards.Dashboard, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) SaveDashboard(context.Context, *dashboards.SaveDashboardDTO, bool) (*dashboards.Dashboard, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) SearchDashboards(context.Context, *dashboards.FindPersistedDashboardsQuery) (model.HitList, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) CountInFolders(context.Context, int64, []string, identity.Requester) (int64, error) {
	return 0, errDashboardUnused
}
func (s *loopbackDashboardService) GetAllDashboardsByOrgId(context.Context, int64) ([]*dashboards.Dashboard, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) CleanUpDashboard(context.Context, string, int64, int64) error {
	return errDashboardUnused
}
func (s *loopbackDashboardService) CountDashboardsInOrg(context.Context, int64) (int64, error) {
	return 0, errDashboardUnused
}
func (s *loopbackDashboardService) CountProvisionedDashboardsInOrg(context.Context, int64) (int64, error) {
	return 0, errDashboardUnused
}
func (s *loopbackDashboardService) SetDefaultPermissions(context.Context, *dashboards.SaveDashboardDTO, *dashboards.Dashboard, bool) {
}
func (s *loopbackDashboardService) UnstructuredToLegacyDashboard(context.Context, *unstructured.Unstructured, int64) (*dashboards.Dashboard, error) {
	return nil, errDashboardUnused
}
func (s *loopbackDashboardService) ValidateDashboardRefreshInterval(string, string) error {
	return errDashboardUnused
}
func (s *loopbackDashboardService) ValidateBasicDashboardProperties(string, string, string) error {
	return errDashboardUnused
}
func (s *loopbackDashboardService) GetDashboardsByLibraryPanelUID(context.Context, string, int64) ([]*dashboards.DashboardRef, error) {
	return nil, errDashboardUnused
}

var errDashboardUnused = fmt.Errorf("dashboard method is not used by alert screenshots")

type screenshotStack struct {
	images image.ImageService
	stop   func()
}

func startScreenshotStack(t *testing.T, ds dashboards.DashboardService, images store.ImageStore, render func(*rendering.RenderingService, *http.Request) []byte) *screenshotStack {
	t.Helper()
	var renderService *rendering.RenderingService
	versionSeen := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/version") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.0.0"}`))
			select {
			case <-versionSeen:
			default:
				close(versionSeen)
			}
			return
		}
		body := render(renderService, r)
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))

	cfg := setting.NewCfg()
	cfg.RendererServerUrl = server.URL + "/render"
	cfg.RendererCallbackUrl = "http://grafana.example/"
	cfg.RendererAuthToken = "placeholder"
	cfg.RendererRenderKeyLifeTime = 5 * time.Minute
	cfg.ImagesDir = t.TempDir()
	cfg.CSVsDir = t.TempDir()
	cfg.PDFsDir = t.TempDir()
	cfg.UnifiedAlerting.Screenshots.Capture = true
	cfg.UnifiedAlerting.Screenshots.CaptureTimeout = 15 * time.Second
	cfg.UnifiedAlerting.Screenshots.MaxConcurrentScreenshots = 5

	var err error
	renderService, err = rendering.ProvideService(cfg, featuremgmt.WithFeatures(featuremgmt.FlagRenderAuthJWT), nil)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = renderService.Run(ctx)
	}()
	select {
	case <-versionSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("image renderer did not receive a version request")
	}

	registry := prometheus.NewRegistry()
	svc := image.NewScreenshotImageService(
		image.NewInmemCacheService(time.Minute, registry),
		screenshot.NewTokenRateLimiter(cfg.UnifiedAlerting.Screenshots.MaxConcurrentScreenshots),
		log.NewNopLogger(),
		screenshot.NewHeadlessScreenshotService(cfg, ds, renderService, registry),
		cfg.UnifiedAlerting.Screenshots.CaptureTimeout,
		images,
		nil,
	)
	return &screenshotStack{
		images: svc,
		stop: func() {
			cancel()
			server.Close()
		},
	}
}
