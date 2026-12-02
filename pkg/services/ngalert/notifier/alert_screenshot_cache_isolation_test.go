package notifier

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kitlog "github.com/go-kit/log"
	"github.com/prometheus/alertmanager/api/v2"
	ammodels "github.com/prometheus/alertmanager/api/v2/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	alertingImages "github.com/grafana/alerting/images"
	alertingModels "github.com/grafana/alerting/models"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/models"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/api/validation"
	"github.com/grafana/grafana/pkg/services/ngalert/eval"
	"github.com/grafana/grafana/pkg/services/ngalert/image"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/state"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/rendering"
	"github.com/grafana/grafana/pkg/services/screenshot"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
)

// TestAlertScreenshotCacheIsolation exercises the alert screenshot path from the
// dashboard and panel annotations an editor saves, through the in-memory image
// cache, to the bytes a notification embeds. Distinct panels must not share a
// cached screenshot, including when the decimal organization id, dashboard uid,
// and panel id can be concatenated into the same byte string.
func TestAlertScreenshotCacheIsolation(t *testing.T) {
	t.Run("cached screenshot is not reused for a colliding panel in another organization", func(t *testing.T) {
		// Organization 12, dashboard uid "ab", panel 1 and organization 1,
		// dashboard uid "2ab", panel 1 are different panels. Both exist.
		h := newScreenshotHarness(t)
		h.addDashboard(12, "ab")
		h.addDashboard(1, "2ab")

		victim := h.rule(t, 12, "ab", "1")
		attacker := h.rule(t, 1, "2ab", "1")

		victimImage := h.capture(t, victim)
		attackerImage := h.capture(t, attacker)

		require.NotEqual(t, victimImage.Token, attackerImage.Token)
		require.NotEqual(t, victimImage.Path, attackerImage.Path)

		victimBytes := h.notificationBytes(t, victim, victimImage)
		attackerBytes := h.notificationBytes(t, attacker, attackerImage)
		require.Equal(t, h.renderedBytes(12, "ab", 1), victimBytes)
		require.Equal(t, h.renderedBytes(1, "2ab", 1), attackerBytes)
		require.NotEqual(t, victimBytes, attackerBytes)
		require.Equal(t, 2, h.renderer.renders())
	})

	t.Run("cached screenshot is not returned when the dashboard is not in the caller organization", func(t *testing.T) {
		// The attacker's dashboard uid is only a string on the rule. It does not
		// exist in organization 1, which is the organization the screenshot
		// service looks up before rendering.
		h := newScreenshotHarness(t)
		h.addDashboard(12, "ab")

		victim := h.rule(t, 12, "ab", "1")
		attacker := h.rule(t, 1, "2ab", "1")

		_ = h.capture(t, victim)
		rendersBefore := h.renderer.renders()

		image, err := h.service.NewImage(context.Background(), attacker)
		require.ErrorIs(t, err, ngmodels.ErrNoDashboard)
		require.Nil(t, image)
		// The dashboard lookup refuses the request before a file is written.
		require.Equal(t, rendersBefore, h.renderer.renders())
	})

	t.Run("cached screenshot is not reused for a colliding panel in the same organization", func(t *testing.T) {
		// Organization 1, dashboard "ab", panel 12 and dashboard "ab1", panel 2
		// are different panels whose ids meet the dashboard uid on a boundary.
		h := newScreenshotHarness(t)
		h.addDashboard(1, "ab")
		h.addDashboard(1, "ab1")

		first := h.rule(t, 1, "ab", "12")
		second := h.rule(t, 1, "ab1", "2")

		firstImage := h.capture(t, first)
		secondImage := h.capture(t, second)

		require.Equal(t, h.renderedBytes(1, "ab", 12), h.notificationBytes(t, first, firstImage))
		require.Equal(t, h.renderedBytes(1, "ab1", 2), h.notificationBytes(t, second, secondImage))
		require.NotEqual(t, firstImage.Token, secondImage.Token)
	})

	t.Run("in-flight capture is not shared with a colliding panel", func(t *testing.T) {
		h := newScreenshotHarness(t)
		h.addDashboard(12, "ab")
		h.addDashboard(1, "2ab")
		h.renderer.blockPathContaining = "d-solo/ab/"

		victim := h.rule(t, 12, "ab", "1")
		attacker := h.rule(t, 1, "2ab", "1")

		victimDone := make(chan *ngmodels.Image, 1)
		victimErr := make(chan error, 1)
		go func() {
			img, err := h.service.NewImage(context.Background(), victim)
			victimErr <- err
			victimDone <- img
		}()

		select {
		case <-h.renderer.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("victim screenshot was not started")
		}

		attackerDone := make(chan *ngmodels.Image, 1)
		attackerErr := make(chan error, 1)
		go func() {
			img, err := h.service.NewImage(context.Background(), attacker)
			attackerErr <- err
			attackerDone <- img
		}()

		var attackerImage *ngmodels.Image
		select {
		case err := <-attackerErr:
			require.NoError(t, err)
			attackerImage = <-attackerDone
		case <-time.After(2 * time.Second):
			h.renderer.unblock()
			require.NoError(t, <-attackerErr)
			attackerImage = <-attackerDone
		}

		require.Equal(t, h.renderedBytes(1, "2ab", 1), h.notificationBytes(t, attacker, attackerImage))

		h.renderer.unblock()
		require.NoError(t, <-victimErr)
		victimImage := <-victimDone
		require.Equal(t, h.renderedBytes(12, "ab", 1), h.notificationBytes(t, victim, victimImage))
		require.NotEqual(t, victimImage.Token, attackerImage.Token)
	})

	t.Run("the same panel still reuses its cached screenshot", func(t *testing.T) {
		h := newScreenshotHarness(t)
		h.addDashboard(12, "ab")
		rule := h.rule(t, 12, "ab", "1")

		first := h.capture(t, rule)
		second := h.capture(t, rule)

		require.Equal(t, first.Token, second.Token)
		require.Equal(t, first.Path, second.Path)
		require.Equal(t, 1, h.renderer.renders())
		require.Equal(t, h.renderedBytes(12, "ab", 1), h.notificationBytes(t, rule, second))
	})
}

type screenshotHarness struct {
	t          *testing.T
	service    image.ImageService
	images     *store.FakeImageStore
	dashboards *orgScopedDashboards
	renderer   *recordingRenderer
}

func newScreenshotHarness(t *testing.T) *screenshotHarness {
	t.Helper()
	reg := prometheus.NewRegistry()
	dashes := &orgScopedDashboards{
		FakeDashboardService: &dashboards.FakeDashboardService{},
		rows:                 map[string]*dashboards.Dashboard{},
	}
	renderer := newRecordingRenderer(t)
	shots := screenshot.NewHeadlessScreenshotService(setting.NewCfg(), dashes, renderer, reg)
	images := store.NewFakeImageStore(t)
	svc := image.NewScreenshotImageService(
		image.NewInmemCacheService(time.Minute, reg),
		&screenshot.NoOpRateLimiter{},
		log.NewNopLogger(),
		shots,
		5*time.Second,
		images,
		nil,
	)
	return &screenshotHarness{
		t:          t,
		service:    svc,
		images:     images,
		dashboards: dashes,
		renderer:   renderer,
	}
}

func (h *screenshotHarness) addDashboard(orgID int64, uid string) {
	h.t.Helper()
	h.dashboards.rows[dashboardKey(orgID, uid)] = &dashboards.Dashboard{
		UID:   uid,
		Slug:  uid,
		OrgID: orgID,
	}
}

func (h *screenshotHarness) rule(t *testing.T, orgID int64, dashboardUID, panelID string) *ngmodels.AlertRule {
	t.Helper()
	forDuration := model.Duration(0)
	uid := util.GenerateShortUID()
	node := &definitions.PostableExtendedRuleNode{
		ApiRuleNode: &definitions.ApiRuleNode{
			For: &forDuration,
			Annotations: map[string]string{
				ngmodels.DashboardUIDAnnotation: dashboardUID,
				ngmodels.PanelIDAnnotation:      panelID,
			},
		},
		GrafanaManagedAlert: &definitions.PostableGrafanaRule{
			Title:        "rule-" + uid,
			Condition:    "A",
			UID:          uid,
			NoDataState:  definitions.NoData,
			ExecErrState: definitions.AlertingErrState,
			Data: []definitions.AlertQuery{{
				RefID:             "A",
				DatasourceUID:     "ds",
				RelativeTimeRange: definitions.RelativeTimeRange{From: 600, To: 0},
			}},
		},
	}
	rule, err := validation.ValidateRuleNode(node, "group", 10*time.Second, orgID, "folder", validation.RuleLimits{
		BaseInterval:                  10 * time.Second,
		DefaultRuleEvaluationInterval: 10 * time.Second,
	})
	require.NoError(t, err)
	require.Equal(t, dashboardUID, rule.GetDashboardUID())
	parsedPanel, err := strconv.ParseInt(panelID, 10, 64)
	require.NoError(t, err)
	require.Equal(t, parsedPanel, rule.GetPanelID())
	return rule
}

func (h *screenshotHarness) capture(t *testing.T, rule *ngmodels.AlertRule) *ngmodels.Image {
	t.Helper()
	img, err := h.service.NewImage(context.Background(), rule)
	require.NoError(t, err)
	require.NotNil(t, img)
	return img
}

func (h *screenshotHarness) notificationBytes(t *testing.T, rule *ngmodels.AlertRule, img *ngmodels.Image) []byte {
	t.Helper()
	content, err := embeddedNotificationImage(h.images, rule, img)
	require.NoError(t, err)
	return content
}

func (h *screenshotHarness) renderedBytes(orgID int64, dashboardUID string, panelID int64) []byte {
	h.t.Helper()
	return h.renderer.bytesFor(h.t, orgID, dashboardUID, panelID)
}

func embeddedNotificationImage(images store.ImageStore, rule *ngmodels.AlertRule, img *ngmodels.Image) ([]byte, error) {
	postable := postableAlert(nil, rule, img)
	alerts := v2.OpenAPIAlertsToAlerts(ammodels.PostableAlerts{postable})
	provider := newImageProvider(images, log.NewNopLogger())
	var content []byte
	var found bool
	err := alertingImages.WithStoredImages(context.Background(), kitlog.NewNopLogger(), provider, func(_ int, image alertingImages.Image) error {
		if image.HasURL() {
			return errors.New("notification used an image URL instead of the stored file")
		}
		raw, err := image.RawData(context.Background())
		if err != nil {
			return err
		}
		content = raw.Content
		found = true
		return nil
	}, alerts...)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("notification did not embed an image")
	}
	return content, nil
}

func postableAlert(t *testing.T, rule *ngmodels.AlertRule, img *ngmodels.Image) *ammodels.PostableAlert {
	if t != nil {
		t.Helper()
	}
	now := time.Now()
	transition := state.StateTransition{
		State: &state.State{
			OrgID:        rule.OrgID,
			AlertRuleUID: rule.UID,
			State:        eval.Alerting,
			Image:        img,
			Annotations:  map[string]string{},
			Labels:       map[string]string{"alertname": rule.Title},
			StartsAt:     now,
			EndsAt:       now.Add(time.Minute),
		},
		PreviousState: eval.Normal,
	}
	alert := state.StateToPostableAlert(transition, &url.URL{Scheme: "http", Host: "grafana.example"})
	if t != nil {
		require.NotNil(t, alert)
		require.Equal(t, img.Token, alert.Annotations[alertingModels.ImageTokenAnnotation])
	}
	return alert
}

func dashboardKey(orgID int64, uid string) string {
	return fmt.Sprintf("%d\x00%s", orgID, uid)
}

// orgScopedDashboards resolves a dashboard only when both the organization and
// the uid match, which is the lookup HeadlessScreenshotService asks for.
type orgScopedDashboards struct {
	*dashboards.FakeDashboardService
	rows map[string]*dashboards.Dashboard
}

func (d *orgScopedDashboards) GetDashboard(_ context.Context, query *dashboards.GetDashboardQuery) (*dashboards.Dashboard, error) {
	if query == nil {
		return nil, dashboards.ErrDashboardNotFound
	}
	dash, ok := d.rows[dashboardKey(query.OrgID, query.UID)]
	if !ok || dash == nil {
		return nil, dashboards.ErrDashboardNotFound
	}
	copy := *dash
	return &copy, nil
}

type recordedRender struct {
	path  string
	bytes []byte
}

type recordingRenderer struct {
	t *testing.T

	mu                  sync.Mutex
	calls               []recordedRender
	blockPathContaining string
	entered             chan struct{}
	release             chan struct{}
	enterOnce           sync.Once
	releaseOnce         sync.Once
}

func newRecordingRenderer(t *testing.T) *recordingRenderer {
	t.Helper()
	return &recordingRenderer{
		t:       t,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (r *recordingRenderer) Render(_ context.Context, _ rendering.RenderType, opts rendering.Opts) (*rendering.RenderResult, error) {
	payload := []byte(opts.Path)
	file, err := os.CreateTemp(r.t.TempDir(), "screenshot-*.png")
	if err != nil {
		return nil, err
	}
	if _, err := file.Write(payload); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.calls = append(r.calls, recordedRender{path: opts.Path, bytes: payload})
	block := r.blockPathContaining != "" && strings.Contains(opts.Path, r.blockPathContaining)
	r.mu.Unlock()

	if block {
		r.enterOnce.Do(func() { close(r.entered) })
		<-r.release
	}
	return &rendering.RenderResult{FilePath: file.Name()}, nil
}

func (r *recordingRenderer) unblock() {
	r.releaseOnce.Do(func() { close(r.release) })
}

func (r *recordingRenderer) renders() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *recordingRenderer) bytesFor(t *testing.T, orgID int64, dashboardUID string, panelID int64) []byte {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var seen []string
	for _, call := range r.calls {
		seen = append(seen, call.path)
		parsed, err := url.Parse(call.path)
		if err != nil {
			continue
		}
		if parsed.Query().Get("orgId") != strconv.FormatInt(orgID, 10) {
			continue
		}
		if parsed.Query().Get("panelId") != strconv.FormatInt(panelID, 10) {
			continue
		}
		if !strings.Contains(parsed.Path, "d-solo/"+dashboardUID+"/") {
			continue
		}
		return call.bytes
	}
	t.Fatalf("renderer was not asked to capture org %d dashboard %s panel %d; renders: %v", orgID, dashboardUID, panelID, seen)
	return nil
}

func (r *recordingRenderer) IsAvailable(context.Context) bool { return true }
func (r *recordingRenderer) Version() string                  { return "test" }
func (r *recordingRenderer) RenderCSV(context.Context, rendering.CSVOpts) (*rendering.RenderCSVResult, error) {
	return nil, errors.New("csv rendering is not used by alert screenshots")
}
func (r *recordingRenderer) RenderErrorImage(models.Theme, error) (*rendering.RenderResult, error) {
	return nil, errors.New("error images are not used by alert screenshots")
}
func (r *recordingRenderer) GetRenderUser(context.Context, string) (*rendering.RenderUser, bool) {
	return nil, false
}
func (r *recordingRenderer) HasCapability(context.Context, rendering.CapabilityName) (rendering.CapabilitySupportRequestResult, error) {
	return rendering.CapabilitySupportRequestResult{}, nil
}
func (r *recordingRenderer) IsCapabilitySupported(context.Context, rendering.CapabilityName) error {
	return nil
}
