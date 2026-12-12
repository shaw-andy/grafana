package api

import (
	"context"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/rendering"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// maxRenderTimeoutSeconds is the longest timeout, in seconds, a render request
// may forward to the image renderer. It is the value the handler uses when the
// timeout query parameter is omitted.
const maxRenderTimeoutSeconds = 60

func TestRenderHandlerDoesNotAcceptUnboundedTimeout(t *testing.T) {
	harness := newRenderHandlerHarness(t, 30)
	harness.waitUntilReady(t)

	t.Run("png", func(t *testing.T) {
		harness.assertQueryTimeoutCappedOrRefused(t, "86400", "")
	})
	t.Run("pdf", func(t *testing.T) {
		harness.assertQueryTimeoutCappedOrRefused(t, "86400", "pdf")
	})
	t.Run("one second above the cap", func(t *testing.T) {
		harness.assertQueryTimeoutCappedOrRefused(t, "61", "")
	})
}

func TestRenderHandlerAllowsTimeoutWithinCap(t *testing.T) {
	harness := newRenderHandlerHarness(t, 30)
	harness.waitUntilReady(t)

	t.Run("omitted timeout uses the default", func(t *testing.T) {
		harness.assertTimeoutForwarded(t, "", "", strconv.Itoa(maxRenderTimeoutSeconds))
	})
	t.Run("explicit cap is forwarded unchanged", func(t *testing.T) {
		harness.assertTimeoutForwarded(t, strconv.Itoa(maxRenderTimeoutSeconds), "", strconv.Itoa(maxRenderTimeoutSeconds))
	})
}

func TestRenderHandlerUnboundedTimeoutHoldsSharedSlot(t *testing.T) {
	harness := newRenderHandlerHarness(t, 1)
	harness.spy.blockFirstRender = true
	// Release before the test server closes. Close waits for active handlers, and
	// a failing assertion would otherwise leave the first render blocked there.
	t.Cleanup(harness.spy.releaseFirst)
	harness.waitUntilReady(t)

	done := make(chan struct{})
	var rec *httptest.ResponseRecorder
	go func() {
		defer close(done)
		rec = harness.call(t, "86400", "")
	}()

	select {
	case <-harness.spy.entered:
		// A second render, the kind alert screenshots and other callers share
		// this queue with, must not start a remote render while the first
		// request still holds the only slot.
		_ = harness.call(t, strconv.Itoa(maxRenderTimeoutSeconds), "")
		require.Len(t, harness.spy.renderTimeouts(), 1)
		requireCappedTimeoutQuery(t, harness.spy.renderTimeouts())

		harness.spy.releaseFirst()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("blocked render did not return after the renderer replied")
		}
		require.NotNil(t, rec)
	case <-done:
		require.NotNil(t, rec)
		require.Equal(t, http.StatusBadRequest, rec.Code)
		harness.assertNoOutputFiles(t)
		follow := harness.call(t, strconv.Itoa(maxRenderTimeoutSeconds), "")
		require.Equal(t, http.StatusOK, follow.Code)
		require.Equal(t, []string{strconv.Itoa(maxRenderTimeoutSeconds)}, harness.spy.renderTimeouts())
	case <-time.After(5 * time.Second):
		t.Fatal("render neither reached the image renderer nor returned")
	}
}

type renderHandlerHarness struct {
	hs  *HTTPServer
	rs  *rendering.RenderingService
	spy *renderSpy
	dir string
}

func newRenderHandlerHarness(t *testing.T, concurrentLimit int) *renderHandlerHarness {
	t.Helper()
	spy := newRenderSpy()
	server := httptest.NewServer(spy)
	t.Cleanup(server.Close)

	dir := t.TempDir()
	cfg := setting.NewCfg()
	cfg.RendererServerUrl = server.URL + "/render"
	cfg.RendererCallbackUrl = "http://127.0.0.1:3000/"
	// ProvideService rejects an empty renderer token when render-auth JWT is on.
	// Development mode accepts the built-in default so this test can construct
	// the real service without a database-backed render-key cache. The token
	// value is the one already defined for that setting.
	cfg.RendererAuthToken = setting.DefaultRendererAuthToken
	cfg.ImagesDir = filepath.Join(dir, "png")
	cfg.CSVsDir = filepath.Join(dir, "csv")
	cfg.PDFsDir = filepath.Join(dir, "pdf")
	cfg.HomePath = dir
	cfg.RendererConcurrentRequestLimit = concurrentLimit
	cfg.ErrTemplateName = "error"

	rs, err := rendering.ProvideService(cfg, featuremgmt.WithFeatures(featuremgmt.FlagRenderAuthJWT), nil)
	require.NoError(t, err)

	runCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = rs.Run(runCtx)
	}()

	hs := &HTTPServer{Cfg: cfg, RenderService: rs}
	setUnexported(hs, "log", log.New("render-timeout-test"))
	return &renderHandlerHarness{hs: hs, rs: rs, spy: spy, dir: dir}
}

func (h *renderHandlerHarness) waitUntilReady(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		action := reflect.ValueOf(h.rs).Elem().FieldByName("renderAction")
		return action.IsValid() && !action.IsNil()
	}, 2*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool {
		return h.rs.Version() == "3.12.0"
	}, 3*time.Second, 10*time.Millisecond)
}

func (h *renderHandlerHarness) call(t *testing.T, timeout string, encoding string) *httptest.ResponseRecorder {
	t.Helper()
	values := url.Values{}
	values.Set("width", "100")
	values.Set("height", "100")
	if timeout != "" {
		values.Set("timeout", timeout)
	}
	if encoding != "" {
		values.Set("encoding", encoding)
	}
	req := httptest.NewRequest(http.MethodGet, "/render/d/abc?"+values.Encode(), nil)
	req = web.SetURLParams(req, map[string]string{"*": "d/abc"})
	rec := httptest.NewRecorder()
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodGet, rec),
		},
		SignedInUser: &user.SignedInUser{
			UserID:  1,
			OrgID:   1,
			OrgRole: identity.RoleViewer,
		},
		IsSignedIn: true,
		Logger:     log.New("render-timeout-test"),
	}
	// The error page is only rendered when the handler refuses the timeout.
	// The template field is unexported, and a nil template panics on that path.
	setUnexported(reqCtx.Context, "template", template.Must(template.New("error").Parse("{{.Title}}")))
	h.hs.RenderHandler(reqCtx)
	return rec
}

func (h *renderHandlerHarness) assertQueryTimeoutCappedOrRefused(t *testing.T, timeout string, encoding string) {
	t.Helper()
	before := len(h.spy.renderTimeouts())
	rec := h.call(t, timeout, encoding)
	got := h.spy.renderTimeouts()
	if len(got) == before {
		require.Equal(t, http.StatusBadRequest, rec.Code)
		h.assertNoOutputFiles(t)
		return
	}
	require.Len(t, got, before+1)
	requireCappedTimeoutQuery(t, got[before:])
}

func (h *renderHandlerHarness) assertTimeoutForwarded(t *testing.T, timeout string, encoding string, want string) {
	t.Helper()
	before := len(h.spy.renderTimeouts())
	rec := h.call(t, timeout, encoding)
	require.Equal(t, http.StatusOK, rec.Code)
	got := h.spy.renderTimeouts()
	require.Len(t, got, before+1)
	require.Equal(t, want, got[before])
}

func (h *renderHandlerHarness) assertNoOutputFiles(t *testing.T) {
	t.Helper()
	for _, path := range []string{
		filepath.Join(h.dir, "png"),
		filepath.Join(h.dir, "pdf"),
		filepath.Join(h.dir, "csv"),
	} {
		entries, err := os.ReadDir(path)
		require.NoError(t, err)
		require.Emptyf(t, entries, "render output was created in %s before the request was refused", path)
	}
}

func requireCappedTimeoutQuery(t *testing.T, timeouts []string) {
	t.Helper()
	require.NotEmpty(t, timeouts)
	for _, timeout := range timeouts {
		seconds, err := strconv.Atoi(timeout)
		require.NoError(t, err, "renderer timeout query %q", timeout)
		require.GreaterOrEqual(t, seconds, 1)
		require.LessOrEqual(t, seconds, maxRenderTimeoutSeconds, "renderer timeout query was %s", timeout)
	}
}

type renderSpy struct {
	mu               sync.Mutex
	timeouts         []string
	blockFirstRender bool
	entered          chan struct{}
	release          chan struct{}
	onceEnter        sync.Once
	onceRelease      sync.Once
}

func newRenderSpy() *renderSpy {
	return &renderSpy{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (s *renderSpy) renderTimeouts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.timeouts))
	copy(out, s.timeouts)
	return out
}

func (s *renderSpy) releaseFirst() {
	s.onceRelease.Do(func() { close(s.release) })
}

func (s *renderSpy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/version") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":"3.12.0"}`)
		return
	}

	s.mu.Lock()
	s.timeouts = append(s.timeouts, r.URL.Query().Get("timeout"))
	block := s.blockFirstRender && len(s.timeouts) == 1
	s.mu.Unlock()

	if block {
		s.onceEnter.Do(func() { close(s.entered) })
		select {
		case <-s.release:
		case <-r.Context().Done():
			return
		}
	}
	_, _ = io.WriteString(w, "png")
}

func setUnexported(target any, field string, value any) {
	v := reflect.ValueOf(target).Elem().FieldByName(field)
	reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem().Set(reflect.ValueOf(value)) //nolint:gosec // test-only write of an unexported field
}
