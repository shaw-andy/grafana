package rendering

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/models"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
)

// maxRenderTimeout is the longest timeout a render may grant the image renderer.
// Sixty seconds is the timeout the render handler already uses when the query
// parameter is omitted.
const maxRenderTimeout = 60 * time.Second

// maxRenderHTTPDeadline is the longest the render client may block a shared
// render slot. With no request-timeout multiplier the client waits twice the
// render timeout.
const maxRenderHTTPDeadline = 2 * maxRenderTimeout

// attackRenderTimeout is far above the cap. It is the value a caller can pass
// today by setting the render page's timeout query parameter to 86400.
const attackRenderTimeout = 24 * time.Hour

func TestRemoteRenderCapsTimeoutForEveryRenderType(t *testing.T) {
	t.Run("png", func(t *testing.T) {
		assertRemoteTimeoutCapped(t, RenderPNG, attackRenderTimeout)
	})
	t.Run("pdf", func(t *testing.T) {
		assertRemoteTimeoutCapped(t, RenderPDF, attackRenderTimeout)
	})
	// CSV has no HTTP handler of its own. It still shares the remote timeout
	// query and the client deadline with PNG and PDF.
	t.Run("csv", func(t *testing.T) {
		assertRemoteTimeoutCapped(t, RenderCSV, attackRenderTimeout)
	})
	t.Run("timeout just above the cap", func(t *testing.T) {
		assertRemoteTimeoutCapped(t, RenderPNG, maxRenderTimeout+time.Second)
	})
	t.Run("default timeout is unchanged", func(t *testing.T) {
		tr := &timeoutTransport{}
		rs := newRemoteRenderingService(t, tr)
		_, err := rs.Render(context.Background(), RenderPNG, renderOpts(maxRenderTimeout, 30))
		require.NoError(t, err)
		require.Len(t, tr.snapshot(), 1)
		call := tr.snapshot()[0]
		requireCappedRendererCall(t, call)
		require.Equal(t, strconv.Itoa(int(maxRenderTimeout/time.Second)), call.timeout)
	})
}

func TestRemoteRenderUnboundedTimeoutHoldsSharedSlot(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	tr := &timeoutTransport{blockFirst: true, entered: entered, release: release}
	rs := newRemoteRenderingService(t, tr)
	var once sync.Once
	releaseOnce := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseOnce)

	done := make(chan error, 1)
	go func() {
		_, err := rs.Render(context.Background(), RenderPNG, renderOpts(attackRenderTimeout, 1))
		done <- err
	}()

	select {
	case <-entered:
		require.Equal(t, int32(1), rs.inProgressCount.Load())

		// Alert screenshots use the same in-progress counter and ask the service
		// to fail, instead of returning a placeholder image, when the limit is hit.
		_, err := rs.Render(context.Background(), RenderPNG, Opts{
			CommonOpts: CommonOpts{
				TimeoutOpts:     TimeoutOpts{Timeout: time.Second},
				ConcurrentLimit: 1,
				Path:            "d-solo/alert",
				AuthOpts:        AuthOpts{OrgID: 1, UserID: 1, OrgRole: org.RoleViewer},
			},
			ErrorOpts: ErrorOpts{ErrorConcurrentLimitReached: true},
		})
		require.ErrorIs(t, err, ErrConcurrentLimitReached)
		require.Len(t, tr.snapshot(), 1)
		require.Equal(t, int32(1), rs.inProgressCount.Load())
		requireCappedRendererCall(t, tr.snapshot()[0])

		releaseOnce()
		require.NoError(t, <-done)
		require.Equal(t, int32(0), rs.inProgressCount.Load())
	case err := <-done:
		requireRefusalWithoutRendererCall(t, rs, err)
		_, err = rs.Render(context.Background(), RenderPNG, renderOpts(maxRenderTimeout, 1))
		require.NoError(t, err)
		calls := tr.snapshot()
		require.Len(t, calls, 1)
		require.Equal(t, strconv.Itoa(int(maxRenderTimeout/time.Second)), calls[0].timeout)
		requireCappedRendererCall(t, calls[0])
	case <-time.After(5 * time.Second):
		t.Fatal("render neither reached the image renderer nor returned")
	}
}

func assertRemoteTimeoutCapped(t *testing.T, renderType RenderType, timeout time.Duration) {
	t.Helper()
	tr := &timeoutTransport{}
	rs := newRemoteRenderingService(t, tr)
	opts := renderOpts(timeout, 30)

	var err error
	switch renderType {
	case RenderCSV:
		_, err = rs.RenderCSV(context.Background(), CSVOpts{CommonOpts: opts.CommonOpts})
	default:
		_, err = rs.Render(context.Background(), renderType, opts)
	}

	calls := tr.snapshot()
	if len(calls) == 0 {
		requireRefusalWithoutRendererCall(t, rs, err)
		return
	}
	require.NoError(t, err)
	require.Len(t, calls, 1)
	requireCappedRendererCall(t, calls[0])
	require.Equal(t, int32(0), rs.inProgressCount.Load())
}

func requireCappedRendererCall(t *testing.T, call recordedRenderCall) {
	t.Helper()
	require.True(t, call.hasDeadline, "render client had no deadline")
	require.Greater(t, call.remain, time.Duration(0))
	require.LessOrEqual(t, call.remain, maxRenderHTTPDeadline+time.Second, "render client deadline remaining %s for renderer timeout %s", call.remain, call.timeout)
	seconds, err := strconv.Atoi(call.timeout)
	require.NoError(t, err, "renderer timeout query %q", call.timeout)
	require.GreaterOrEqual(t, seconds, 1)
	require.LessOrEqual(t, seconds, int(maxRenderTimeout/time.Second), "renderer timeout query was %s", call.timeout)
}

func requireRefusalWithoutRendererCall(t *testing.T, rs *RenderingService, err error) {
	t.Helper()
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrRenderUnavailable)
	require.NotErrorIs(t, err, ErrUnknownCapability)
	require.NotErrorIs(t, err, ErrInvalidPluginVersion)
	require.NotContains(t, err.Error(), "unsupported")
	assertRenderDirsEmpty(t, rs)
	require.Equal(t, int32(0), rs.inProgressCount.Load())
}

func assertRenderDirsEmpty(t *testing.T, rs *RenderingService) {
	t.Helper()
	for _, dir := range []string{rs.Cfg.ImagesDir, rs.Cfg.PDFsDir, rs.Cfg.CSVsDir} {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Emptyf(t, entries, "render output was created in %s before the request was refused", dir)
	}
}

func renderOpts(timeout time.Duration, limit int) Opts {
	return Opts{
		CommonOpts: CommonOpts{
			TimeoutOpts:     TimeoutOpts{Timeout: timeout},
			ConcurrentLimit: limit,
			Path:            "d/abc/dashboard",
			AuthOpts:        AuthOpts{OrgID: 1, UserID: 1, OrgRole: org.RoleViewer},
		},
		Width:             100,
		Height:            100,
		DeviceScaleFactor: 1,
		Theme:             models.ThemeDark,
	}
}

func newRemoteRenderingService(t *testing.T, transport http.RoundTripper) *RenderingService {
	t.Helper()
	dir := t.TempDir()
	cfg := setting.NewCfg()
	cfg.RendererServerUrl = "http://image-renderer.example/render"
	cfg.ImagesDir = filepath.Join(dir, "png")
	cfg.CSVsDir = filepath.Join(dir, "csv")
	cfg.PDFsDir = filepath.Join(dir, "pdf")
	cfg.HomePath = dir
	for _, path := range []string{cfg.ImagesDir, cfg.CSVsDir, cfg.PDFsDir} {
		require.NoError(t, os.MkdirAll(path, 0o700))
	}

	rs := &RenderingService{
		Cfg:                 cfg,
		log:                 log.New("rendering-timeout-test"),
		domain:              "grafana.example",
		rendererCallbackURL: "http://grafana.example/",
		netClient:           &http.Client{Transport: transport},
		perRequestRenderKeyProvider: &jwtRenderKeyProvider{
			log:       log.New("rendering-timeout-test"),
			authToken: []byte("placeholder"),
			keyExpiry: time.Minute,
		},
		capabilities: []Capability{{
			name:             PDFRendering,
			semverConstraint: ">= 3.10.0",
		}},
	}
	rs.version = "3.12.0"
	rs.renderAction = rs.renderViaHTTP
	rs.renderCSVAction = rs.renderCSVViaHTTP
	return rs
}

type recordedRenderCall struct {
	timeout     string
	remain      time.Duration
	hasDeadline bool
}

type timeoutTransport struct {
	mu         sync.Mutex
	calls      []recordedRenderCall
	blockFirst bool
	entered    chan struct{}
	release    chan struct{}
	once       sync.Once
}

func (t *timeoutTransport) snapshot() []recordedRenderCall {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]recordedRenderCall, len(t.calls))
	copy(out, t.calls)
	return out
}

func (t *timeoutTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	remain := time.Duration(0)
	deadline, ok := r.Context().Deadline()
	if ok {
		remain = time.Until(deadline)
	}

	t.mu.Lock()
	t.calls = append(t.calls, recordedRenderCall{timeout: r.URL.Query().Get("timeout"), remain: remain, hasDeadline: ok})
	block := t.blockFirst && len(t.calls) == 1
	t.mu.Unlock()

	if block {
		t.once.Do(func() { close(t.entered) })
		select {
		case <-t.release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}

	header := make(http.Header)
	body := "png"
	if strings.Contains(r.URL.Path, "/csv") {
		header.Set("Content-Disposition", `attachment; filename="panel.csv"`)
		body = "a,b\n"
	}
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}, nil
}
