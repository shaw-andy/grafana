package rendering

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/setting"
)

// maxRenderResponseBytes is the most of one remote-renderer response that may be
// written down. A body past this size must be rejected, and the extra byte used
// to notice the overflow must not be left on disk.
const maxRenderResponseBytes int64 = 20 << 20

// maxRetainedRenderBytesPerUser is the most rendered output one user may leave
// behind after requests have returned. concurrent_render_request_limit does not
// count: it is released when the request ends, and the cleaner keeps files until
// they are older than paths.temp_data_lifetime (24h by default).
const maxRetainedRenderBytesPerUser int64 = 50 << 20

func TestRemoteRenderRejectsOversizedBody(t *testing.T) {
	for _, kind := range []RenderType{RenderPNG, RenderPDF, RenderCSV} {
		t.Run(string(kind), func(t *testing.T) {
			rs, dir := renderingServiceForTest(t, func(w http.ResponseWriter, _ *http.Request) {
				if kind == RenderCSV {
					w.Header().Set("Content-Disposition", `attachment; filename="panel.csv"`)
				}
				w.WriteHeader(http.StatusOK)
				_, err := io.Copy(w, &paceReader{
					left:      maxRenderResponseBytes + 1 + 128<<10,
					chunk:     32 << 10,
					slowAfter: maxRenderResponseBytes + 1,
					delay:     30 * time.Millisecond,
				})
				if err != nil {
					return
				}
			})

			peak, stop := watchPeakFileSize(dir)
			t.Cleanup(stop)

			err := renderForTest(t, rs, kind, 42, 30)
			stop()

			require.Error(t, err)
			require.LessOrEqualf(t, peak.Load(), maxRenderResponseBytes+1, "renderer body was stored past the cap before the request failed")
			require.Zero(t, dirBytes(t, dir), "rejected render left a file behind")
		})
	}
}

func TestRemoteRenderRemovesFileWhenCopyIsInterrupted(t *testing.T) {
	for _, kind := range []RenderType{RenderPNG, RenderPDF, RenderCSV} {
		t.Run(string(kind), func(t *testing.T) {
			rs, dir := renderingServiceForTest(t, func(w http.ResponseWriter, _ *http.Request) {
				if kind == RenderCSV {
					w.Header().Set("Content-Disposition", `attachment; filename="panel.csv"`)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(bytesOf('a', 64<<10))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					return
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					return
				}
				_ = conn.Close()
			})

			err := renderForTest(t, rs, kind, 42, 30)
			require.Error(t, err)
			require.Zero(t, dirBytes(t, dir), "interrupted renderer response left a file behind")
		})
	}
}

func TestRemoteRenderRemovesFileWhenCSVHeadersAreRejected(t *testing.T) {
	rs, dir := renderingServiceForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytesOf('c', 1024))
	})

	err := renderForTest(t, rs, RenderCSV, 42, 30)
	require.Error(t, err)
	require.Zero(t, dirBytes(t, dir), "CSV response rejected after the body was stored left a file behind")
}

func TestRemoteRenderNonOKStatusDoesNotCreateFile(t *testing.T) {
	rs, dir := renderingServiceForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "renderer failed", http.StatusBadGateway)
	})

	err := renderForTest(t, rs, RenderPNG, 42, 30)
	require.Error(t, err)
	require.Zero(t, dirBytes(t, dir))
}

func TestRemoteRenderKeepsSmallResultsPastConcurrentLimit(t *testing.T) {
	const body = 32 << 10
	rs, dir := renderingServiceForTest(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytesOf('b', body))
	})

	// The in-flight limit is 1, and each call returns before the next starts.
	for i := 0; i < 3; i++ {
		err := renderForTest(t, rs, RenderPNG, 7, 1)
		require.NoError(t, err)
	}
	require.Equal(t, int64(3*body), dirBytes(t, dir))
}

func TestRemoteRenderBoundsRetainedBytesPerUser(t *testing.T) {
	for _, kind := range []RenderType{RenderPNG, RenderPDF, RenderCSV} {
		t.Run(string(kind), func(t *testing.T) {
			const body int64 = 2 << 20
			rs, dir := renderingServiceForTest(t, func(w http.ResponseWriter, _ *http.Request) {
				if kind == RenderCSV {
					w.Header().Set("Content-Disposition", `attachment; filename="panel.csv"`)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.Copy(w, &paceReader{left: body, chunk: 32 << 10})
			})

			// ConcurrentLimit is 1 so each request ends, and releases its slot,
			// before the next one. Retention still has to stay inside the budget.
			var successes int
			for i := 0; i < 26; i++ {
				err := renderForTest(t, rs, kind, 42, 1)
				if err == nil {
					successes++
				}
			}
			require.NotZero(t, successes, "a response under the per-response cap was rejected while nothing was retained")
			require.LessOrEqual(t, dirBytes(t, dir), maxRetainedRenderBytesPerUser)
		})
	}
}

func renderingServiceForTest(t *testing.T, h http.HandlerFunc) (*RenderingService, string) {
	t.Helper()

	server := httptest.NewServer(h)
	t.Cleanup(server.Close)

	dir := t.TempDir()
	cfg := setting.NewCfg()
	cfg.RendererServerUrl = server.URL
	cfg.RendererCallbackUrl = "http://grafana.example/"
	cfg.ImagesDir = filepath.Join(dir, "png")
	cfg.CSVsDir = filepath.Join(dir, "csv")
	cfg.PDFsDir = filepath.Join(dir, "pdf")

	rs, err := ProvideService(cfg, featuremgmt.WithFeatures(), nil)
	require.NoError(t, err)
	rs.renderAction = rs.renderViaHTTP
	rs.renderCSVAction = rs.renderCSVViaHTTP
	rs.version = "3.12.0"
	rs.perRequestRenderKeyProvider = &jwtRenderKeyProvider{
		log:       log.New("rendering-test"),
		authToken: []byte("test"),
		keyExpiry: time.Minute,
	}
	return rs, dir
}

func renderForTest(t *testing.T, rs *RenderingService, kind RenderType, userID int64, concurrentLimit int) error {
	t.Helper()

	opts := Opts{
		CommonOpts: CommonOpts{
			TimeoutOpts:     TimeoutOpts{Timeout: 30 * time.Second},
			AuthOpts:        AuthOpts{OrgID: 1, UserID: userID, OrgRole: org.RoleViewer},
			Path:            "d/viewer-dash/panel?orgId=1",
			ConcurrentLimit: concurrentLimit,
		},
		Width:             800,
		Height:            400,
		DeviceScaleFactor: 1,
	}
	ctx := context.Background()
	switch kind {
	case RenderCSV:
		_, err := rs.RenderCSV(ctx, CSVOpts{CommonOpts: opts.CommonOpts})
		return err
	default:
		_, err := rs.Render(ctx, kind, opts)
		return err
	}
}

func dirBytes(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	require.NoError(t, err)
	return total
}

func watchPeakFileSize(root string) (*atomic.Int64, func()) {
	var peak atomic.Int64
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
					if err != nil || info == nil || !info.Mode().IsRegular() {
						return nil
					}
					for {
						cur := peak.Load()
						if info.Size() <= cur || peak.CompareAndSwap(cur, info.Size()) {
							break
						}
					}
					return nil
				})
			}
		}
	}()
	return &peak, func() {
		select {
		case <-stop:
		default:
			close(stop)
		}
	}
}

// paceReader emits n bytes. After slowAfter bytes have been produced, each
// following read waits so a copy that keeps going is visible on disk.
type paceReader struct {
	left      int64
	chunk     int
	slowAfter int64
	delay     time.Duration
	sent      int64
}

func (p *paceReader) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	if p.slowAfter > 0 && p.sent > p.slowAfter && p.delay > 0 {
		time.Sleep(p.delay)
	}
	n := p.chunk
	if n <= 0 || n > len(b) {
		n = len(b)
	}
	if int64(n) > p.left {
		n = int(p.left)
	}
	for i := 0; i < n; i++ {
		b[i] = 'R'
	}
	p.sent += int64(n)
	p.left -= int64(n)
	return n, nil
}

func bytesOf(b byte, n int) []byte {
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = b
	}
	return buf
}
