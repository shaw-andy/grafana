package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/rendering"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// Same ceiling the rendering-service tests require of one renderer response.
const maxRenderResponseBytes = 20 << 20

func TestRenderHandlerViewerRemoteRenderDiskUse(t *testing.T) {
	t.Run("signed-in viewer stores a renderer response", func(t *testing.T) {
		body := []byte("viewer-render")
		var callbackURL atomic.Value
		rs, dir := handlerRenderingService(t, func(w http.ResponseWriter, r *http.Request) {
			callbackURL.Store(r.URL.Query().Get("url"))
			w.Header().Set("Content-Type", "image/png")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		})
		rec := httptest.NewRecorder()
		c := viewerRenderContext(t, rec, "/render/d/viewer-dash/panel?orgId=1&width=800&height=400&scale=1")

		callSignedIn(c)
		require.False(t, c.Resp.Written(), "ReqSignedIn rejected a signed-in viewer")
		(&HTTPServer{Cfg: rs.Cfg, RenderService: rs, log: log.New("api-test")}).RenderHandler(c)

		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, body, rec.Body.Bytes())
		require.Contains(t, callbackURL.Load().(string), "d/viewer-dash/panel")
		require.Equal(t, int64(len(body)), dirBytes(t, dir))
	})

	t.Run("anonymous request is turned away before a file is written", func(t *testing.T) {
		rs, dir := handlerRenderingService(t, func(w http.ResponseWriter, _ *http.Request) {
			t.Error("renderer was called for a signed-out request")
			w.WriteHeader(http.StatusOK)
		})
		rec := httptest.NewRecorder()
		c := viewerRenderContext(t, rec, "/render/d/viewer-dash/panel?orgId=1")
		c.IsSignedIn = false
		c.SignedInUser = &user.SignedInUser{}

		callSignedIn(c)
		require.True(t, c.Resp.Written())
		require.Zero(t, dirBytes(t, dir))
		require.NotNil(t, rs)
	})

	for _, tc := range []struct {
		name     string
		target   string
		encoding string
	}{
		{name: "png", target: "/render/d/viewer-dash/panel?orgId=1&width=800&height=400&scale=1"},
		{name: "pdf", target: "/render/d/viewer-dash/panel?orgId=1&encoding=pdf&width=800&height=400&scale=1"},
	} {
		t.Run("oversized "+tc.name+" is not kept", func(t *testing.T) {
			rs, dir := handlerRenderingService(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.Copy(w, io.LimitReader(neverEnding('P'), int64(maxRenderResponseBytes)+128<<10))
			})
			rec := httptest.NewRecorder()
			c := viewerRenderContext(t, rec, tc.target)

			callSignedIn(c)
			require.False(t, c.Resp.Written())

			panicked := false
			func() {
				defer func() {
					if recover() != nil {
						panicked = true
					}
				}()
				(&HTTPServer{Cfg: rs.Cfg, RenderService: rs, log: log.New("api-test")}).RenderHandler(c)
			}()

			require.Zero(t, dirBytes(t, dir), "viewer render left an oversized file on disk")
			if !panicked {
				require.NotEqual(t, http.StatusOK, rec.Code)
			}
		})
	}
}

func callSignedIn(c *contextmodel.ReqContext) {
	middleware.ReqSignedIn.(func(*contextmodel.ReqContext))(c)
}

func handlerRenderingService(t *testing.T, h http.HandlerFunc) (*rendering.RenderingService, string) {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/version") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"3.12.0"}`))
			return
		}
		h(w, r)
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	cfg := setting.NewCfg()
	cfg.RendererServerUrl = server.URL
	cfg.RendererCallbackUrl = "http://grafana.example/"
	cfg.RendererAuthToken = "test"
	cfg.RendererConcurrentRequestLimit = 30
	cfg.RendererDefaultImageWidth = 1000
	cfg.RendererDefaultImageHeight = 500
	cfg.RendererDefaultImageScale = 1
	cfg.ImagesDir = filepath.Join(dir, "png")
	cfg.CSVsDir = filepath.Join(dir, "csv")
	cfg.PDFsDir = filepath.Join(dir, "pdf")

	rs, err := rendering.ProvideService(cfg, featuremgmt.WithFeatures(featuremgmt.FlagRenderAuthJWT), nil)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = rs.Run(ctx)
	}()
	require.Eventually(t, func() bool { return rs.Version() == "3.12.0" }, 5*time.Second, 10*time.Millisecond)
	return rs, dir
}

func viewerRenderContext(t *testing.T, rec *httptest.ResponseRecorder, target string) *contextmodel.ReqContext {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, target, nil)
	u, err := url.Parse(target)
	require.NoError(t, err)
	req = web.SetURLParams(req, map[string]string{"*": strings.TrimPrefix(u.Path, "/render/")})

	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(req.Method, rec),
		},
		SignedInUser: &user.SignedInUser{
			UserID:  42,
			OrgID:   1,
			OrgRole: org.RoleViewer,
		},
		IsSignedIn: true,
		Logger:     log.New("viewer-render"),
	}
}

type neverEnding byte

func (b neverEnding) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

func dirBytes(t *testing.T, root string) int64 {
	t.Helper()
	var total int64
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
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
