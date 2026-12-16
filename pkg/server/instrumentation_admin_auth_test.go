package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/setting"
)

func TestRequireAdminAuth(t *testing.T) {
	const user, pass = "admin-user", "placeholder-password"

	newHandler := func(cfg *setting.Cfg) (http.Handler, *int) {
		calls := 0
		return requireAdminAuth(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		})), &calls
	}

	t.Run("refuses every request when no credentials are configured", func(t *testing.T) {
		h, calls := newHandler(setting.NewCfg())
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
			for _, withAuth := range []bool{false, true} {
				req := httptest.NewRequest(method, "/ring", nil)
				if withAuth {
					req.SetBasicAuth("", "")
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				require.Equal(t, http.StatusUnauthorized, rec.Code, "%s auth=%v", method, withAuth)
			}
		}
		require.Zero(t, *calls)
	})

	t.Run("refuses missing or wrong credentials when configured", func(t *testing.T) {
		cfg := setting.NewCfg()
		cfg.MetricsEndpointBasicAuthUsername = user
		cfg.MetricsEndpointBasicAuthPassword = pass
		h, calls := newHandler(cfg)

		cases := map[string]func(*http.Request){
			"none":       func(*http.Request) {},
			"wrong pass": func(r *http.Request) { r.SetBasicAuth(user, "wrong") },
			"wrong user": func(r *http.Request) { r.SetBasicAuth("wrong", pass) },
			"empty":      func(r *http.Request) { r.SetBasicAuth("", "") },
			"bearer":     func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+pass) },
		}
		for name, mutate := range cases {
			req := httptest.NewRequest(http.MethodPost, "/ring", nil)
			mutate(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusUnauthorized, rec.Code, name)
			require.NotEmpty(t, rec.Header().Get("WWW-Authenticate"), name)
		}
		require.Zero(t, *calls)
	})

	t.Run("allows configured credentials", func(t *testing.T) {
		cfg := setting.NewCfg()
		cfg.MetricsEndpointBasicAuthUsername = user
		cfg.MetricsEndpointBasicAuthPassword = pass
		h, calls := newHandler(cfg)

		req := httptest.NewRequest(http.MethodPost, "/ring", nil)
		req.SetBasicAuth(user, pass)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, 1, *calls)
	})
}

func TestInstrumentationServerMetricsAuth(t *testing.T) {
	const user, pass = "metrics-user", "placeholder-password"

	newRouter := func(cfg *setting.Cfg) http.Handler {
		reg := prometheus.NewRegistry()
		s := &instrumentationService{log: log.New("test"), cfg: cfg, promGatherer: reg, healthNotifier: NewHealthNotifier()}
		_, router := s.newInstrumentationServer()
		return router
	}

	t.Run("metrics stay open when basic auth is not configured", func(t *testing.T) {
		rec := httptest.NewRecorder()
		newRouter(setting.NewCfg()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		require.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("metrics require basic auth when configured, health does not", func(t *testing.T) {
		cfg := setting.NewCfg()
		cfg.MetricsEndpointBasicAuthUsername = user
		cfg.MetricsEndpointBasicAuthPassword = pass
		router := newRouter(cfg)

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		require.Equal(t, http.StatusUnauthorized, rec.Code)

		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.SetBasicAuth(user, pass)
		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)

		rec = httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/livez", nil))
		require.Equal(t, http.StatusOK, rec.Code)
	})
}
