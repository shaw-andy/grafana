package metrics

import (
	"crypto/subtle"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/grafana/grafana/pkg/setting"
)

// NewEndpointHandler serves gatherer under the [metrics] enabled and basic auth
// settings that the main HTTP server applies to /metrics.
//
// Listeners that also serve the public UI must set requireBasicAuth: there the
// registry is only served once both basic_auth_username and basic_auth_password
// are configured, instead of being open to anyone who can reach the port.
func NewEndpointHandler(cfg *setting.Cfg, gatherer prometheus.Gatherer, requireBasicAuth bool) http.Handler {
	enabled := cfg.MetricsEndpointEnabled
	user := cfg.MetricsEndpointBasicAuthUsername
	pass := cfg.MetricsEndpointBasicAuthPassword
	basicAuthConfigured := user != "" && pass != ""
	serve := enabled && (basicAuthConfigured || !requireBasicAuth)

	metricsHandler := promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{EnableOpenMetrics: true})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !serve {
			http.NotFound(w, r)
			return
		}

		if basicAuthConfigured && !basicAuthMatches(r, user, pass) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Grafana"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		metricsHandler.ServeHTTP(w, r)
	})
}

func basicAuthMatches(r *http.Request, expectedUser, expectedPass string) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	userMatches := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
	passMatches := subtle.ConstantTimeCompare([]byte(pass), []byte(expectedPass)) == 1
	return userMatches && passMatches
}
