package datasource

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	dsAuthzDecisions = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "grafana",
			Subsystem: "ds_apiserver",
			Name:      "authz_decisions_total",
			Help:      "Total datasource authorizer decisions by subresource, outcome, and reason.",
		},
		[]string{"group", "subresource", "verb", "svcIdentity", "decision", "reason"},
	)

	dsSubresourceRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "grafana",
			Subsystem: "ds_apiserver",
			Name:      "subresource_requests_total",
			Help:      "Total datasource subresource requests by endpoint, plugin, and outcome.",
		},
		[]string{"endpoint", "plugin_id", "status"},
	)

	dsSubresourceRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "grafana",
			Subsystem: "ds_apiserver",
			Name:      "subresource_request_duration_seconds",
			Help:      "Duration of datasource subresource requests by endpoint and plugin.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"endpoint", "plugin_id"},
	)

	registerSubresourceMetricsOnce sync.Once
)

func registerSubresourceMetrics(reg prometheus.Registerer) {
	registerSubresourceMetricsOnce.Do(func() {
		reg.MustRegister(dsAuthzDecisions, dsSubresourceRequests, dsSubresourceRequestDuration)
	})
}

const otherLabelValue = "other"

// The subresource and verb come straight from the request path and method and
// are authorized before routing, so any value can reach the counter. Only known
// values are kept as labels; everything else shares one bucket so callers
// cannot create an unbounded number of series.
var (
	knownAuthzSubresources = map[string]struct{}{
		"":          {},
		"query":     {},
		"resources": {},
		"health":    {},
		"access":    {},
		"proxy":     {},
	}

	knownAuthzVerbs = map[string]struct{}{
		"get":              {},
		"list":             {},
		"watch":            {},
		"create":           {},
		"update":           {},
		"patch":            {},
		"delete":           {},
		"deletecollection": {},
	}
)

func boundedLabel(value string, known map[string]struct{}) string {
	if _, ok := known[value]; ok {
		return value
	}
	return otherLabelValue
}

// recordAuthzDecision increments the authz counter. subresource is the k8s
// subresource from the request (empty string for CRUD operations).
func recordAuthzDecision(group, subresource, verb, svcIdentity, decision, reason string) {
	dsAuthzDecisions.WithLabelValues(
		group,
		boundedLabel(subresource, knownAuthzSubresources),
		boundedLabel(verb, knownAuthzVerbs),
		svcIdentity,
		decision,
		reason,
	).Inc()
}

// connectMetric tracks a single request across the Connect (setup) and
// handler (serve) phases.  Call Record() explicitly after Connect errors,
// or use defer m.Record() inside the handler.
type connectMetric struct {
	endpoint string
	pluginID string
	start    time.Time
	status   string
}

func newConnectMetric(endpoint, pluginID string) *connectMetric {
	return &connectMetric{
		endpoint: endpoint,
		pluginID: pluginID,
		start:    time.Now(),
		status:   "success",
	}
}

func (m *connectMetric) SetError()    { m.status = "error" }
func (m *connectMetric) SetNotFound() { m.status = "not_found" }

// Record emits the counter and duration histogram once per request.
func (m *connectMetric) Record() {
	dsSubresourceRequests.WithLabelValues(m.endpoint, m.pluginID, m.status).Inc()
	dsSubresourceRequestDuration.WithLabelValues(m.endpoint, m.pluginID).Observe(time.Since(m.start).Seconds())
}
