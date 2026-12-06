package middleware

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.17.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

type contextKey struct{}

var routeOperationNameKey = contextKey{}

// ProvideRouteOperationName creates a named middleware responsible for populating
// the context with the route operation name that can be used later in the request pipeline.
// Implements routing.RegisterNamedMiddleware.
func ProvideRouteOperationName(name string) web.Handler {
	return func(res http.ResponseWriter, req *http.Request, c *web.Context) {
		c.Req = addRouteNameToContext(c.Req, name)
	}
}

func addRouteNameToContext(req *http.Request, operationName string) *http.Request {
	// don't set route name if it's set
	if _, exists := RouteOperationName(req); exists {
		return req
	}

	ctx := context.WithValue(req.Context(), routeOperationNameKey, operationName)
	return req.WithContext(ctx)
}

var unnamedHandlers = []struct {
	pathPattern *regexp.Regexp
	handler     string
}{
	{handler: "plugin-assets", pathPattern: regexp.MustCompile("^/public/plugins/")},
	{handler: "public-build-assets", pathPattern: regexp.MustCompile("^/public/build/")}, // All Grafana core assets should come from this path
	{handler: "public-assets", pathPattern: regexp.MustCompile("^/favicon.ico")},
	{handler: "public-assets", pathPattern: regexp.MustCompile("^/public/")}, // Fallback for other assets, this should go down to 0
	{handler: "/metrics", pathPattern: regexp.MustCompile("^/metrics")},
	{handler: "/healthz", pathPattern: regexp.MustCompile("^/healthz")},
	{handler: "/api/health", pathPattern: regexp.MustCompile("^/api/health")},
	{handler: "/robots.txt", pathPattern: regexp.MustCompile("^/robots.txt$")},
	{handler: "/", pathPattern: regexp.MustCompile("^/$")},
	// bundle all pprof endpoints under the same handler name
	{handler: "/debug/pprof-handlers", pathPattern: regexp.MustCompile("^/debug/pprof")},
}

// RouteOperationName receives the route operation name from context, if set.
func RouteOperationName(req *http.Request) (string, bool) {
	if val := req.Context().Value(routeOperationNameKey); val != nil {
		op, ok := val.(string)
		return op, ok
	}

	for _, hp := range unnamedHandlers {
		if hp.pathPattern.Match([]byte(req.URL.Path)) {
			return hp.handler, true
		}
	}

	return "", false
}

func ShouldTraceWithExceptions(req *http.Request) bool {
	// Paths that don't need tracing spans applied to them because of the
	// little value that would provide us
	if strings.HasPrefix(req.URL.Path, "/public/") ||
		req.URL.Path == "/robots.txt" ||
		req.URL.Path == "/favicon.ico" ||
		req.URL.Path == "/api/health" {
		return false
	}

	return true
}

func ShouldTraceAllPaths(req *http.Request) bool {
	return true
}

func RequestTracing(tracer trace.Tracer, shouldTrace func(*http.Request) bool) web.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !shouldTrace(req) {
				next.ServeHTTP(w, req)
				return
			}

			// Extract the parent span context from the incoming request.
			ctx := otel.GetTextMapPropagator().Extract(req.Context(), propagation.HeaderCarrier(req.Header))

			// generic span name for requests where there's no route operation name
			spanName := fmt.Sprintf("HTTP %s <unknown>", req.Method)

			ctx, span := tracer.Start(ctx, spanName, trace.WithAttributes(
				semconv.HTTPURLKey.String(sanitizedRequestURL(req)),
				// url.path is the routed path with any serve_from_sub_path prefix
				// already trimmed (unlike RequestURI), so downstream consumers such
				// as the tracing endpoint filter can match on a stable value.
				attribute.String("url.path", redactCredentialPath(req.URL.Path)),
				semconv.HTTPMethodKey.String(req.Method),
			), trace.WithSpanKind(trace.SpanKindServer))
			defer span.End()

			// inject local root span context into the response via server-timing header
			// we're doing it this early so that we can capture the root span context
			// which is not available later-on.
			serverTimingValue := tracing.ServerTimingForSpan(span)
			if serverTimingValue != "" {
				w.Header().Set("server-timing", fmt.Sprintf("traceparent;desc=\"%s\"", serverTimingValue))
			}

			req = req.WithContext(ctx)

			// Ensure the response writer's status can be captured.
			rw := web.Rw(w, req)

			next.ServeHTTP(rw, req)

			// Reset the span name after the request has been processed, as
			// the route operation may have been injected by middleware.
			// TODO: do not depend on web.Context from the future
			if routeOperation, exists := RouteOperationName(web.FromContext(req.Context()).Req); exists {
				span.SetName(fmt.Sprintf("HTTP %s %s", req.Method, routeOperation))
			}

			status := rw.Status()

			span.SetAttributes(semconv.HTTPStatusCode(status))
			if status >= 400 {
				span.SetStatus(codes.Error, fmt.Sprintf("error with HTTP status code %s", strconv.Itoa(status)))
			}
		})
	}
}

const redactedValue = "hidden"

// credentialPathRoutes are path segment sequences whose next segment is a
// bearer credential: whoever holds it can open the shared dashboard or
// snapshot, delete the snapshot, or accept the invite it names.
var credentialPathRoutes = [][]string{
	{"api", "public", "dashboards"},
	{"public-dashboards"},
	{"bootdata"},
	{"dashboard", "snapshot"},
	{"dashboard-solo", "snapshot"},
	{"api", "snapshots"},
	{"api", "snapshots-delete"},
	{"invite"},
	{"invites"},
}

// tracedSensitiveQueryKeys are masked in addition to the keys util.SanitizeURI
// masks. Password reset, sign-up verification and OAuth callback links carry a
// one-time code in the query.
var tracedSensitiveQueryKeys = map[string]struct{}{
	"code": {},
}

// sanitizedRequestURL returns the request target with credentials removed.
// It is built from the original RequestURI because authentication clients
// strip credentials from req.URL only after the span has been started.
func sanitizedRequestURL(req *http.Request) string {
	target := req.RequestURI
	if target == "" {
		target = req.URL.RequestURI()
	}

	u, err := url.ParseRequestURI(target)
	if err != nil {
		return redactCredentialPath(req.URL.Path)
	}

	u.User = nil
	u.Path = redactCredentialPath(u.Path)
	u.RawPath = ""

	query := u.Query()
	for key := range query {
		if _, ok := tracedSensitiveQueryKeys[strings.ToLower(key)]; ok {
			query.Set(key, redactedValue)
		}
	}
	u.RawQuery = query.Encode()

	sanitized, err := util.SanitizeURI(u.String())
	if err != nil {
		return u.EscapedPath()
	}
	return sanitized
}

// redactCredentialPath replaces credential segments of p. Matching ignores
// case and empty or "." segments, and is not anchored to the start of the path
// because RequestURI still carries any serve_from_sub_path prefix.
func redactCredentialPath(p string) string {
	segments := strings.Split(p, "/")
	significant := make([]int, 0, len(segments))
	for i, s := range segments {
		if s != "" && s != "." {
			significant = append(significant, i)
		}
	}

	for i := range significant {
		for _, route := range credentialPathRoutes {
			if i+len(route) >= len(significant) {
				continue
			}
			matched := true
			for j, want := range route {
				if !strings.EqualFold(segments[significant[i+j]], want) {
					matched = false
					break
				}
			}
			if matched {
				segments[significant[i+len(route)]] = redactedValue
			}
		}
	}

	return strings.Join(segments, "/")
}
