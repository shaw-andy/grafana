package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

// queryPlaceholder is an obvious stand-in for a query-string credential.
// It is not a real token.
const queryPlaceholder = "placeholder"

// redacted is the mask util.SanitizeURI already uses for sensitive query values.
const redacted = "hidden"

// TestRequestTracing_RedactsCredentialsOnExportedSpan drives the HTTP tracing
// middleware the same way the server mounts it: the span is opened from the
// original request target before the handler runs, and the handler then
// removes auth_token from the parsed query only (see clients.JWT.stripSensitiveParam).
// The exported span must carry the sanitized URL and path, because that is the
// record a collector receives.
func TestRequestTracing_RedactsCredentialsOnExportedSpan(t *testing.T) {
	accessToken := uuid.NewString()

	tests := []struct {
		name        string
		method      string
		prefix      string
		target      string
		shouldTrace func(*http.Request) bool
		secrets     []string
	}{
		{
			name:        "url login query",
			method:      http.MethodGet,
			target:      "/login?auth_token=" + queryPlaceholder + "&q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{queryPlaceholder},
		},
		{
			name:        "url login query mixed case",
			method:      http.MethodGet,
			target:      "/login?AUTH_TOKEN=" + queryPlaceholder + "&q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{queryPlaceholder},
		},
		{
			name:        "aws signature query",
			method:      http.MethodGet,
			target:      "/api/ds/query?X-Amz-Signature=" + queryPlaceholder + "&q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{queryPlaceholder},
		},
		{
			name:        "gcp signature query",
			method:      http.MethodGet,
			target:      "/api/ds/query?x-goog-signature=" + queryPlaceholder + "&q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{queryPlaceholder},
		},
		{
			name:        "azure signature query",
			method:      http.MethodGet,
			target:      "/api/ds/query?sig=" + queryPlaceholder + "&sv=2015-02-21&q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{queryPlaceholder},
		},
		{
			name:        "public dashboard view",
			method:      http.MethodGet,
			target:      "/api/public/dashboards/" + accessToken + "?from=now-1h",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken},
		},
		{
			name:        "public dashboard annotations",
			method:      http.MethodGet,
			target:      "/api/public/dashboards/" + accessToken + "/annotations",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken},
		},
		{
			name:        "public dashboard panel query",
			method:      http.MethodPost,
			target:      "/api/public/dashboards/" + accessToken + "/panels/2/query",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken},
		},
		{
			name:        "public dashboard page",
			method:      http.MethodGet,
			target:      "/public-dashboards/" + accessToken,
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken},
		},
		{
			// The separate frontend server mounts the same middleware with
			// ShouldTraceAllPaths (frontend_service.addMiddlewares).
			name:        "public dashboard page on frontend server",
			method:      http.MethodGet,
			target:      "/public-dashboards/" + accessToken,
			shouldTrace: ShouldTraceAllPaths,
			secrets:     []string{accessToken},
		},
		{
			name:        "public dashboard boot data",
			method:      http.MethodGet,
			target:      "/bootdata/" + accessToken,
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken},
		},
		{
			name:        "public dashboard under subpath",
			method:      http.MethodGet,
			prefix:      "/grafana",
			target:      "/grafana/api/public/dashboards/" + accessToken + "?q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken},
		},
		{
			name:        "public dashboard token and url login query",
			method:      http.MethodGet,
			target:      "/api/public/dashboards/" + accessToken + "?auth_token=" + queryPlaceholder + "&q=keep",
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{accessToken, queryPlaceholder},
		},
		{
			// A dashboard uid in an ordinary path is not a credential and must
			// survive while the query credential is redacted.
			name:        "dashboard uid kept when query credential is redacted",
			method:      http.MethodGet,
			target:      "/api/dashboards/uid/abc123?auth_token=" + queryPlaceholder,
			shouldTrace: ShouldTraceWithExceptions,
			secrets:     []string{queryPlaceholder},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, spanName := exportTracedRequest(t, tt.shouldTrace, tt.method, tt.prefix, tt.target)

			for _, secret := range tt.secrets {
				require.NotContains(t, spanName, secret)
				for key, value := range attrs {
					require.NotContainsf(t, value, secret, "attribute %s", key)
				}
			}

			wantURL, err := sanitizedRequestTarget(tt.target, tt.secrets)
			require.NoError(t, err)
			require.Equal(t, wantURL, attrs["http.url"])

			wantPath, err := sanitizedRoutedPath(tt.target, tt.prefix, tt.secrets)
			require.NoError(t, err)
			require.Equal(t, wantPath, attrs["url.path"])
			require.Contains(t, attrs["http.url"], redacted)
		})
	}
}

// TestRequestTracing_FileExporterOmitsCredentials configures the product's file
// trace exporter (the path used when no collector address is set) and checks
// the bytes it writes. Jaeger and OTLP use the same tracer provider and the
// same span snapshot; they do not redact attributes on the way out.
func TestRequestTracing_FileExporterOmitsCredentials(t *testing.T) {
	accessToken := uuid.NewString()
	dir := t.TempDir()
	capturePath := filepath.Join(dir, "traces.json")

	cfg, err := setting.NewCfgFromBytes([]byte(`
[tracing.opentelemetry.file]
path = ` + capturePath + `
`))
	require.NoError(t, err)
	tracingCfg, err := tracing.ParseTracingConfig(cfg)
	require.NoError(t, err)
	svc, err := tracing.ProvideService(tracingCfg)
	require.NoError(t, err)
	var shutdownOnce sync.Once
	var shutdownErr error
	shutdown := func() {
		shutdownOnce.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutdownErr = svc.GetTracerProvider().Shutdown(ctx)
		})
	}
	t.Cleanup(shutdown)

	target := "/api/public/dashboards/" + accessToken + "?auth_token=" + queryPlaceholder + "&q=keep"
	m := newTracingMux(svc, ShouldTraceWithExceptions, "", routedPath(target, ""), http.MethodGet)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	require.Equal(t, http.StatusOK, rec.Code)

	shutdown()
	require.NoError(t, shutdownErr)

	body, err := os.ReadFile(capturePath)
	require.NoError(t, err)
	captured := string(body)
	require.NotEmpty(t, captured)
	require.Contains(t, captured, "/api/public/dashboards/")
	require.NotContains(t, captured, accessToken)
	require.NotContains(t, captured, queryPlaceholder)
	require.Contains(t, captured, redacted)
}

// exportTracedRequest sends one request through RequestTracing and returns the
// attributes of the span handed to a SpanExporter.
func exportTracedRequest(t *testing.T, shouldTrace func(*http.Request) bool, method, prefix, target string) (map[string]string, string) {
	t.Helper()

	exp := tracetest.NewInMemoryExporter()
	tp := tracesdk.NewTracerProvider(tracesdk.WithSpanProcessor(tracesdk.NewSimpleSpanProcessor(exp)))
	t.Cleanup(func() {
		require.NoError(t, tp.Shutdown(context.Background()))
	})

	m := newTracingMux(tp.Tracer("test"), shouldTrace, prefix, routedPath(target, prefix), method)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	require.Equal(t, http.StatusOK, rec.Code)

	spans := exp.GetSpans()
	require.Len(t, spans, 1)
	span := spans[0]

	attrs := map[string]string{}
	for _, a := range span.Attributes {
		attrs[string(a.Key)] = a.Value.AsString()
	}
	for _, event := range span.Events {
		for _, a := range event.Attributes {
			attrs[string(a.Key)] = a.Value.AsString()
		}
	}
	return attrs, span.Name
}

func newTracingMux(tracer trace.Tracer, shouldTrace func(*http.Request) bool, prefix, path, method string) *web.Mux {
	m := web.New()
	if prefix != "" {
		m.SetURLPrefix(prefix)
	}
	m.UseMiddleware(RequestTracing(tracer, shouldTrace))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Same mutation as clients.JWT.stripSensitiveParam: the parsed query
		// loses auth_token, and the original request target is left as-is.
		params := r.URL.Query()
		if params.Has("auth_token") {
			params.Del("auth_token")
			r.URL.RawQuery = params.Encode()
		}
		w.WriteHeader(http.StatusOK)
	})
	switch method {
	case http.MethodPost:
		m.Post(path, handler)
	default:
		m.Get(path, handler)
	}
	return m
}

func routedPath(target, prefix string) string {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return strings.TrimPrefix(target, prefix)
	}
	return strings.TrimPrefix(u.Path, prefix)
}

func sanitizedRequestTarget(target string, secrets []string) (string, error) {
	replaced := target
	for _, secret := range secrets {
		replaced = strings.ReplaceAll(replaced, secret, redacted)
	}
	return util.SanitizeURI(replaced)
}

func sanitizedRoutedPath(target, prefix string, secrets []string) (string, error) {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return "", err
	}
	path := strings.TrimPrefix(u.Path, prefix)
	for _, secret := range secrets {
		path = strings.ReplaceAll(path, secret, redacted)
	}
	return path, nil
}
