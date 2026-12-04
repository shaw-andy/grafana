package frontend

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana/pkg/infra/features"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// Same ceilings as pkg/infra/features/cache_retention_test.go. The flag client
// must not keep one successful response per request-controlled context, and a
// stored body must stay within maxCachedFlagBodyBytes.
const (
	maxRetainedFlagResponses = 32
	maxCachedFlagBodyBytes   = 64 << 10
)

func TestUnauthenticatedPageLoadsDoNotRetainFlagResponses(t *testing.T) {
	oldRate := runtime.MemProfileRate
	runtime.MemProfileRate = 1
	t.Cleanup(func() { runtime.MemProfileRate = oldRate })

	t.Run("distinct host and baggage", func(t *testing.T) {
		backend := newFlagBackend(oversizedFlagPayload())
		client := installRemoteFlagClient(t, time.Hour, backend)
		mux := newFrontendMux(t)

		const hosts = maxRetainedFlagResponses + 8
		for i := 0; i < hosts; i++ {
			rec := servePage(mux, i)
			require.Equal(t, http.StatusOK, rec.Code)
			require.Contains(t, rec.Body.String(), "reactRoot")
		}

		require.GreaterOrEqual(t, backend.calls(), hosts, "page loads did not evaluate flags")
		require.GreaterOrEqual(t, backend.uniqueBodies(), hosts)
		require.Contains(t, string(backend.bodyFor("host-0.example")), `"hostname":"host-0.example"`)
		require.Contains(t, string(backend.bodyFor("ns-0")), `"namespace":"ns-0"`)
		require.Contains(t, string(backend.bodyFor("org-0")), `"org_id":"org-0"`)

		require.LessOrEqual(t, retainedFlagResponseBytes(t), int64(maxRetainedFlagResponses*maxCachedFlagBodyBytes))
		runtime.KeepAlive(client)
	})

	t.Run("entries expire without another request", func(t *testing.T) {
		backend := newFlagBackend(oversizedFlagPayload())
		client := installRemoteFlagClient(t, 100*time.Millisecond, backend)
		mux := newFrontendMux(t)

		for i := 0; i < 8; i++ {
			rec := servePage(mux, i)
			require.Equal(t, http.StatusOK, rec.Code)
		}
		require.NotZero(t, backend.calls())

		require.Eventually(t, func() bool {
			return retainedFlagResponseBytes(t) <= 256<<10
		}, 3*time.Second, 50*time.Millisecond)
		runtime.KeepAlive(client)
	})

	t.Run("oversized flag body is not kept", func(t *testing.T) {
		backend := newFlagBackend(oversizedFlagPayload())
		client := installRemoteFlagClient(t, time.Hour, backend)
		mux := newFrontendMux(t)

		first := servePage(mux, 0)
		require.Equal(t, http.StatusOK, first.Code)
		callsAfterFirst := backend.calls()
		require.NotZero(t, callsAfterFirst)

		second := servePage(mux, 0)
		require.Equal(t, http.StatusOK, second.Code)
		require.Equal(t, callsAfterFirst*2, backend.calls(), "an oversized flag response must not be served from cache")
		require.LessOrEqual(t, retainedFlagResponseBytes(t), int64(maxCachedFlagBodyBytes))
		runtime.KeepAlive(client)
	})
}

func newFrontendMux(t *testing.T) *web.Mux {
	t.Helper()
	publicDir := setupTestWebAssets(t)
	raw := ini.Empty()
	_, err := raw.Section("frontend_service").NewKey("baggage_eval_context_keys", "org_id")
	require.NoError(t, err)

	cfg := &setting.Cfg{
		Raw:            raw,
		HTTPPort:       "3000",
		StaticRootPath: publicDir,
	}
	service := createTestService(t, cfg)
	mux := web.New()
	service.addMiddlewares(mux)
	service.registerRoutes(mux)
	return mux
}

func servePage(mux *web.Mux, i int) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "host-" + strconv.Itoa(i) + ".example"
	req.Header.Set("baggage", "namespace=ns-"+strconv.Itoa(i)+",org_id=org-"+strconv.Itoa(i))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func installRemoteFlagClient(t *testing.T, ttl time.Duration, backend http.Handler) *http.Client {
	t.Helper()
	srv := httptest.NewServer(backend)
	t.Cleanup(srv.Close)

	client, err := features.CreateHTTPClientForProvider(features.OFREPProviderType, nil, features.HTTPClientOptions{
		CacheTTL:           ttl,
		InsecureSkipVerify: true,
		UserAgent:          "grafana",
	})
	require.NoError(t, err)
	provider, err := features.NewOFREPProvider(srv.URL, client)
	require.NoError(t, err)
	require.NoError(t, openfeature.SetProviderAndWait(provider))
	openfeature.SetEvaluationContext(openfeature.NewTargetlessEvaluationContext(nil))
	t.Cleanup(func() {
		_ = openfeature.SetProviderAndWait(openfeature.NoopProvider{})
		openfeature.SetEvaluationContext(openfeature.NewTargetlessEvaluationContext(nil))
	})
	return client
}

func oversizedFlagPayload() []byte {
	pad := strings.Repeat("a", maxCachedFlagBodyBytes+1)
	// value false matches the default the page uses when the flag service is off,
	// so rendering continues through every flag evaluation on the index request.
	return []byte(`{"key":"flag","value":false,"reason":"STATIC","variant":"off","metadata":{"pad":"` + pad + `"}}`)
}

type recordingFlagBackend struct {
	mu   sync.Mutex
	body []byte
	seen [][]byte
}

func newFlagBackend(body []byte) *recordingFlagBackend {
	return &recordingFlagBackend{body: body}
}

func (b *recordingFlagBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	buf, _ := io.ReadAll(r.Body)
	b.mu.Lock()
	b.seen = append(b.seen, append([]byte(nil), buf...))
	payload := append([]byte(nil), b.body...)
	b.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (b *recordingFlagBackend) calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.seen)
}

func (b *recordingFlagBackend) uniqueBodies() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	uniq := make(map[string]struct{}, len(b.seen))
	for _, body := range b.seen {
		uniq[string(body)] = struct{}{}
	}
	return len(uniq)
}

func (b *recordingFlagBackend) bodyFor(fragment string) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, body := range b.seen {
		if strings.Contains(string(body), fragment) {
			return body
		}
	}
	return nil
}

func retainedFlagResponseBytes(t *testing.T) int64 {
	t.Helper()
	runtime.GC()
	runtime.GC()
	var buf bytes.Buffer
	require.NoError(t, pprof.Lookup("heap").WriteTo(&buf, 1))
	return inuseBytesForCachedRoundTripper(buf.String())
}

var heapSampleStart = regexp.MustCompile(`^(\d+): (\d+) \[`)

func inuseBytesForCachedRoundTripper(profile string) int64 {
	var total int64
	var sampleBytes int64
	var matched bool
	flush := func() {
		if matched {
			total += sampleBytes
		}
		sampleBytes = 0
		matched = false
	}
	for _, line := range strings.Split(profile, "\n") {
		if m := heapSampleStart.FindStringSubmatch(line); m != nil {
			flush()
			n, err := strconv.ParseInt(m[2], 10, 64)
			if err == nil {
				sampleBytes = n
			}
			continue
		}
		if strings.Contains(line, "(*cachedRoundTripper).RoundTrip") {
			matched = true
		}
	}
	flush()
	return total
}

func TestInuseBytesForCachedRoundTripper(t *testing.T) {
	profile := strings.Join([]string{
		"heap profile: 1: 128 [2: 256] @ heap/1",
		"1: 128 [1: 128] @ 0x1",
		"#	0x1 github.com/grafana/grafana/pkg/infra/features.(*cachedRoundTripper).RoundTrip+0x10 /cache.go:66",
		"0: 0 [5: 500] @ 0x2",
		"#	0x2 github.com/grafana/grafana/pkg/infra/features.(*cachedRoundTripper).RoundTrip+0x20 /cache.go:46",
		"2: 64 [2: 64] @ 0x3",
		"#	0x3 net/http.Server+0x1 /http.go:1",
		"",
	}, "\n")
	require.Equal(t, int64(128), inuseBytesForCachedRoundTripper(profile))
}
