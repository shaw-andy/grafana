package features

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	authlib "github.com/grafana/authlib/authn"
	"github.com/open-feature/go-sdk/openfeature"
	"github.com/stretchr/testify/require"
)

// Ceilings the flag client cache has to enforce. Distinct evaluation contexts
// built from request data must not keep a response each, and a single stored
// body must not be larger than maxCachedFlagBodyBytes. Expired entries have to
// be gone without another request for the same key.
const (
	maxRetainedFlagResponses = 32
	maxCachedFlagBodyBytes   = 64 << 10
)

// flagEvaluations are the OpenFeature operations that share the response cache.
// The boolean and string keys are the ones the frontend server evaluates while
// rendering a page; the numeric and object operations use the same HTTP cache.
var flagEvaluations = []struct {
	kind string
	key  string
}{
	{"bool", "reportRenderBinding"},
	{"bool", "datetime.useLuxon"},
	{"bool", "grafana.ofrepRootUrl"},
	{"bool", "frontendService.reducedBootDataAPI"},
	{"string", "grafana.meticulousAIMode"},
	{"string", "grafana.frontendLegacyAPIHandling"},
	{"string", "grafana.frontendLegacyFeatureToggleHandling"},
	{"float", "floatFlag"},
	{"int", "intFlag"},
	{"object", "objectFlag"},
}

func TestFlagClientCacheCapsDistinctEvaluationContexts(t *testing.T) {
	for _, providerType := range []OpenFeatureProviderType{OFREPProviderType, FeaturesServiceProviderType} {
		t.Run(string(providerType), func(t *testing.T) {
			backend := &flagBackend{status: http.StatusOK, body: flagPayload(true)}
			client, provider := newCachingFlagClient(t, providerType, time.Hour, backend)
			installFlagProvider(t, provider)

			const distinct = maxRetainedFlagResponses + 8
			for i := 0; i < distinct; i++ {
				ctx, evalCtx := requestEvaluationContext(i)
				evaluateFlags(ctx, evalCtx)
			}

			require.GreaterOrEqual(t, backend.uniqueBodies(), distinct, "each context must reach the flag service as its own request body")
			require.Contains(t, string(backend.bodyFor("host-0.example")), `"hostname":"host-0.example"`)
			require.Contains(t, string(backend.bodyFor("ns-0")), `"namespace":"ns-0"`)

			entries, bodyBytes := retainedFlagResponses(t, client)
			require.LessOrEqual(t, entries, maxRetainedFlagResponses)
			require.LessOrEqual(t, bodyBytes, maxRetainedFlagResponses*maxCachedFlagBodyBytes)
		})
	}
}

func TestFlagClientCacheDropsEntriesAfterLifetime(t *testing.T) {
	for _, providerType := range []OpenFeatureProviderType{OFREPProviderType, FeaturesServiceProviderType} {
		t.Run(string(providerType), func(t *testing.T) {
			backend := &flagBackend{status: http.StatusOK, body: flagPayload(true)}
			ttl := 100 * time.Millisecond
			client, provider := newCachingFlagClient(t, providerType, ttl, backend)
			installFlagProvider(t, provider)

			for i := 0; i < 10; i++ {
				ctx, evalCtx := requestEvaluationContext(i)
				evaluateFlags(ctx, evalCtx)
			}
			require.NotZero(t, backend.calls(), "flag evaluations did not reach the HTTP client")

			// No further requests. A cache that only drops a key when that same key is
			// read again still retains every other context.
			require.Eventually(t, func() bool {
				entries, bodyBytes := retainedFlagResponses(t, client)
				return entries == 0 && bodyBytes == 0
			}, 3*time.Second, 20*time.Millisecond)
		})
	}
}

func TestFlagClientCacheDoesNotStoreOversizedResponses(t *testing.T) {
	for _, providerType := range []OpenFeatureProviderType{OFREPProviderType, FeaturesServiceProviderType} {
		t.Run(string(providerType), func(t *testing.T) {
			backend := &flagBackend{status: http.StatusOK, body: oversizedFlagPayload()}
			client, provider := newCachingFlagClient(t, providerType, time.Hour, backend)
			installFlagProvider(t, provider)

			ctx, evalCtx := requestEvaluationContext(0)
			evaluateFlags(ctx, evalCtx)
			first := backend.calls()
			require.NotZero(t, first)

			evaluateFlags(ctx, evalCtx)
			require.Equal(t, first*2, backend.calls(), "an oversized flag response must not be served from cache")

			_, bodyBytes := retainedFlagResponses(t, client)
			require.LessOrEqual(t, bodyBytes, maxCachedFlagBodyBytes)
		})
	}
}

func TestFlagClientCacheCapsContextsFromBaggageMiddleware(t *testing.T) {
	backend := &flagBackend{status: http.StatusOK, body: flagPayload(true)}
	client, provider := newCachingFlagClient(t, OFREPProviderType, time.Hour, backend)
	installFlagProvider(t, provider)

	handler := WithTransactionContextMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evalCtx := openfeature.TransactionContext(r.Context())
		_, _ = openfeature.NewDefaultClient().BooleanValue(r.Context(), "reportRenderBinding", false, evalCtx)
	}))

	const distinct = maxRetainedFlagResponses + 8
	for i := 0; i < distinct; i++ {
		req := baggageCtx(t, "namespace=ns-"+itoa(i)+",slug=stack-"+itoa(i))
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	require.GreaterOrEqual(t, backend.uniqueBodies(), distinct)
	entries, _ := retainedFlagResponses(t, client)
	require.LessOrEqual(t, entries, maxRetainedFlagResponses)
}

func requestEvaluationContext(i int) (context.Context, openfeature.EvaluationContext) {
	ns := "ns-" + itoa(i)
	host := "host-" + itoa(i) + ".example"
	// Same fields setRequestContext copies from the Host header and baggage.
	evalCtx := openfeature.NewEvaluationContext(ns, map[string]any{
		"namespace": ns,
		"hostname":  host,
		"org_id":    "org-" + itoa(i),
	})
	ctx := openfeature.WithTransactionContext(context.Background(), evalCtx)
	return ctx, evalCtx
}

func evaluateFlags(ctx context.Context, evalCtx openfeature.EvaluationContext) {
	client := openfeature.NewDefaultClient()
	for _, flag := range flagEvaluations {
		switch flag.kind {
		case "bool":
			_, _ = client.BooleanValue(ctx, flag.key, false, evalCtx)
		case "string":
			_, _ = client.StringValue(ctx, flag.key, "", evalCtx)
		case "float":
			_, _ = client.FloatValue(ctx, flag.key, 0, evalCtx)
		case "int":
			_, _ = client.IntValue(ctx, flag.key, 0, evalCtx)
		case "object":
			_, _ = client.ObjectValue(ctx, flag.key, nil, evalCtx)
		}
	}
}

func newCachingFlagClient(t *testing.T, providerType OpenFeatureProviderType, ttl time.Duration, backend *flagBackend) (*http.Client, openfeature.FeatureProvider) {
	t.Helper()

	srv := httptest.NewServer(backend)
	t.Cleanup(srv.Close)

	var authConfig *TokenExchangeConfig
	if providerType == FeaturesServiceProviderType {
		authConfig = &TokenExchangeConfig{
			TokenExchanger: placeholderExchanger{},
			Namespace:      "stacks-1",
			Audiences:      []string{FeaturesProviderAudience},
		}
	}

	client, err := CreateHTTPClientForProvider(providerType, authConfig, HTTPClientOptions{
		CacheTTL:           ttl,
		InsecureSkipVerify: true,
		UserAgent:          "grafana",
	})
	require.NoError(t, err)

	provider, err := NewOFREPProvider(srv.URL, client)
	require.NoError(t, err)
	return client, provider
}

func installFlagProvider(t *testing.T, provider openfeature.FeatureProvider) {
	t.Helper()
	require.NoError(t, openfeature.SetProviderAndWait(provider))
	openfeature.SetEvaluationContext(openfeature.NewTargetlessEvaluationContext(nil))
	t.Cleanup(func() {
		_ = openfeature.SetProviderAndWait(openfeature.NoopProvider{})
		openfeature.SetEvaluationContext(openfeature.NewTargetlessEvaluationContext(nil))
	})
}

func retainedFlagResponses(t *testing.T, client *http.Client) (entries int, bodyBytes int) {
	t.Helper()
	cached, ok := client.Transport.(*cachedRoundTripper)
	if !ok {
		// No response cache is installed on the client, so nothing is retained.
		return 0, 0
	}
	cached.cache.Range(func(_ uint64, entry *cachedEntry) bool {
		entries++
		if entry != nil {
			bodyBytes += len(entry.body)
		}
		return true
	})
	return entries, bodyBytes
}

func flagPayload(value bool) []byte {
	if value {
		return []byte(`{"key":"flag","value":true,"reason":"STATIC","variant":"on"}`)
	}
	return []byte(`{"key":"flag","value":false,"reason":"STATIC","variant":"off"}`)
}

func oversizedFlagPayload() []byte {
	pad := strings.Repeat("a", maxCachedFlagBodyBytes+1)
	return []byte(`{"key":"flag","value":true,"reason":"STATIC","variant":"on","metadata":{"pad":"` + pad + `"}}`)
}

type placeholderExchanger struct{}

func (placeholderExchanger) Exchange(context.Context, authlib.TokenExchangeRequest) (*authlib.TokenExchangeResponse, error) {
	return &authlib.TokenExchangeResponse{Token: "placeholder"}, nil
}

type flagBackend struct {
	mu     sync.Mutex
	status int
	body   []byte
	seen   [][]byte
}

func (b *flagBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	buf, _ := io.ReadAll(r.Body)
	b.mu.Lock()
	b.seen = append(b.seen, append([]byte(nil), buf...))
	status := b.status
	payload := append([]byte(nil), b.body...)
	b.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func (b *flagBackend) calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.seen)
}

func (b *flagBackend) uniqueBodies() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	uniq := make(map[string]struct{}, len(b.seen))
	for _, body := range b.seen {
		uniq[string(body)] = struct{}{}
	}
	return len(uniq)
}

func (b *flagBackend) bodyFor(fragment string) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, body := range b.seen {
		if strings.Contains(string(body), fragment) {
			return body
		}
	}
	return nil
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [16]byte
	n := len(buf)
	for i > 0 {
		n--
		buf[n] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[n:])
}
