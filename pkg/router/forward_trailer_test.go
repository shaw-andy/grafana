package router

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestHTTP2ForwardBackendForwardsManyTrailersWithinLinearBudget covers the
// router forward proxy, which constructs httputil.ReverseProxy directly
// (Rewrite + Transport) rather than through proxyutil.NewReverseProxy.
// aggregateBackend and singleTenantFallback.forward use that same shape and
// the same ServeHTTP trailer path; this test is the spec for all three.
//
// See proxyutil.TestHTTP2ReverseProxyForwardsManyTrailersWithinLinearBudget
// for why the frontend is HTTP/2 and why the budget is 2s at 100k names.
func TestHTTP2ForwardBackendForwardsManyTrailersWithinLinearBudget(t *testing.T) {
	const (
		trailerCount = 100_000
		budget       = 2 * time.Second
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Trailer", forwardTrailerNames(n))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("x"))
	}))
	t.Cleanup(upstream.Close)

	backend, err := NewForwardBackend(
		metav1.APIGroup{Name: "example.grafana.app"},
		forwardSpec(upstream.URL),
		"1",
		&http.Transport{},
	)
	require.NoError(t, err)
	handler, err := backend.Load(context.Background())
	require.NoError(t, err)

	front := httptest.NewUnstartedServer(handler)
	front.EnableHTTP2 = true
	front.StartTLS()
	t.Cleanup(front.Close)

	client := front.Client()
	client.Timeout = 30 * time.Second

	start := time.Now()
	resp, err := client.Get(front.URL + "/?n=" + strconv.Itoa(trailerCount))
	elapsed := time.Since(start)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.Equal(t, "HTTP/2.0", resp.Proto)
	require.Len(t, resp.Trailer, trailerCount)
	require.Less(t, elapsed, budget, "forwarding %d trailers took %s", trailerCount, elapsed)
}

func forwardTrailerNames(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n * 12)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "X-T-%06d", i)
	}
	return b.String()
}
