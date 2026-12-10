package proxyutil

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
)

// TestHTTP2ReverseProxyForwardsManyTrailersWithinLinearBudget is the spec for
// CVE-2026-97047 / GO-2026-7052. It fails on Go 1.26.6 and passes once the
// stdlib forwards a large trailer set in linear time.
//
// Grafana builds with golang:1.26.6 (Dockerfile) and serves httputil.ReverseProxy
// from NewReverseProxy. With server.protocol h2 or socket_h2, that proxy's
// ResponseWriter is the HTTP/2 server, whose trailer dedup scans the declared
// list once per name. A backend Trailer announcement of N distinct names therefore
// costs O(N^2) CPU on the Grafana process. protocol=http and protocol=https do
// not negotiate HTTP/2 (https clears TLSNextProto), so this test forces the h2
// listener the vulnerable configuration uses.
//
// 100k names is about 1.2MB, under the client's default 10MB response-header cap,
// and was measured at ~11s through ReverseProxy on HTTP/2 versus ~84ms on HTTP/1
// for the same announcement. A fixed stdlib stays well under the budget while
// still delivering every trailer.
func TestHTTP2ReverseProxyForwardsManyTrailersWithinLinearBudget(t *testing.T) {
	const (
		trailerCount = 100_000
		budget       = 2 * time.Second
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("Trailer", repeatedTrailerNames(n))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("x"))
	}))
	t.Cleanup(upstream.Close)

	target, err := url.Parse(upstream.URL)
	require.NoError(t, err)

	proxy := NewReverseProxy(log.New("test"), func(req *http.Request) {
		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host
		req.Host = target.Host
	})

	front := httptest.NewUnstartedServer(proxy)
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

func repeatedTrailerNames(n int) string {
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
