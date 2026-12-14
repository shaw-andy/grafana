package ofrep

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOFREPProxyDoesNotForwardPageCredentials(t *testing.T) {
	queries := []struct {
		name   string
		query  string
		secret string
	}{
		{
			name:   "auth_token",
			query:  "orgId=1&auth_token=placeholder-login-token&from=now-6h",
			secret: "placeholder-login-token",
		},
		{
			name:   "x-amz-signature",
			query:  "orgId=1&X-Amz-Signature=placeholder-amz-signature",
			secret: "placeholder-amz-signature",
		},
		{
			name:   "x-goog-signature",
			query:  "orgId=1&X-Goog-Signature=placeholder-goog-signature",
			secret: "placeholder-goog-signature",
		},
		{
			name:   "azure sig",
			query:  "orgId=1&sig=placeholder-azure-sig&sv=2024-01-01",
			secret: "placeholder-azure-sig",
		},
	}

	for _, tc := range queries {
		t.Run("flag/"+tc.name, func(t *testing.T) {
			assertOFREPProxyHidesCredential(t, tc.secret, tc.query, true)
		})
		t.Run("bulk/"+tc.name, func(t *testing.T) {
			assertOFREPProxyHidesCredential(t, tc.secret, tc.query, false)
		})
	}
}

func assertOFREPProxyHidesCredential(t *testing.T, secret, query string, singleFlag bool) {
	t.Helper()

	var upstreamReq *http.Request
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamReq = r.Clone(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"flags":[]}`)
	}))
	t.Cleanup(upstream.Close)

	b := newTestBuilder(t, upstream.URL)
	req := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/myflag", strings.NewReader(`{}`))
	req.Header.Set("Referer", "https://grafana.example/d/abc/overview?"+query)
	req.RemoteAddr = "203.0.113.8:4242"

	if singleFlag {
		b.proxyFlagReq(req.Context(), "myflag", true, "stacks-1", httptest.NewRecorder(), req)
	} else {
		b.proxyAllFlagReq(req.Context(), true, "stacks-1", httptest.NewRecorder(), req)
	}

	require.NotNil(t, upstreamReq, "feature flag upstream must still receive the proxied request")
	exposed, err := ofrepRequestCarriesSecret(upstreamReq, secret)
	require.NoError(t, err)
	require.False(t, exposed, "feature flag upstream received the page URL credential")
}

func ofrepRequestCarriesSecret(r *http.Request, secret string) (bool, error) {
	if strings.Contains(r.URL.String(), secret) || strings.Contains(r.RequestURI, secret) || strings.Contains(r.Host, secret) {
		return true, nil
	}
	for name, values := range r.Header {
		if strings.Contains(name, secret) {
			return true, nil
		}
		for _, value := range values {
			if strings.Contains(value, secret) {
				return true, nil
			}
		}
	}
	dump, err := httputil.DumpRequest(r, true)
	if err != nil {
		return false, err
	}
	return strings.Contains(string(dump), secret), nil
}
