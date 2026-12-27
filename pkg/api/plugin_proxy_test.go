package api

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractPluginProxyPath(t *testing.T) {
	testCases := []struct {
		originalRawPath string
		exp             string
	}{
		{
			"/api/plugin-proxy/test",
			"",
		},
		{
			"/api/plugin-proxy/test/some/thing",
			"some/thing",
		},
		{
			"/api/plugin-proxy/test2/api/services/afsd%2Fafsd/operations",
			"api/services/afsd%2Fafsd/operations",
		},
		{
			"/api/plugin-proxy/cloudflare-app/with-token/api/v4/accounts",
			"with-token/api/v4/accounts",
		},
		{
			"/api/plugin-proxy/cloudflare-app/with-token/api/v4/accounts/",
			"with-token/api/v4/accounts/",
		},
	}
	for _, tc := range testCases {
		t.Run("Given raw path, should extract expected proxy path", func(t *testing.T) {
			assert.Equal(t, tc.exp, extractProxyPath(tc.originalRawPath))
		})
	}
}

func TestNewPluginProxyTransport(t *testing.T) {
	t.Run("refuses server-initiated TLS renegotiation", func(t *testing.T) {
		for _, skipVerify := range []bool{false, true} {
			transport := newPluginProxyTransport(skipVerify)
			assert.Equal(t, tls.RenegotiateNever, transport.TLSClientConfig.Renegotiation)
		}
	})

	t.Run("verifies certificates unless configured otherwise", func(t *testing.T) {
		assert.False(t, newPluginProxyTransport(false).TLSClientConfig.InsecureSkipVerify)
		assert.True(t, newPluginProxyTransport(true).TLSClientConfig.InsecureSkipVerify)
	})

	t.Run("reaches TLS 1.2 routes", func(t *testing.T) {
		route := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		route.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
		route.StartTLS()
		t.Cleanup(route.Close)

		roots := x509.NewCertPool()
		roots.AddCert(route.Certificate())
		transport := newPluginProxyTransport(false)
		transport.TLSClientConfig.RootCAs = roots

		resp, err := (&http.Client{Transport: transport}).Get(route.URL)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, uint16(tls.VersionTLS12), resp.TLS.Version)
	})
}
