package api

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/encryption"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// TestLoginViewShortCiphertextCookieDoesNotPanic sends an unauthenticated
// GET /login with a login_error cookie whose hex value is a short legacy
// ciphertext, and the same request with a short AES-GCM payload. The login
// page must stay up: no panic, no server error, and no key derivation.
func TestLoginViewShortCiphertextCookieDoesNotPanic(t *testing.T) {
	fakeSetIndexViewData(t)
	fakeViewIndex(t)

	nonceSize, tagSize := gcmNonceAndTag(t)
	cases := []struct {
		name    string
		payload []byte
	}{
		{
			name:    "legacy cfb one block",
			payload: bytesOf(aes.BlockSize),
		},
		{
			name:    "legacy cfb salt plus block minus one",
			payload: bytesOf(encryption.SaltLength + aes.BlockSize - 1),
		},
		{
			name:    "gcm shorter than salt plus nonce",
			payload: withAlgorithm(encryption.AesGcm, bytesOf(encryption.SaltLength+nonceSize-1)),
		},
		{
			name:    "gcm missing authentication tag",
			payload: withAlgorithm(encryption.AesGcm, bytesOf(encryption.SaltLength+nonceSize+tagSize-1)),
		},
	}

	cfg := setting.NewCfg()
	cfg.ErrTemplateName = "error"
	cfg.LoginCookieName = loginCookieName
	secretsService := secretsManager.SetupTestService(t, fakes.NewFakeSecretsStore())
	promRegister, htmlHandlerRequestsDuration := setupHTMLHandlerMetrics()

	var hs *HTTPServer
	server := SetupAPITestServer(t, func(srv *HTTPServer) {
		hs = srv
		srv.Cfg = cfg
		srv.License = &licensing.OSSLicensingService{}
		srv.SecretsService = secretsService
		srv.SocialService = &mockSocialService{}
		srv.authnService = &authntest.FakeService{}
		srv.Features = featuremgmt.WithFeatures()
		srv.log = log.NewNopLogger()
		srv.promRegister = promRegister
		srv.htmlHandlerRequestsDuration = htmlHandlerRequestsDuration
	})
	server.Mux.UseMiddleware(middleware.Recovery(cfg, &licensing.OSSLicensingService{}))

	cost := keyDerivationCost(t)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			req.AddCookie(&http.Cookie{Name: loginErrorCookieName, Value: hex.EncodeToString(tc.payload)})
			reqCtx := &contextmodel.ReqContext{Context: &web.Context{Req: req}}

			var (
				elapsed  time.Duration
				panicked any
				ok       bool
			)
			func() {
				start := time.Now()
				defer func() {
					elapsed = time.Since(start)
					panicked = recover()
				}()
				_, ok = hs.tryGetEncryptedCookie(reqCtx, loginErrorCookieName)
			}()
			require.Nilf(t, panicked, "login_error cookie panicked: %v", panicked)
			require.False(t, ok, "short login_error cookie must not decrypt")
			t.Logf("cookie decrypt=%s keyDerivation=%s", elapsed, cost)
			require.Less(t, elapsed, cost/2, "login_error cookie must be rejected before key derivation")

			httpReq := server.NewGetRequest("/login")
			httpReq.AddCookie(&http.Cookie{Name: loginErrorCookieName, Value: hex.EncodeToString(tc.payload)})
			res, err := server.Send(httpReq)
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Equalf(t, http.StatusOK, res.StatusCode, "GET /login body: %s", body)
		})
	}
}

func withAlgorithm(algorithm string, body []byte) []byte {
	encoded := base64.RawStdEncoding.EncodeToString([]byte(algorithm))
	payload := make([]byte, 0, len(encoded)+2+len(body))
	payload = append(payload, '*')
	payload = append(payload, encoded...)
	payload = append(payload, '*')
	payload = append(payload, body...)
	return payload
}

func gcmNonceAndTag(t *testing.T) (int, int) {
	t.Helper()
	block, err := aes.NewCipher(make([]byte, 32))
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	return aead.NonceSize(), aead.Overhead()
}

func bytesOf(n int) []byte {
	payload := make([]byte, n)
	for i := range payload {
		payload[i] = 0x01
	}
	return payload
}

func keyDerivationCost(t *testing.T) time.Duration {
	t.Helper()
	const secret = "placeholder-secret"
	_, err := encryption.KeyToBytes(secret, "01234567")
	require.NoError(t, err)

	var cost time.Duration
	for i := 0; i < 3; i++ {
		start := time.Now()
		_, err = encryption.KeyToBytes(secret, "01234567")
		require.NoError(t, err)
		elapsed := time.Since(start)
		if i == 0 || elapsed < cost {
			cost = elapsed
		}
	}
	require.Positive(t, cost)
	return cost
}
