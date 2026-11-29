package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strconv"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/setting"
)

// These tests are the specification for JWT login expiry. They fail while a
// signed token with a missing, null, or non-finite exp claim is accepted.

const (
	expirySubject = "subject-ada"
	expiryEmail   = "ada@example.com"
	expiryLogin   = "ada"
)

func TestVerifyRequiresFiniteExpiry(t *testing.T) {
	svc, priv := newExpiryAuthService(t)
	ctx := t.Context()

	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-2 * time.Hour).Unix()

	tests := []struct {
		name    string
		payload string
		wantErr bool
	}{
		{
			name:    "missing exp",
			payload: expiryPayload(""),
			wantErr: true,
		},
		{
			name:    "null exp",
			payload: expiryPayload("null"),
			wantErr: true,
		},
		{
			name:    "positive infinity exp",
			payload: expiryPayload("1e309"),
			wantErr: true,
		},
		{
			name:    "negative infinity exp",
			payload: expiryPayload("-1e309"),
			wantErr: true,
		},
		{
			name:    "exp string",
			payload: expiryPayload(`"never"`),
			wantErr: true,
		},
		{
			name:    "expired exp",
			payload: expiryPayload(strconv.FormatInt(past, 10)),
			wantErr: true,
		},
		{
			name:    "future exp",
			payload: expiryPayload(strconv.FormatInt(future, 10)),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := signCompact(t, priv, tt.payload)
			claims, err := svc.Verify(ctx, token)
			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, claims)
				// A second presentation of the same token must still be refused.
				claims, err = svc.Verify(ctx, token)
				require.Error(t, err)
				require.Nil(t, claims)
				return
			}
			require.NoError(t, err)
			require.Equal(t, expirySubject, claims["sub"])
			require.Equal(t, expiryEmail, claims["email"])
			require.Equal(t, expiryLogin, claims["preferred_username"])
		})
	}
}

func newExpiryAuthService(t *testing.T) (*AuthService, *ecdsa.PrivateKey) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	file, err := os.CreateTemp(t.TempDir(), "jwt-public-key-*.pem")
	require.NoError(t, err)
	_, err = file.Write(pemBytes)
	require.NoError(t, err)
	require.NoError(t, file.Close())

	cfg := setting.NewCfg()
	cfg.JWTAuth.Enabled = true
	cfg.JWTAuth.ExpectClaims = "{}"
	cfg.JWTAuth.KeyFile = file.Name()

	svc, err := ProvideService(cfg, remotecache.NewFakeStore(t))
	require.NoError(t, err)
	return svc, priv
}

func signCompact(t *testing.T, priv *ecdsa.PrivateKey, payload string) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, (&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	jws, err := signer.Sign([]byte(payload))
	require.NoError(t, err)
	compact, err := jws.CompactSerialize()
	require.NoError(t, err)
	return compact
}

func expiryPayload(exp string) string {
	payload := `{"sub":"` + expirySubject + `","email":"` + expiryEmail + `","preferred_username":"` + expiryLogin + `"`
	if exp != "" {
		payload += `,"exp":` + exp
	}
	return payload + `}`
}
