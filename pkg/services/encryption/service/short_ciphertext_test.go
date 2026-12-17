package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/encryption"
	"github.com/grafana/grafana/pkg/services/encryption/provider"
	"github.com/grafana/grafana/pkg/setting"
)

// TestServiceShortCiphertextRejectedBeforeKeyDerivation covers legacy AES-CFB
// (payloads that do not start with the algorithm marker) and AES-GCM payloads
// selected by that marker. Both must fail before key derivation.
func TestServiceShortCiphertextRejectedBeforeKeyDerivation(t *testing.T) {
	nonceSize, tagSize := gcmNonceAndTag(t)
	secret := "placeholder-secret"
	svc := newEncryptionService(t)
	cost := keyDerivationCost(t, secret)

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

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			elapsed, panicked, err := timed(func() error {
				_, err := svc.Decrypt(context.Background(), tc.payload, secret)
				return err
			})
			require.Nilf(t, panicked, "short ciphertext panicked: %v", panicked)
			require.Error(t, err)
			t.Logf("decrypt=%s keyDerivation=%s", elapsed, cost)
			require.Less(t, elapsed, cost/2, "short ciphertext must be rejected before key derivation")
		})
	}
}

func newEncryptionService(t *testing.T) *Service {
	t.Helper()
	svc, err := ProvideEncryptionService(
		tracing.InitializeTracerForTest(),
		provider.Provider{},
		&usagestats.UsageStatsMock{},
		setting.NewCfg(),
	)
	require.NoError(t, err)
	return svc
}

func withAlgorithm(algorithm string, body []byte) []byte {
	encoded := base64.RawStdEncoding.EncodeToString([]byte(algorithm))
	payload := make([]byte, 0, len(encoded)+2+len(body))
	payload = append(payload, encryptionAlgorithmDelimiter)
	payload = append(payload, encoded...)
	payload = append(payload, encryptionAlgorithmDelimiter)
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

func keyDerivationCost(t *testing.T, secret string) time.Duration {
	t.Helper()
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

func timed(fn func() error) (time.Duration, any, error) {
	var (
		elapsed  time.Duration
		panicked any
		err      error
	)
	func() {
		start := time.Now()
		defer func() {
			elapsed = time.Since(start)
			panicked = recover()
		}()
		err = fn()
	}()
	return elapsed, panicked, err
}
