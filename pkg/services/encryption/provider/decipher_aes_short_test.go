package provider

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/encryption"
)

// TestShortCiphertextRejectedBeforeKeyDerivation locks the security property that
// a ciphertext shorter than the salt, IV or nonce, and authentication tag is
// rejected without panicking and without running password-based key derivation.
// Key derivation is what makes a repeated public request expensive.
func TestShortCiphertextRejectedBeforeKeyDerivation(t *testing.T) {
	nonceSize, tagSize := gcmNonceAndTag(t)
	secret := "placeholder-secret"
	cost := keyDerivationCost(t, secret)

	cases := []struct {
		name      string
		algorithm string
		payload   []byte
	}{
		{
			name:      "cfb salt only",
			algorithm: encryption.AesCfb,
			payload:   bytesOf(encryption.SaltLength),
		},
		{
			name:      "cfb one block",
			algorithm: encryption.AesCfb,
			payload:   bytesOf(aes.BlockSize),
		},
		{
			name:      "cfb salt plus block minus one",
			algorithm: encryption.AesCfb,
			payload:   bytesOf(encryption.SaltLength + aes.BlockSize - 1),
		},
		{
			name:      "gcm shorter than salt plus nonce",
			algorithm: encryption.AesGcm,
			payload:   bytesOf(encryption.SaltLength + nonceSize - 1),
		},
		{
			name:      "gcm missing authentication tag",
			algorithm: encryption.AesGcm,
			payload:   bytesOf(encryption.SaltLength + nonceSize + tagSize - 1),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decipher := aesDecipher{algorithm: tc.algorithm}
			elapsed, panicked, err := timed(func() error {
				_, err := decipher.Decrypt(context.Background(), tc.payload, secret)
				return err
			})
			require.Nilf(t, panicked, "short ciphertext panicked: %v", panicked)
			require.Error(t, err)
			t.Logf("decrypt=%s keyDerivation=%s", elapsed, cost)
			// One derivation is the cost the request must not pay. Half of that
			// measured cost leaves room for scheduler noise while still failing
			// when derivation runs before the length check.
			require.Less(t, elapsed, cost/2, "short ciphertext must be rejected before key derivation")
		})
	}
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
