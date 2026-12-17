package manager

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/encryption"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
)

// TestSecretsServiceShortCiphertextRejectedBeforeKeyDerivation sends payloads
// that are not envelope-encrypted (they do not start with the key id marker)
// through SecretsService.Decrypt. That is the path used for a legacy secret.
func TestSecretsServiceShortCiphertextRejectedBeforeKeyDerivation(t *testing.T) {
	nonceSize, tagSize := gcmNonceAndTag(t)
	svc := SetupTestService(t, fakes.NewFakeSecretsStore())
	cost := keyDerivationCost(t)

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
				_, err := svc.Decrypt(context.Background(), tc.payload)
				return err
			})
			require.Nilf(t, panicked, "short ciphertext panicked: %v", panicked)
			require.Error(t, err)
			t.Logf("decrypt=%s keyDerivation=%s", elapsed, cost)
			require.Less(t, elapsed, cost/2, "short ciphertext must be rejected before key derivation")
		})
	}
}

// withAlgorithm frames a payload the same way the encryption service selects an
// algorithm: a leading marker, the algorithm name, and the ciphertext body.
// The marker is not the envelope key id marker, so decryption stays on the
// legacy secret path.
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
