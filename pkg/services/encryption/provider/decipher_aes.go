package provider

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"

	"github.com/grafana/grafana/pkg/services/encryption"
)

const (
	gcmStandardNonceSize = 12
	gcmTagSize           = 16
)

var errPayloadTooShort = errors.New("payload too short")

type aesDecipher struct {
	algorithm string
}

func (d aesDecipher) Decrypt(_ context.Context, payload []byte, secret string) ([]byte, error) {
	if len(payload) < encryption.SaltLength {
		return nil, errors.New("unable to compute salt")
	}

	// Key derivation is deliberately expensive, so payloads that cannot hold
	// a valid ciphertext must be rejected before it runs.
	if len(payload) < d.minPayloadLength() {
		return nil, errPayloadTooShort
	}

	salt := payload[:encryption.SaltLength]
	key, err := encryption.KeyToBytes(secret, string(salt))
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	switch d.algorithm {
	case encryption.AesGcm:
		return decryptGCM(block, payload)
	default:
		return decryptCFB(block, payload)
	}
}

func (d aesDecipher) minPayloadLength() int {
	switch d.algorithm {
	case encryption.AesGcm:
		return encryption.SaltLength + gcmStandardNonceSize + gcmTagSize
	default:
		return encryption.SaltLength + aes.BlockSize
	}
}

func decryptGCM(block cipher.Block, payload []byte) ([]byte, error) {
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceEnd := encryption.SaltLength + gcm.NonceSize()
	if len(payload) < nonceEnd+gcm.Overhead() {
		return nil, errPayloadTooShort
	}

	nonce := payload[encryption.SaltLength:nonceEnd]
	ciphertext := payload[nonceEnd:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func decryptCFB(block cipher.Block, payload []byte) ([]byte, error) {
	// The IV needs to be unique, but not secure. Therefore, it's common to
	// include it at the beginning of the ciphertext.
	if len(payload) < encryption.SaltLength+aes.BlockSize {
		return nil, errPayloadTooShort
	}

	iv := payload[encryption.SaltLength : encryption.SaltLength+aes.BlockSize]
	payload = payload[encryption.SaltLength+aes.BlockSize:]
	payloadDst := make([]byte, len(payload))

	//nolint:staticcheck
	stream := cipher.NewCFBDecrypter(block, iv)

	// XORKeyStream can work in-place if the two arguments are the same.
	stream.XORKeyStream(payloadDst, payload)
	return payloadDst, nil
}
