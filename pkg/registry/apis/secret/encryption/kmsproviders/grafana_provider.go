package kmsproviders

import (
	"context"
	"errors"

	"github.com/grafana/grafana/pkg/registry/apis/secret/encryption"
	"github.com/grafana/grafana/pkg/registry/apis/secret/encryption/cipher"
)

type secretKeyProvider struct {
	sk string
	// legacyKeys can only decrypt data keys written before sk existed; they are never used to encrypt.
	legacyKeys []string
	encryption cipher.Cipher
}

func newSecretKeyProvider(sk string, legacyKeys []string, encryption cipher.Cipher) encryption.Provider {
	return secretKeyProvider{
		sk:         sk,
		legacyKeys: legacyKeys,
		encryption: encryption,
	}
}

func (p secretKeyProvider) Encrypt(ctx context.Context, blob []byte) ([]byte, error) {
	return p.encryption.Encrypt(ctx, blob, p.sk)
}

func (p secretKeyProvider) Decrypt(ctx context.Context, blob []byte) ([]byte, error) {
	decrypted, err := p.encryption.Decrypt(ctx, blob, p.sk)
	if err == nil {
		return decrypted, nil
	}
	if legacy, _, legacyErr := p.decryptWithLegacyKey(ctx, blob); legacyErr == nil {
		return legacy, nil
	}
	return nil, err
}

// HasLegacyKeys reports whether this provider may hold data keys that need to be re-encrypted with its current key.
func (p secretKeyProvider) HasLegacyKeys() bool {
	return len(p.legacyKeys) > 0
}

// Rewrap returns blob re-encrypted with the current key when it can only be decrypted with a legacy key.
// It returns false when blob already uses the current key.
func (p secretKeyProvider) Rewrap(ctx context.Context, blob []byte) ([]byte, bool, error) {
	if _, err := p.encryption.Decrypt(ctx, blob, p.sk); err == nil {
		return nil, false, nil
	}
	decrypted, ok, err := p.decryptWithLegacyKey(ctx, blob)
	if !ok {
		return nil, false, err
	}
	rewrapped, err := p.encryption.Encrypt(ctx, decrypted, p.sk)
	if err != nil {
		return nil, false, err
	}
	return rewrapped, true, nil
}

func (p secretKeyProvider) decryptWithLegacyKey(ctx context.Context, blob []byte) ([]byte, bool, error) {
	for _, key := range p.legacyKeys {
		if key == "" || key == p.sk {
			continue
		}
		if decrypted, err := p.encryption.Decrypt(ctx, blob, key); err == nil {
			return decrypted, true, nil
		}
	}
	return nil, false, errors.New("no legacy key could decrypt the data key")
}
