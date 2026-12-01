package sql

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

type ContinueToken struct {
	StartOffset     int64  `json:"o"`
	ResourceVersion int64  `json:"v"`
	SortAscending   bool   `json:"s"`
	KeysOnly        bool   `json:"ko,omitempty"`
	ClusterWide     bool   `json:"cw,omitempty"`
	Namespace       string `json:"ns,omitempty"`
	// Signature is an HMAC over the other fields and the list key. Without it a
	// client could pick the row offset the history query has to skip.
	Signature []byte `json:"h,omitempty"`
}

func (c ContinueToken) String() string {
	b, _ := json.Marshal(c)
	return base64.StdEncoding.EncodeToString(b)
}

func GetContinueToken(token string) (*ContinueToken, error) {
	continueVal, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("error decoding continue token")
	}

	t := &ContinueToken{}
	err = json.Unmarshal(continueVal, t)
	if err != nil {
		return nil, err
	}

	return t, nil
}

const continueTokenKeyLabel = "grafana unified storage sql continue token"

// continueTokenSigner signs the list continue tokens issued by the SQL backend.
// Every replica serving the same store must use the same key, or a page issued
// by one replica is refused by the next.
type continueTokenSigner struct {
	key []byte
}

// newContinueTokenSigner derives the signing key from secret. An empty secret
// gets a random key, so tokens are only valid for this process.
func newContinueTokenSigner(secret string) (*continueTokenSigner, error) {
	if secret == "" {
		key := make([]byte, sha256.Size)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate continue token key: %w", err)
		}
		return &continueTokenSigner{key: key}, nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(continueTokenKeyLabel))
	return &continueTokenSigner{key: mac.Sum(nil)}, nil
}

func (s *continueTokenSigner) mac(token ContinueToken, key *resourcepb.ResourceKey) []byte {
	token.Signature = nil
	payload, _ := json.Marshal(token)
	mac := hmac.New(sha256.New, s.key)
	mac.Write(payload)
	for _, part := range []string{key.GetNamespace(), key.GetGroup(), key.GetResource(), key.GetName()} {
		mac.Write([]byte{0})
		mac.Write([]byte(part))
	}
	return mac.Sum(nil)
}

func (s *continueTokenSigner) sign(token ContinueToken, key *resourcepb.ResourceKey) string {
	token.Signature = s.mac(token, key)
	return token.String()
}

func (s *continueTokenSigner) verify(token *ContinueToken, key *resourcepb.ResourceKey) bool {
	return len(token.Signature) > 0 && hmac.Equal(token.Signature, s.mac(*token, key))
}
