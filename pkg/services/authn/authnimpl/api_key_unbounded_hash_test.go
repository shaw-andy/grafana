package authnimpl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/components/apikeygen"
	"github.com/grafana/grafana/pkg/components/satokengen"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/apikey"
	"github.com/grafana/grafana/pkg/services/apikey/apikeytest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// missAPIKeyService resolves no stored key. A legacy name match returns a row
// whose stored hash is a placeholder, so verification of attacker-chosen
// material cannot succeed.
type missAPIKeyService struct {
	apikeytest.Service
	knownLegacyName string
}

func (s *missAPIKeyService) GetAPIKeyByHash(context.Context, string) (*apikey.APIKey, error) {
	return nil, apikey.ErrInvalid
}

func (s *missAPIKeyService) GetApiKeyByName(_ context.Context, query *apikey.GetByNameQuery) (*apikey.APIKey, error) {
	if query != nil && query.KeyName == s.knownLegacyName && query.OrgID == 1 {
		return &apikey.APIKey{ID: 1, OrgID: query.OrgID, Name: query.KeyName, Key: "stored-hash-placeholder"}, nil
	}
	return nil, apikey.ErrInvalid
}

func TestAPIKeyLoginDoesNotStretchUnissuedTokens(t *testing.T) {
	serviceAccountLength := issuedServiceAccountSecretLength(t)
	legacyLength := issuedLegacyMaterialLength(t)

	keys := &missAPIKeyService{knownLegacyName: "existing-key"}
	client := clients.ProvideAPIKey(keys, tracing.InitializeTracerForTest())
	svc := newAPIKeyAuthService(t, client)

	t.Run("service account token of generated length", func(t *testing.T) {
		secret := strings.Repeat("x", serviceAccountLength)
		assertBearerRejectIsCheap(t, svc, forgedServiceAccountToken(secret), serviceAccountTokenWithBadChecksum(secret))
	})

	t.Run("service account token longer than generated secret", func(t *testing.T) {
		secret := strings.Repeat("x", serviceAccountLength*64)
		assertBearerRejectIsCheap(t, svc, forgedServiceAccountToken(secret), serviceAccountTokenWithBadChecksum(secret))
	})

	t.Run("service account material in basic auth", func(t *testing.T) {
		secret := strings.Repeat("x", serviceAccountLength*64)
		forged := forgedServiceAccountToken(secret)
		baseline := serviceAccountTokenWithBadChecksum(secret)
		assertRejectIsCheap(t, "basic auth", func() error {
			_, err := svc.Authenticate(context.Background(), basicRequest(forged))
			return err
		}, func() error {
			_, err := svc.Authenticate(context.Background(), basicRequest(baseline))
			return err
		})
	})

	t.Run("legacy key of generated length when the name exists", func(t *testing.T) {
		material := strings.Repeat("y", legacyLength)
		assertBearerRejectIsCheap(t, svc,
			legacyAPIToken(t, keys.knownLegacyName, material),
			legacyAPIToken(t, "missing-key", material),
		)
	})

	t.Run("legacy key longer than generated material when the name exists", func(t *testing.T) {
		material := strings.Repeat("y", legacyLength*64)
		assertBearerRejectIsCheap(t, svc,
			legacyAPIToken(t, keys.knownLegacyName, material),
			legacyAPIToken(t, "missing-key", material),
		)
	})
}

func TestContextHandlerUnauthenticatedRequestDoesNotStretchAPIKey(t *testing.T) {
	serviceAccountLength := issuedServiceAccountSecretLength(t)
	secret := strings.Repeat("x", serviceAccountLength*64)
	forged := forgedServiceAccountToken(secret)
	baseline := serviceAccountTokenWithBadChecksum(secret)

	keys := &missAPIKeyService{}
	client := clients.ProvideAPIKey(keys, tracing.InitializeTracerForTest())
	svc := newAPIKeyAuthService(t, client)
	handler := contexthandler.ProvideService(setting.NewCfg(), svc, featuremgmt.WithFeatures())

	server := webtest.NewServer(t, routing.NewRouteRegister())
	server.Mux.Use(handler.Middleware)
	server.Mux.Get("/login", func(c *contextmodel.ReqContext) {
		require.False(t, c.IsSignedIn)
		require.Error(t, c.LookupTokenErr)
		c.Resp.WriteHeader(http.StatusUnauthorized)
	})

	assertRejectIsCheap(t, "GET /login", func() error {
		return sendLogin(t, server, forged)
	}, func() error {
		return sendLogin(t, server, baseline)
	})
}

func newAPIKeyAuthService(t *testing.T, client authn.Client) *Service {
	t.Helper()
	svc := &Service{
		log:                    log.NewNopLogger(),
		cfg:                    setting.NewCfg(),
		clients:                make(map[string]authn.Client),
		clientQueue:            newQueue[authn.ContextAwareClient](),
		idenityResolverClients: make(map[string]authn.IdentityResolverClient),
		tracer:                 tracing.InitializeTracerForTest(),
		metrics:                newMetrics(nil),
		postAuthHooks:          newQueue[authn.PostAuthHookFn](),
		postLoginHooks:         newQueue[authn.PostLoginHookFn](),
		preLogoutHooks:         newQueue[authn.PreLogoutHookFn](),
	}
	// Same client registration.go installs for every HTTP authenticator.
	svc.RegisterClient(client)
	return svc
}

func assertBearerRejectIsCheap(t *testing.T, svc *Service, forgedToken, baselineToken string) {
	t.Helper()
	assertRejectIsCheap(t, "bearer", func() error {
		identity, err := svc.Authenticate(context.Background(), bearerRequest(forgedToken))
		require.Nil(t, identity)
		return err
	}, func() error {
		identity, err := svc.Authenticate(context.Background(), bearerRequest(baselineToken))
		require.Nil(t, identity)
		return err
	})
}

// assertRejectIsCheap fails when rejecting an unissued token costs a
// password stretch more than rejecting one discarded while decoding.
// Stretching here is PBKDF2-HMAC-SHA256, which dominates a checksum or a
// missing-key lookup by milliseconds. A fast digest of high-entropy token
// material stays in the same band as the structural reject.
func assertRejectIsCheap(t *testing.T, label string, forged, structural func() error) {
	t.Helper()

	require.Error(t, forged())
	require.Error(t, structural())

	forgedCost := cheapest(forged)
	structuralCost := cheapest(structural)
	extra := forgedCost - structuralCost
	if forgedCost > structuralCost*10 && extra > 500*time.Microsecond {
		t.Fatalf("%s: rejecting an unissued API token cost %s after a structural reject of the same request cost %s; the authenticator spent password-stretching time on caller-supplied material that is not a stored credential", label, forgedCost, structuralCost)
	}
}

func cheapest(fn func() error) time.Duration {
	var best time.Duration
	for i := 0; i < 5; i++ {
		start := time.Now()
		_ = fn()
		elapsed := time.Since(start)
		if i == 0 || elapsed < best {
			best = elapsed
		}
	}
	return best
}

func bearerRequest(token string) *authn.Request {
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return &authn.Request{HTTPRequest: req}
}

func basicRequest(token string) *authn.Request {
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.SetBasicAuth("api_key", token)
	return &authn.Request{HTTPRequest: req}
}

func forgedServiceAccountToken(secret string) string {
	key := satokengen.PrefixedKey{ServiceID: "sa", Secret: secret}
	key.Checksum = key.CalculateChecksum()
	return key.String()
}

func serviceAccountTokenWithBadChecksum(secret string) string {
	token := forgedServiceAccountToken(secret)
	last := token[len(token)-1]
	replacement := byte('0')
	if last == '0' {
		replacement = '1'
	}
	return token[:len(token)-1] + string(replacement)
}

func legacyAPIToken(t *testing.T, name, material string) string {
	t.Helper()
	raw, err := json.Marshal(apikeygen.ApiKeyJson{Key: material, Name: name, OrgId: 1})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(raw)
}

func issuedServiceAccountSecretLength(t *testing.T) int {
	t.Helper()
	issued, err := satokengen.New("sa")
	require.NoError(t, err)
	decoded, err := satokengen.Decode(issued.ClientSecret)
	require.NoError(t, err)
	require.NotEmpty(t, decoded.Secret)
	return len(decoded.Secret)
}

func issuedLegacyMaterialLength(t *testing.T) int {
	t.Helper()
	issued, err := apikeygen.New(1, "length-probe")
	require.NoError(t, err)
	decoded, err := apikeygen.Decode(issued.ClientSecret)
	require.NoError(t, err)
	require.NotEmpty(t, decoded.Key)
	return len(decoded.Key)
}

func sendLogin(t *testing.T, server *webtest.Server, token string) error {
	t.Helper()
	req := server.NewGetRequest("/login")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := server.Send(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	if res.StatusCode == http.StatusOK {
		return errSignedIn
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /login status = %d, want a rejected login", res.StatusCode)
	}
	return errRejectedLogin
}

var errSignedIn = errorString("request was authenticated")
var errRejectedLogin = errorString("login rejected")

type errorString string

func (e errorString) Error() string { return string(e) }
