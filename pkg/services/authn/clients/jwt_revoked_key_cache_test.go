package clients

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/login/social/connectors"
	authjwt "github.com/grafana/grafana/pkg/services/auth/jwt"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

const jwtLoginHeader = "X-JWT-Assertion"

// signingKey is an ephemeral key pair created inside the test. The private
// half never leaves the process and is not a stored credential.
type signingKey struct {
	id        string
	publicJWK jose.JSONWebKey
	subject   string
	rawToken  string
}

func newSigningKey(t *testing.T, id, subject string) signingKey {
	t.Helper()

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: private},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", id),
	)
	require.NoError(t, err)

	rawToken, err := josejwt.Signed(signer).Claims(josejwt.Claims{
		Subject: subject,
		Expiry:  josejwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).Serialize()
	require.NoError(t, err)

	return signingKey{
		id: id,
		publicJWK: jose.JSONWebKey{
			Key:       &private.PublicKey,
			KeyID:     id,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		},
		subject:  subject,
		rawToken: rawToken,
	}
}

// scriptedKeySet is a stand-in for the identity provider's JWKS URL.
// Each login reads whatever keys the handler currently publishes.
type scriptedKeySet struct {
	mu           sync.Mutex
	status       int
	cacheControl string
	keys         jose.JSONWebKeySet
	hits         int
}

func (h *scriptedKeySet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hits++
	if h.cacheControl != "" {
		w.Header().Set("Cache-Control", h.cacheControl)
	}
	w.WriteHeader(h.status)
	if err := json.NewEncoder(w).Encode(h.keys); err != nil {
		panic(err)
	}
}

func (h *scriptedKeySet) set(status int, cacheControl string, keys ...jose.JSONWebKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = status
	h.cacheControl = cacheControl
	h.keys = jose.JSONWebKeySet{Keys: keys}
}

func (h *scriptedKeySet) hitCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits
}

type jwtLoginHarness struct {
	client *JWT
	store  *sqlstore.SQLStore
	keys   *scriptedKeySet
	cfg    *setting.Cfg
}

func newJWTLoginHarness(t *testing.T, keys *scriptedKeySet, configure func(*setting.Cfg)) jwtLoginHarness {
	t.Helper()

	server := httptest.NewTLSServer(keys)
	t.Cleanup(server.Close)

	store := db.InitTestDB(t)
	remoteCache, err := remotecache.ProvideService(&setting.Cfg{
		RemoteCacheOptions: &setting.RemoteCacheSettings{Name: "database"},
	}, store, &usagestats.UsageStatsMock{}, fakes.NewFakeSecretsService())
	require.NoError(t, err)

	cfg := setting.NewCfg()
	// Match the shipped auth.jwt defaults that turn this path on: the feature
	// is enabled, a remote key-set URL is set, and cache_ttl stays at 60m.
	cfg.JWTAuth.Enabled = true
	cfg.JWTAuth.HeaderName = jwtLoginHeader
	cfg.JWTAuth.UsernameClaim = "sub"
	cfg.JWTAuth.ExpectClaims = "{}"
	cfg.JWTAuth.CacheTTL = 60 * time.Minute
	cfg.JWTAuth.JWKSetURL = server.URL
	cfg.JWTAuth.TlsSkipVerify = true
	cfg.JWTAuth.SkipOrgRoleSync = true
	if configure != nil {
		configure(cfg)
	}

	authService, err := authjwt.ProvideService(cfg, remoteCache)
	require.NoError(t, err)

	client := ProvideJWT(
		authService,
		connectors.ProvideOrgRoleMapper(testConfigProvider(t, cfg), &orgtest.FakeOrgService{}),
		cfg,
		tracing.InitializeTracerForTest(),
	)

	return jwtLoginHarness{client: client, store: store, keys: keys, cfg: cfg}
}

func (h jwtLoginHarness) login(t *testing.T, rawToken string, viaURL bool) (*authn.Identity, error) {
	t.Helper()

	requestURL := "http://grafana.example/api/user"
	req := httptest.NewRequest(http.MethodGet, requestURL, nil)
	if viaURL {
		req.URL.RawQuery = url.Values{"auth_token": {rawToken}}.Encode()
	} else {
		req.Header.Set(h.cfg.JWTAuth.HeaderName, "Bearer "+rawToken)
	}

	authReq := &authn.Request{HTTPRequest: req, OrgID: 1}
	require.True(t, h.client.Test(context.Background(), authReq), "JWT client did not claim this login request")
	return h.client.Authenticate(context.Background(), authReq)
}

func (h jwtLoginHarness) cacheDescription(t *testing.T) string {
	t.Helper()

	var rows []remotecache.CacheData
	err := h.store.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		return sess.Find(&rows)
	})
	require.NoError(t, err)
	if len(rows) == 0 {
		return "no cache rows"
	}
	return sprintfCache(rows)
}

func sprintfCache(rows []remotecache.CacheData) string {
	out := ""
	for i, row := range rows {
		if i > 0 {
			out += "; "
		}
		out += row.CacheKey + " expires=" + strconv.FormatInt(row.Expires, 10) + "s"
	}
	return out
}

func TestIntegrationJWTLoginRejectsSigningKeyRemovedAfterUncacheableKeySet(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testCases := []struct {
		name         string
		cacheControl string
		viaURL       bool
	}{
		{name: "max-age zero", cacheControl: "max-age=0"},
		{name: "max-age zero among other directives", cacheControl: "public, max-age=0, must-revalidate"},
		{name: "negative max-age", cacheControl: "max-age=-1"},
		{name: "max-age zero on url login", cacheControl: "max-age=0", viaURL: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			removed := newSigningKey(t, "removed-key", "removed-subject")
			kept := newSigningKey(t, "kept-key", "kept-subject")

			handler := &scriptedKeySet{}
			handler.set(http.StatusOK, tc.cacheControl, removed.publicJWK, kept.publicJWK)
			harness := newJWTLoginHarness(t, handler, func(cfg *setting.Cfg) {
				cfg.JWTAuth.URLLogin = tc.viaURL
			})

			identity, err := harness.login(t, removed.rawToken, tc.viaURL)
			require.NoError(t, err)
			require.Equal(t, removed.subject, identity.AuthID)
			require.Equal(t, login.JWTModule, identity.AuthenticatedBy)
			require.Equal(t, removed.subject, identity.Login)

			hitsAfterFetch := handler.hitCount()
			require.Equal(t, 1, hitsAfterFetch)

			// The provider rotates the compromised key out of the published set.
			handler.set(http.StatusOK, tc.cacheControl, kept.publicJWK)

			_, err = harness.login(t, removed.rawToken, tc.viaURL)
			if err == nil {
				t.Fatalf("JWT login accepted signing key %s after the provider removed it and sent Cache-Control %q; cache: %s",
					removed.id, tc.cacheControl, harness.cacheDescription(t))
			}
			require.Greater(t, handler.hitCount(), hitsAfterFetch, "login reused a key set the provider said not to store")

			identity, err = harness.login(t, kept.rawToken, tc.viaURL)
			require.NoError(t, err)
			require.Equal(t, kept.subject, identity.AuthID)
		})
	}
}

func TestIntegrationJWTLoginDoesNotReuseKeySetFromNon200Response(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	removed := newSigningKey(t, "error-body-key", "error-body-subject")
	handler := &scriptedKeySet{}
	// A failed fetch can still carry a JSON key set. That body must not be
	// reused once the URL is answering again with a different set.
	handler.set(http.StatusServiceUnavailable, "max-age=120", removed.publicJWK)
	harness := newJWTLoginHarness(t, handler, nil)

	identity, err := harness.login(t, removed.rawToken, false)
	require.NoError(t, err)
	require.Equal(t, removed.subject, identity.AuthID)

	hitsAfterFetch := handler.hitCount()
	handler.set(http.StatusOK, "max-age=60")

	_, err = harness.login(t, removed.rawToken, false)
	if err == nil {
		t.Fatalf("JWT login reused a signing key published only in an HTTP %d key-set response; cache: %s",
			http.StatusServiceUnavailable, harness.cacheDescription(t))
	}
	require.Greater(t, handler.hitCount(), hitsAfterFetch, "login reused a key set from a non-200 response")
}

func TestIntegrationJWTLoginCachesKeySetWhenMaxAgeIsPositive(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	kept := newSigningKey(t, "cached-key", "cached-subject")
	handler := &scriptedKeySet{}
	handler.set(http.StatusOK, "max-age=300", kept.publicJWK)
	harness := newJWTLoginHarness(t, handler, nil)

	_, err := harness.login(t, kept.rawToken, false)
	require.NoError(t, err)
	require.Equal(t, 1, handler.hitCount())

	// A later response would drop the key. A fresh fetch would reject the login.
	handler.set(http.StatusOK, "max-age=300")

	identity, err := harness.login(t, kept.rawToken, false)
	require.NoError(t, err)
	require.Equal(t, kept.subject, identity.AuthID)
	require.Equal(t, 1, handler.hitCount(), "a positive max-age shorter than cache_ttl must still be cached")
}
