package authnimpl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/auth/jwt"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

// These tests drive the HTTP JWT client through authn.Service, including the
// user lookup that binds the token's email and username to an existing user.
// They fail while a signed token with no usable exp claim is signed in.

const (
	jwtExpiryHeader = "X-JWT-Assertion"
	jwtSubject      = "subject-ada"
	jwtEmail        = "ada@example.com"
	jwtLogin        = "ada"
	jwtUserID       = int64(42)
)

func TestJWTLoginRequiresFiniteExpiry(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-2 * time.Hour).Unix()

	tests := []struct {
		name    string
		payload string
		via     string
		wantErr bool
	}{
		{name: "missing exp in header", payload: jwtExpiryPayload(""), via: "header", wantErr: true},
		{name: "missing exp in bearer header", payload: jwtExpiryPayload(""), via: "bearer", wantErr: true},
		{name: "missing exp in auth_token query", payload: jwtExpiryPayload(""), via: "query", wantErr: true},
		{name: "null exp in header", payload: jwtExpiryPayload("null"), via: "header", wantErr: true},
		{name: "null exp in auth_token query", payload: jwtExpiryPayload("null"), via: "query", wantErr: true},
		{name: "positive infinity exp", payload: jwtExpiryPayload("1e309"), via: "header", wantErr: true},
		{name: "negative infinity exp", payload: jwtExpiryPayload("-1e309"), via: "header", wantErr: true},
		{name: "non-numeric exp", payload: jwtExpiryPayload(`"never"`), via: "header", wantErr: true},
		{name: "expired exp", payload: jwtExpiryPayload(strconv.FormatInt(past, 10)), via: "header", wantErr: true},
		{name: "future exp in header", payload: jwtExpiryPayload(strconv.FormatInt(future, 10)), via: "header", wantErr: false},
		{name: "future exp in bearer header", payload: jwtExpiryPayload(strconv.FormatInt(future, 10)), via: "bearer", wantErr: false},
		{name: "future exp in auth_token query", payload: jwtExpiryPayload(strconv.FormatInt(future, 10)), via: "query", wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newJWTLoginEnv(t, tt.via == "query")
			token := signJWTCompact(t, env.priv, tt.payload)

			id, err := env.authenticate(t, token, tt.via)
			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, id)
				require.Zero(t, env.emailLookups)
				require.Zero(t, env.authWrites)
				// The same token must still be refused on a later request, and
				// must not bind a user before that refusal.
				id, err = env.authenticate(t, token, tt.via)
				require.Error(t, err)
				require.Nil(t, id)
				require.Zero(t, env.emailLookups)
				require.Zero(t, env.authWrites)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, id)
			internalID, idErr := id.GetInternalID()
			require.NoError(t, idErr)
			require.Equal(t, jwtUserID, internalID)
			require.Equal(t, jwtEmail, id.Email)
			require.Equal(t, jwtLogin, id.Login)
			require.Equal(t, jwtSubject, id.AuthID)
			require.Equal(t, login.JWTModule, id.AuthenticatedBy)
			require.Equal(t, 1, env.emailLookups)
			require.Equal(t, jwtEmail, env.lookedUpEmail)
			require.Equal(t, 1, env.authWrites)
		})
	}
}

type jwtLoginEnv struct {
	svc           *Service
	priv          *ecdsa.PrivateKey
	emailLookups  int
	lookedUpEmail string
	authWrites    int
}

func newJWTLoginEnv(t *testing.T, urlLogin bool) *jwtLoginEnv {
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
	cfg.JWTAuth.HeaderName = jwtExpiryHeader
	cfg.JWTAuth.EmailClaim = "email"
	cfg.JWTAuth.UsernameClaim = "preferred_username"
	cfg.JWTAuth.URLLogin = urlLogin
	cfg.JWTAuth.SkipOrgRoleSync = true
	cfg.JWTAuth.AutoSignUp = false

	// Key-file verification does not use the cache. A nil cache keeps this test
	// off the SQL test database, which this package does not start.
	verifier, err := jwt.ProvideService(cfg, nil)
	require.NoError(t, err)

	env := &jwtLoginEnv{priv: priv}
	existing := &user.User{
		ID:    jwtUserID,
		UID:   "user-ada",
		Login: jwtLogin,
		Email: jwtEmail,
		Name:  "Ada",
		OrgID: 1,
	}
	users := &usertest.FakeUserService{
		GetByEmailFn: func(_ context.Context, query *user.GetUserByEmailQuery) (*user.User, error) {
			env.emailLookups++
			env.lookedUpEmail = query.Email
			if query.Email == existing.Email {
				return existing, nil
			}
			return nil, user.ErrUserNotFound
		},
		GetByLoginFn: func(_ context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
			if query.LoginOrEmail == existing.Login || query.LoginOrEmail == existing.Email {
				return existing, nil
			}
			return nil, user.ErrUserNotFound
		},
		GetSignedInUserFn: func(_ context.Context, query *user.GetSignedInUserQuery) (*user.SignedInUser, error) {
			if query.UserID != existing.ID {
				return nil, user.ErrUserNotFound
			}
			return &user.SignedInUser{
				UserID:  existing.ID,
				UserUID: existing.UID,
				Login:   existing.Login,
				Email:   existing.Email,
				Name:    existing.Name,
				OrgID:   existing.OrgID,
				OrgRole: identity.RoleViewer,
			}, nil
		},
	}
	authInfo := &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound}
	authInfo.SetAuthInfoFn = func(_ context.Context, cmd *login.SetAuthInfoCommand) error {
		env.authWrites++
		if cmd.UserId != existing.ID || cmd.AuthId != jwtSubject || cmd.AuthModule != login.JWTModule {
			return user.ErrUserNotFound
		}
		return nil
	}

	tracer := tracing.InitializeTracerForTest()
	userSync := sync.ProvideUserSync(
		users,
		authinfoimpl.ProvideOSSUserProtectionService(),
		authInfo,
		&quotatest.FakeQuotaService{},
		tracer,
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)

	svc := setupTests(t, func(svc *Service) {
		svc.cfg = cfg
		svc.RegisterClient(clients.ProvideJWT(verifier, nil, cfg, tracer))
		svc.RegisterPostAuthHook(userSync.SyncUserHook, 10)
		svc.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)
	})
	env.svc = svc
	return env
}

func (e *jwtLoginEnv) authenticate(t *testing.T, token, via string) (*authn.Identity, error) {
	t.Helper()

	rawURL := "http://grafana.example/api/user"
	if via == "query" {
		rawURL += "?" + url.Values{"auth_token": {token}}.Encode()
	}
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	switch via {
	case "header":
		req.Header.Set(jwtExpiryHeader, token)
	case "bearer":
		req.Header.Set(jwtExpiryHeader, "Bearer "+token)
	case "query":
	default:
		t.Fatalf("unknown token location %q", via)
	}

	return e.svc.Authenticate(t.Context(), &authn.Request{HTTPRequest: req})
}

func signJWTCompact(t *testing.T, priv *ecdsa.PrivateKey, payload string) string {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, (&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	jws, err := signer.Sign([]byte(payload))
	require.NoError(t, err)
	compact, err := jws.CompactSerialize()
	require.NoError(t, err)
	return compact
}

func jwtExpiryPayload(exp string) string {
	payload := `{"sub":"` + jwtSubject + `","email":"` + jwtEmail + `","preferred_username":"` + jwtLogin + `"`
	if exp != "" {
		payload += `,"exp":` + exp
	}
	return payload + `}`
}
