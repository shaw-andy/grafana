package oauthtoken

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// Obvious placeholders. These are not credentials.
const (
	placeholderRefreshToken = "placeholder-refresh-token"
	placeholderAccessToken  = "placeholder-access-token"
	placeholderClientSecret = "placeholder-client-secret"
)

// oauthConfigConnector delegates token refresh the same way connectors.SocialBase.TokenSource
// does: oauth2.Config.TokenSource posts grant_type=refresh_token to Endpoint.TokenURL.
type oauthConfigConnector struct {
	conf *oauth2.Config
}

func (c oauthConfigConnector) TokenSource(ctx context.Context, token *oauth2.Token) oauth2.TokenSource {
	return c.conf.TokenSource(ctx, token)
}

func (oauthConfigConnector) UserInfo(context.Context, *http.Client, *oauth2.Token) (*social.BasicUserInfo, error) {
	return nil, nil
}

func (oauthConfigConnector) IsEmailAllowed(string) bool { return false }

func (oauthConfigConnector) IsSignupAllowed() bool { return false }

func (oauthConfigConnector) GetOAuthInfo() *social.OAuthInfo { return nil }

func (oauthConfigConnector) AuthCodeURL(string, ...oauth2.AuthCodeOption) string { return "" }

func (oauthConfigConnector) Exchange(context.Context, string, ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	return nil, nil
}

func (oauthConfigConnector) Client(context.Context, *oauth2.Token) *http.Client { return nil }

func (oauthConfigConnector) SupportBundleContent(*bytes.Buffer) error { return nil }

type recordedTokenRequest struct {
	grantType             string
	carriesSessionRefresh bool
}

type tokenEndpoint struct {
	mu       sync.Mutex
	requests []recordedTokenRequest
	server   *httptest.Server
}

func newRejectingTokenEndpoint(t *testing.T) *tokenEndpoint {
	t.Helper()
	endpoint := &tokenEndpoint{}
	endpoint.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		form, err := parseFormBody(body)
		require.NoError(t, err)
		endpoint.mu.Lock()
		endpoint.requests = append(endpoint.requests, recordedTokenRequest{
			grantType:             form["grant_type"],
			carriesSessionRefresh: form["refresh_token"] == placeholderRefreshToken,
		})
		endpoint.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, err = w.Write([]byte(`{"error":"invalid_grant"}`))
		require.NoError(t, err)
	}))
	t.Cleanup(endpoint.server.Close)
	return endpoint
}

func parseFormBody(body []byte) (map[string]string, error) {
	req, err := http.NewRequest(http.MethodPost, "http://token.test", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		return nil, err
	}
	values := make(map[string]string, len(req.PostForm))
	for key := range req.PostForm {
		values[key] = req.PostForm.Get(key)
	}
	return values, nil
}

func (e *tokenEndpoint) requestsCopy() []recordedTokenRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]recordedTokenRequest, len(e.requests))
	copy(out, e.requests)
	return out
}

func connectorFor(endpoint *tokenEndpoint, clientID string) social.SocialConnector {
	return oauthConfigConnector{conf: &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: placeholderClientSecret,
		Endpoint: oauth2.Endpoint{
			TokenURL:  endpoint.server.URL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}}
}

// mappedSocial returns the connector and refresh setting for the provider name
// the token service asks for. GitLab and Google both refresh by default.
type mappedSocial struct {
	infos      map[string]*social.OAuthInfo
	connectors map[string]social.SocialConnector
}

func (m *mappedSocial) GetOAuthProviders(context.Context) (map[string]bool, error) {
	return map[string]bool{}, nil
}

func (m *mappedSocial) GetOAuthHttpClient(context.Context, string) (*http.Client, error) {
	return http.DefaultClient, nil
}

func (m *mappedSocial) GetConnector(_ context.Context, name string) (social.SocialConnector, error) {
	connector, ok := m.connectors[name]
	if !ok {
		return nil, errMissingProvider
	}
	return connector, nil
}

func (m *mappedSocial) GetOAuthInfoProvider(_ context.Context, provider string) (*social.OAuthInfo, error) {
	info, ok := m.infos[provider]
	if !ok {
		return nil, errMissingProvider
	}
	return info, nil
}

func (m *mappedSocial) GetOAuthInfoProviders(context.Context) (map[string]*social.OAuthInfo, error) {
	return m.infos, nil
}

var errMissingProvider = errString("oauth provider not configured")

type errString string

func (e errString) Error() string { return string(e) }

// recordingAuthInfo stands in for login.AuthInfoService.GetAuthInfo when the
// query has no auth module: the store returns the newest user_auth row.
// See authinfoimpl.Store.GetAuthInfo (ORDER BY created DESC).
type recordingAuthInfo struct {
	authinfotest.FakeService
	updates []*login.UpdateAuthInfoCommand
}

func (a *recordingAuthInfo) GetAuthInfo(_ context.Context, query *login.GetAuthInfoQuery) (*login.UserAuth, error) {
	// A query with no module is the newest login row for the user. A later read of
	// that same unscoped query still returns the newest row, so a fix that checks
	// the session module and then loads this row again still refreshes the wrong provider.
	if query.AuthModule == "" && query.AuthId == "" {
		return a.ExpectedUserAuth, nil
	}
	if query.AuthModule == "" {
		return nil, errString("auth info query set a subject without a module")
	}
	return &login.UserAuth{
		UserId:     query.UserId,
		AuthModule: query.AuthModule,
		AuthId:     query.AuthId,
	}, nil
}

func (a *recordingAuthInfo) UpdateAuthInfo(_ context.Context, cmd *login.UpdateAuthInfoCommand) error {
	copied := *cmd
	a.updates = append(a.updates, &copied)
	return nil
}

type refreshHarness struct {
	session          *auth.ExternalSession
	sessions         *authtest.FakeUserAuthTokenService
	authInfo         *recordingAuthInfo
	service          *Service
	sessionProvider  *tokenEndpoint
	newestProvider   *tokenEndpoint
	updatedSessionID int64
	updatedCommand   *auth.UpdateExternalSessionCommand
}

func newRefreshHarness(t *testing.T, store db.DB, sessionModule string, sessionRefreshEnabled bool) *refreshHarness {
	t.Helper()

	sessionProvider := newRejectingTokenEndpoint(t)
	newestProvider := newRejectingTokenEndpoint(t)

	session := &auth.ExternalSession{
		ID:           41,
		UserID:       1,
		UserAuthID:   7,
		AuthModule:   sessionModule,
		AccessToken:  placeholderAccessToken,
		RefreshToken: placeholderRefreshToken,
		ExpiresAt:    time.Now().Add(-time.Hour),
	}

	sessions := authtest.NewFakeUserAuthTokenService()
	sessions.FindExternalSessionsProvider = func(context.Context, *auth.ListExternalSessionQuery) ([]*auth.ExternalSession, error) {
		// Orphan cleanup has already removed the newer provider's external session.
		// The store lists the rows that remain by id descending, so this is the only row.
		return []*auth.ExternalSession{session}, nil
	}
	sessions.GetExternalSessionProvider = func(_ context.Context, externalSessionID int64) (*auth.ExternalSession, error) {
		if externalSessionID != session.ID {
			return nil, auth.ErrExternalSessionNotFound
		}
		return session, nil
	}

	harness := &refreshHarness{
		session:         session,
		sessions:        sessions,
		sessionProvider: sessionProvider,
		newestProvider:  newestProvider,
		authInfo: &recordingAuthInfo{
			FakeService: authinfotest.FakeService{
				ExpectedUserAuth: &login.UserAuth{
					Id:         12,
					UserId:     1,
					AuthModule: login.GoogleAuthModule,
					AuthId:     "newest-login-subject",
					Created:    time.Now(),
				},
			},
		},
	}
	sessions.UpdateExternalSessionProvider = func(_ context.Context, externalSessionID int64, cmd *auth.UpdateExternalSessionCommand) error {
		harness.updatedSessionID = externalSessionID
		harness.updatedCommand = cmd
		return nil
	}

	socialService := &mappedSocial{
		infos: map[string]*social.OAuthInfo{
			"gitlab": {UseRefreshToken: sessionRefreshEnabled},
			"google": {UseRefreshToken: true},
		},
		connectors: map[string]social.SocialConnector{
			login.GitLabAuthModule: connectorFor(sessionProvider, "placeholder-client-id-gitlab"),
			login.GoogleAuthModule: connectorFor(newestProvider, "placeholder-client-id-google"),
		},
	}

	harness.service = ProvideService(
		socialService,
		harness.authInfo,
		mustConfigProvider(t, setting.NewCfg()),
		prometheus.NewRegistry(),
		serverlock.ProvideService(legacysql.NewDatabaseProvider(store), tracing.InitializeTracerForTest()),
		tracing.InitializeTracerForTest(),
		sessions,
		featuremgmt.WithFeatures(),
	)
	return harness
}

func assertRefreshStayedWithSessionProvider(t *testing.T, harness *refreshHarness) {
	t.Helper()

	sessionRequests := harness.sessionProvider.requestsCopy()
	newestRequests := harness.newestProvider.requestsCopy()
	require.Emptyf(t, newestRequests, "newest login provider token endpoint received %d requests", len(newestRequests))
	require.NotEmpty(t, sessionRequests, "external session provider token endpoint was not called")
	for _, request := range sessionRequests {
		require.Equal(t, "refresh_token", request.grantType)
		require.True(t, request.carriesSessionRefresh, "posted refresh token was not the external session refresh token")
	}

	require.Len(t, harness.authInfo.updates, 1)
	require.Equal(t, harness.session.AuthModule, harness.authInfo.updates[0].AuthModule)
	require.NotEqual(t, login.GoogleAuthModule, harness.authInfo.updates[0].AuthModule)
	require.Equal(t, harness.session.ID, harness.updatedSessionID)
	require.NotNil(t, harness.updatedCommand)
	require.NotNil(t, harness.updatedCommand.Token)
	require.Empty(t, harness.updatedCommand.Token.AccessToken)
	require.Empty(t, harness.updatedCommand.Token.RefreshToken)
}

func assertNoProviderWasCalled(t *testing.T, harness *refreshHarness) {
	t.Helper()
	require.Empty(t, harness.sessionProvider.requestsCopy())
	require.Empty(t, harness.newestProvider.requestsCopy())
	require.Empty(t, harness.authInfo.updates)
	require.Nil(t, harness.updatedCommand)
}

// TestGetCurrentOAuthToken_RefreshesExternalSessionWithItsOwnProvider fails while
// GetCurrentOAuthToken refreshes the loaded external session with the newest
// user_auth module instead of the module stored on that session.
func TestGetCurrentOAuthToken_RefreshesExternalSessionWithItsOwnProvider(t *testing.T) {
	store := db.InitTestDB(t) //nolint:staticcheck // server lock needs a database session

	t.Run("render auth refreshes the remaining external session with its own provider", func(t *testing.T) {
		harness := newRefreshHarness(t, store, login.GitLabAuthModule, true)
		renderUser := &authn.Identity{
			ID:              "1",
			Type:            claims.TypeUser,
			AuthenticatedBy: login.RenderModule,
		}

		token := harness.service.GetCurrentOAuthToken(context.Background(), renderUser, nil)

		require.Nil(t, token)
		assertRefreshStayedWithSessionProvider(t, harness)
	})

	t.Run("session bound to the older provider refreshes that session with its own provider", func(t *testing.T) {
		harness := newRefreshHarness(t, store, login.GitLabAuthModule, true)
		signedInUser := &authn.Identity{
			ID:              "1",
			Type:            claims.TypeUser,
			AuthenticatedBy: login.GitLabAuthModule,
			AuthID:          "gitlab-subject",
		}
		sessionToken := &auth.UserToken{Id: 10, UserId: 1, ExternalSessionId: harness.session.ID}

		token := harness.service.GetCurrentOAuthToken(context.Background(), signedInUser, sessionToken)

		require.Nil(t, token)
		assertRefreshStayedWithSessionProvider(t, harness)
	})

	t.Run("missing external session auth module does not call the newest provider", func(t *testing.T) {
		harness := newRefreshHarness(t, store, "", true)
		renderUser := &authn.Identity{
			ID:              "1",
			Type:            claims.TypeUser,
			AuthenticatedBy: login.RenderModule,
		}

		_ = harness.service.GetCurrentOAuthToken(context.Background(), renderUser, nil)

		assertNoProviderWasCalled(t, harness)
	})

	t.Run("non oauth external session does not call the newest provider", func(t *testing.T) {
		harness := newRefreshHarness(t, store, login.LDAPAuthModule, true)
		renderUser := &authn.Identity{
			ID:              "1",
			Type:            claims.TypeUser,
			AuthenticatedBy: login.RenderModule,
		}

		_ = harness.service.GetCurrentOAuthToken(context.Background(), renderUser, nil)

		assertNoProviderWasCalled(t, harness)
	})

	t.Run("disabled refresh on the session provider does not call the newest provider", func(t *testing.T) {
		harness := newRefreshHarness(t, store, login.GitLabAuthModule, false)
		renderUser := &authn.Identity{
			ID:              "1",
			Type:            claims.TypeUser,
			AuthenticatedBy: login.RenderModule,
		}

		_ = harness.service.GetCurrentOAuthToken(context.Background(), renderUser, nil)

		assertNoProviderWasCalled(t, harness)
	})
}
