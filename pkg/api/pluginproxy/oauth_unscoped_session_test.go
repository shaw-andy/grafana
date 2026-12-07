package pluginproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/handlertest"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/serverlock"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/login/social/socialtest"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authimpl"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/clientmiddleware"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/team/teamtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

const (
	placeholderPassword         = "placeholder-password"
	placeholderSalt             = "placeholdersalt"
	placeholderVictimAccess     = "placeholder-victim-access-token"
	placeholderVictimRefresh    = "placeholder-victim-refresh-token"
	placeholderVictimID         = "placeholder-victim-id-token"
	placeholderRefreshedAccess  = "placeholder-refreshed-access-token"
	placeholderRefreshedRefresh = "placeholder-refreshed-refresh-token"
)

// TestIntegrationUnscopedExternalSessionDoesNotLeakOAuthTokens follows a password
// login that stores no external session id, then the session, refresh, plugin,
// and datasource-proxy paths that load OAuth tokens for that request.
func TestIntegrationUnscopedExternalSessionDoesNotLeakOAuthTokens(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ctx := context.Background()
	fix := newOAuthSessionFixture(t)

	victimSession := &auth.ExternalSession{
		UserID:       fix.victimID,
		AuthModule:   login.GithubAuthModule,
		AccessToken:  placeholderVictimAccess,
		RefreshToken: placeholderVictimRefresh,
		IDToken:      placeholderVictimID,
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	_, err := fix.tokens.CreateToken(ctx, &auth.CreateTokenCommand{
		User:            &user.User{ID: fix.victimID},
		ExternalSession: victimSession,
	})
	require.NoError(t, err)
	require.NotZero(t, victimSession.ID)

	passwordIdentity := fix.passwordIdentity(t)
	require.Equal(t, login.PasswordAuthModule, passwordIdentity.AuthenticatedBy)
	require.Nil(t, passwordIdentity.OAuthToken)

	loggedIn := fix.login(t, passwordIdentity)
	require.NotNil(t, loggedIn.SessionToken)
	require.Zero(t, loggedIn.SessionToken.ExternalSessionId)

	sessionIdentity := fix.authenticateSession(t, loggedIn.SessionToken.UnhashedToken)
	require.Equal(t, login.GithubAuthModule, sessionIdentity.GetAuthenticatedBy())
	require.Zero(t, sessionIdentity.SessionToken.ExternalSessionId)
	attackerID, err := sessionIdentity.GetInternalID()
	require.NoError(t, err)
	require.NotEqual(t, fix.victimID, attackerID)

	signedIn := sessionIdentity.SignedInUser()

	t.Run("current oauth token is not another user's session", func(t *testing.T) {
		token := fix.oauth.GetCurrentOAuthToken(ctx, signedIn, sessionIdentity.SessionToken)
		requireNoVictimToken(t, token)
	})

	t.Run("oauth pass-through middleware does not forward another user's tokens", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/ds/query", nil)
		cdt := handlertest.NewHandlerMiddlewareTest(t,
			withSignedInSession(req, signedIn, sessionIdentity.SessionToken),
			handlertest.WithMiddlewares(clientmiddleware.NewOAuthTokenMiddleware(fix.oauth)),
		)
		jsonData, err := json.Marshal(map[string]any{"oauthPassThru": true})
		require.NoError(t, err)
		pluginCtx := backend.PluginContext{
			DataSourceInstanceSettings: &backend.DataSourceInstanceSettings{JSONData: jsonData},
		}

		_, err = cdt.MiddlewareHandler.QueryData(req.Context(), &backend.QueryDataRequest{
			PluginContext: pluginCtx,
			Headers:       map[string]string{},
		})
		require.NoError(t, err)
		requireNoForwardedVictim(t, cdt.QueryDataReq.Headers[backend.OAuthIdentityTokenHeaderName], cdt.QueryDataReq.Headers[backend.OAuthIdentityIDTokenHeaderName])

		err = cdt.MiddlewareHandler.QueryChunkedData(req.Context(), &backend.QueryChunkedDataRequest{
			PluginContext: pluginCtx,
			Headers:       map[string]string{},
		}, nopChunkedWriter{})
		require.NoError(t, err)
		requireNoForwardedVictim(t, cdt.QueryChunkedDataReq.Headers[backend.OAuthIdentityTokenHeaderName], cdt.QueryChunkedDataReq.Headers[backend.OAuthIdentityIDTokenHeaderName])

		err = cdt.MiddlewareHandler.CallResource(req.Context(), &backend.CallResourceRequest{
			PluginContext: pluginCtx,
			Headers:       map[string][]string{},
		}, backend.CallResourceResponseSenderFunc(func(*backend.CallResourceResponse) error { return nil }))
		require.NoError(t, err)
		require.NotContains(t, joined(cdt.CallResourceReq.Headers[backend.OAuthIdentityTokenHeaderName]), placeholderVictimAccess)
		require.NotContains(t, joined(cdt.CallResourceReq.Headers[backend.OAuthIdentityIDTokenHeaderName]), placeholderVictimID)

		_, err = cdt.MiddlewareHandler.CheckHealth(req.Context(), &backend.CheckHealthRequest{
			PluginContext: pluginCtx,
			Headers:       map[string]string{},
		})
		require.NoError(t, err)
		requireNoForwardedVictim(t, cdt.CheckHealthReq.Headers[backend.OAuthIdentityTokenHeaderName], cdt.CheckHealthReq.Headers[backend.OAuthIdentityIDTokenHeaderName])
	})

	t.Run("datasource proxy does not forward another user's tokens", func(t *testing.T) {
		ds := &datasources.DataSource{
			Type: "custom-datasource",
			URL:  "http://datasource.example/",
			JsonData: simplejson.NewFromAny(map[string]any{
				"oauthPassThru": true,
			}),
		}
		httpReq := httptest.NewRequest(http.MethodGet, "http://grafana.example/api/datasources/proxy/1/query", nil)
		reqCtx := &contextmodel.ReqContext{
			Context:      &web.Context{Req: httpReq},
			SignedInUser: signedIn,
			UserToken:    sessionIdentity.SessionToken,
		}
		proxy, err := setupDSProxyTest(t, reqCtx, ds, nil, "query", func(proxy *DataSourceProxy) {
			proxy.oAuthTokenService = fix.oauth
			proxy.requester = signedIn
			proxy.ctx.UserToken = sessionIdentity.SessionToken
		})
		require.NoError(t, err)

		out := httptest.NewRequest(http.MethodGet, "http://grafana.example/query", nil)
		proxy.director(out)

		require.NotContains(t, out.Header.Get("Authorization"), placeholderVictimAccess)
		require.NotContains(t, out.Header.Get("X-ID-Token"), placeholderVictimID)
	})

	t.Run("a session that points at another user's external session is not used", func(t *testing.T) {
		other := *sessionIdentity.SessionToken
		other.ExternalSessionId = victimSession.ID

		token := fix.oauth.GetCurrentOAuthToken(ctx, signedIn, &other)
		requireNoVictimToken(t, token)

		refreshed, err := fix.oauth.TryTokenRefresh(ctx, sessionIdentity, &oauthtoken.TokenRefreshMetadata{
			ExternalSessionID: victimSession.ID,
			AuthModule:        login.GithubAuthModule,
			AuthID:            "placeholder-auth-id",
		})
		require.NoError(t, err)
		requireNoVictimToken(t, refreshed)
		require.NotContains(t, fix.provider.refreshTokens, placeholderVictimRefresh)
	})

	t.Run("expired refresh does not present another user's refresh token", func(t *testing.T) {
		expired := newOAuthSessionFixture(t)
		victim := &auth.ExternalSession{
			UserID:       expired.victimID,
			AuthModule:   login.GithubAuthModule,
			AccessToken:  placeholderVictimAccess,
			RefreshToken: placeholderVictimRefresh,
			ExpiresAt:    time.Now().Add(-time.Hour),
		}
		_, err := expired.tokens.CreateToken(ctx, &auth.CreateTokenCommand{
			User:            &user.User{ID: expired.victimID},
			ExternalSession: victim,
		})
		require.NoError(t, err)

		identity := expired.authenticateSession(t, expired.login(t, expired.passwordIdentity(t)).SessionToken.UnhashedToken)
		require.Zero(t, identity.SessionToken.ExternalSessionId)
		require.Equal(t, login.GithubAuthModule, identity.GetAuthenticatedBy())

		expired.social.ExpectedAuthInfoProvider.UseRefreshToken = true
		hook := sync.ProvideOAuthTokenSync(expired.oauth, expired.tokens, expired.social, tracing.InitializeTracerForTest(), featuremgmt.WithFeatures())
		require.NoError(t, hook.SyncOauthTokenHook(ctx, identity, &authn.Request{HTTPRequest: httptest.NewRequest(http.MethodGet, "/", nil)}))

		token := expired.oauth.GetCurrentOAuthToken(ctx, identity.SignedInUser(), identity.SessionToken)
		requireNoVictimToken(t, token)
		if token != nil {
			require.NotEqual(t, placeholderRefreshedAccess, token.AccessToken)
		}
		require.NotContains(t, expired.provider.refreshTokens, placeholderVictimRefresh)

		stored, err := expired.tokens.GetExternalSession(ctx, victim.ID)
		require.NoError(t, err)
		require.Equal(t, placeholderVictimRefresh, stored.RefreshToken)
		require.Equal(t, placeholderVictimAccess, stored.AccessToken)
	})
}

type oauthSessionFixture struct {
	sql      db.DB
	cfg      *setting.Cfg
	tokens   *authimpl.UserAuthTokenService
	oauth    *oauthtoken.Service
	social   *socialtest.FakeSocialService
	provider *recordingOAuthProvider
	users    user.Service
	victimID int64
	attacker *user.User
}

func newOAuthSessionFixture(t *testing.T) *oauthSessionFixture {
	t.Helper()
	ctx := context.Background()

	sqlStore := db.InitTestDB(t)
	cfg := setting.NewCfg()
	cfg.LoginCookieName = "grafana_session"
	cfg.LoginMaxLifetime = 720 * time.Hour
	cfg.LoginMaxInactiveLifetime = 168 * time.Hour
	cfg.TokenRotationIntervalMinutes = 10
	cfg.SecretKey = "placeholder-secret-key"

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	sqlProvider := legacysql.NewDatabaseProvider(sqlStore)
	tracer := tracing.InitializeTracerForTest()
	secretsSvc := fakes.NewFakeSecretsService()
	quotaSvc := quotatest.New(false, nil)

	tokenSvc, err := authimpl.ProvideUserAuthTokenService(ctx, sqlProvider, serverlock.ProvideService(sqlProvider, tracer), quotaSvc, secretsSvc, cfgProvider, tracer, featuremgmt.WithFeatures())
	require.NoError(t, err)

	userSvc, err := userimpl.NewLegacyService(sqlProvider, orgtest.NewOrgServiceFake(), cfg, teamtest.NewFakeService(), localcache.ProvideService(), tracer, quotaSvc, supportbundlestest.NewFakeBundleService())
	require.NoError(t, err)

	authInfoStore, err := authinfoimpl.ProvideStore(ctx, sqlProvider, secretsSvc)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authInfoStore, remotecache.NewFakeCacheStorage(), secretsSvc)

	provider := newRecordingOAuthProvider(t)
	socialSvc := &socialtest.FakeSocialService{
		ExpectedAuthInfoProvider: &social.OAuthInfo{UseRefreshToken: false},
		ExpectedConnector:        provider,
		ExpectedHttpClient:       http.DefaultClient,
	}
	oauthSvc := oauthtoken.ProvideService(socialSvc, authInfo, cfgProvider, prometheus.NewRegistry(), serverlock.ProvideService(sqlProvider, tracer), tracer, tokenSvc, featuremgmt.WithFeatures())

	fix := &oauthSessionFixture{
		sql:      sqlStore,
		cfg:      cfg,
		tokens:   tokenSvc,
		oauth:    oauthSvc,
		social:   socialSvc,
		provider: provider,
		users:    userSvc,
	}
	fix.victimID = fix.insertUser(t, "victim", "victim@example.com", "victim-uid")
	attackerID := fix.insertUser(t, "attacker", "attacker@example.com", "attacker-uid")
	attacker, err := userSvc.GetByID(ctx, &user.GetUserByIDQuery{ID: attackerID})
	require.NoError(t, err)
	fix.attacker = attacker
	require.NoError(t, authInfo.SetAuthInfo(ctx, &login.SetAuthInfoCommand{
		UserId:     attacker.ID,
		UserUID:    attacker.UID,
		AuthModule: login.GithubAuthModule,
		AuthId:     "placeholder-auth-id",
	}))
	return fix
}

func (f *oauthSessionFixture) insertUser(t *testing.T, loginName, email, uid string) int64 {
	t.Helper()
	hashed, err := util.EncodePassword(placeholderPassword, placeholderSalt)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	usr := &user.User{
		UID:        uid,
		Version:    1,
		Login:      loginName,
		Email:      email,
		Name:       loginName,
		Password:   user.Password(hashed),
		Salt:       placeholderSalt,
		Rands:      "placeholder-rands",
		OrgID:      1,
		Created:    now,
		Updated:    now,
		LastSeenAt: now,
	}
	err = f.sql.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.Table("user").Insert(usr)
		return err
	})
	require.NoError(t, err)
	require.NotZero(t, usr.ID)
	return usr.ID
}

func (f *oauthSessionFixture) passwordIdentity(t *testing.T) *authn.Identity {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "192.0.2.8:1234"
	client := clients.ProvideGrafana(f.cfg, f.users, tracing.InitializeTracerForTest())
	identity, err := client.AuthenticatePassword(context.Background(), &authn.Request{HTTPRequest: req, OrgID: 1}, f.attacker.Login, placeholderPassword)
	require.NoError(t, err)
	return identity
}

func (f *oauthSessionFixture) login(t *testing.T, identity *authn.Identity) *authn.Identity {
	t.Helper()
	authnSvc := authnimpl.ProvideService(f.cfg, tracing.InitializeTracerForTest(), f.tokens, noopUsageStats{}, prometheus.NewRegistry(), f.oauth.AuthInfoService)
	authnSvc.RegisterClient(fixedIdentityClient{identity: identity})
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "192.0.2.8:1234"
	loggedIn, err := authnSvc.Login(context.Background(), authn.ClientForm, &authn.Request{HTTPRequest: req})
	require.NoError(t, err)
	return loggedIn
}

func (f *oauthSessionFixture) authenticateSession(t *testing.T, rawToken string) *authn.Identity {
	t.Helper()
	cfgProvider, err := configprovider.ProvideService(f.cfg)
	require.NoError(t, err)
	sessionClient := clients.ProvideSession(cfgProvider, f.tokens, f.oauth.AuthInfoService, tracing.InitializeTracerForTest())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: f.cfg.LoginCookieName, Value: rawToken})
	identity, err := sessionClient.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
	require.NoError(t, err)
	return identity
}

type fixedIdentityClient struct {
	identity *authn.Identity
}

func (c fixedIdentityClient) Name() string { return authn.ClientForm }

func (c fixedIdentityClient) IsEnabled(context.Context) bool { return true }

func (c fixedIdentityClient) Authenticate(context.Context, *authn.Request) (*authn.Identity, error) {
	return c.identity, nil
}

type noopUsageStats struct{}

func (noopUsageStats) GetUsageReport(context.Context) (usagestats.Report, error) {
	return usagestats.Report{}, nil
}
func (noopUsageStats) RegisterMetricsFunc(usagestats.MetricsFunc)                   {}
func (noopUsageStats) RegisterSendReportCallback(usagestats.SendReportCallbackFunc) {}
func (noopUsageStats) SetReadyToReport(context.Context)                             {}

func withSignedInSession(req *http.Request, signedIn *user.SignedInUser, token *auth.UserToken) handlertest.HandlerMiddlewareTestOption {
	return handlertest.HandlerMiddlewareTestOption(func(cdt *handlertest.HandlerMiddlewareTest) {
		reqContext := &contextmodel.ReqContext{
			Context: &web.Context{
				Req:  req,
				Resp: web.NewResponseWriter(req.Method, httptest.NewRecorder()),
			},
			SignedInUser: signedIn,
			UserToken:    token,
		}
		*req = *req.WithContext(ctxkey.Set(req.Context(), reqContext))
		_ = cdt
	})
}

func requireNoVictimToken(t *testing.T, token *oauth2.Token) {
	t.Helper()
	if token == nil {
		return
	}
	require.NotEqual(t, placeholderVictimAccess, token.AccessToken)
	require.NotEqual(t, placeholderVictimRefresh, token.RefreshToken)
	if idToken, ok := token.Extra("id_token").(string); ok {
		require.NotEqual(t, placeholderVictimID, idToken)
	}
}

func requireNoForwardedVictim(t *testing.T, authorization, idToken string) {
	t.Helper()
	require.NotContains(t, authorization, placeholderVictimAccess)
	require.NotContains(t, idToken, placeholderVictimID)
}

func joined(values []string) string {
	out := ""
	for _, value := range values {
		out += value
	}
	return out
}

type nopChunkedWriter struct{}

func (nopChunkedWriter) WriteFrame(context.Context, string, string, *data.Frame) error { return nil }

func (nopChunkedWriter) WriteError(context.Context, string, backend.Status, error) error { return nil }

// recordingOAuthProvider is the identity provider the OAuth token service calls.
// TokenSource matches SocialBase: it returns the oauth2 config's token source,
// which posts grant_type=refresh_token to the provider.
type recordingOAuthProvider struct {
	cfg           *oauth2.Config
	refreshTokens []string
}

func newRecordingOAuthProvider(t *testing.T) *recordingOAuthProvider {
	t.Helper()
	provider := &recordingOAuthProvider{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "unreadable", http.StatusBadRequest)
			return
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			http.Error(w, "unparsed", http.StatusBadRequest)
			return
		}
		if form.Get("grant_type") == "refresh_token" {
			provider.refreshTokens = append(provider.refreshTokens, form.Get("refresh_token"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  placeholderRefreshedAccess,
			"refresh_token": placeholderRefreshedRefresh,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	}))
	t.Cleanup(server.Close)
	provider.cfg = &oauth2.Config{
		ClientID:     "placeholder-client-id",
		ClientSecret: "placeholder-client-secret",
		Endpoint:     oauth2.Endpoint{TokenURL: server.URL},
	}
	return provider
}

func (p *recordingOAuthProvider) UserInfo(context.Context, *http.Client, *oauth2.Token) (*social.BasicUserInfo, error) {
	return &social.BasicUserInfo{}, nil
}
func (p *recordingOAuthProvider) IsEmailAllowed(string) bool { return true }
func (p *recordingOAuthProvider) IsSignupAllowed() bool      { return false }
func (p *recordingOAuthProvider) GetOAuthInfo() *social.OAuthInfo {
	return &social.OAuthInfo{}
}
func (p *recordingOAuthProvider) AuthCodeURL(string, ...oauth2.AuthCodeOption) string { return "" }
func (p *recordingOAuthProvider) Exchange(context.Context, string, ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	return nil, nil
}
func (p *recordingOAuthProvider) Client(ctx context.Context, tok *oauth2.Token) *http.Client {
	return p.cfg.Client(ctx, tok)
}
func (p *recordingOAuthProvider) TokenSource(ctx context.Context, tok *oauth2.Token) oauth2.TokenSource {
	return p.cfg.TokenSource(ctx, tok)
}
func (p *recordingOAuthProvider) SupportBundleContent(*bytes.Buffer) error { return nil }
