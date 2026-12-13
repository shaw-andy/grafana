package api

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/pluginproxy"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db/dbtest"
	"github.com/grafana/grafana/pkg/infra/httpclient"
	"github.com/grafana/grafana/pkg/infra/httpclient/httpclientprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/plugins/manager/pluginfakes"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	datasourceservice "github.com/grafana/grafana/pkg/services/datasources/service"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/oauthtoken"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginconfig"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/plugincontext"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginsettings"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretskvs "github.com/grafana/grafana/pkg/services/secrets/kvstore"
	secretsmng "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/services/validations"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// sessionPlaceholder is a stand-in for the viewer's session cookie value.
// The handlers under test delete or act on the cookie by name; they do not need a real token.
const sessionPlaceholder = "session-placeholder"

// recordingAuthn records that the real logout handler asked authn to end the session.
// GetClientConfig stays empty so SAML single logout is not taken.
type recordingAuthn struct {
	authntest.FakeService
	loggedOut atomic.Bool
}

func (f *recordingAuthn) Logout(context.Context, identity.Requester, *usertoken.UserToken) (*authn.Redirect, error) {
	f.loggedOut.Store(true)
	return &authn.Redirect{URL: "/login"}, nil
}

// TestProxiedUpstreamRedirectDoesNotChangeViewerSession checks the datasource and plugin
// proxies, which both write upstream responses to the browser through the shared reverse proxy.
// A relative Location is resolved by the redirect check against the upstream URL, where it
// looks same-host, and by the browser against this Grafana server. Following that response
// with same-origin cookies must not log the viewer out or switch their active organization.
func TestProxiedUpstreamRedirectDoesNotChangeViewerSession(t *testing.T) {
	cfg := setting.NewCfg()
	// Shipped default from conf/defaults.ini [auth] login_cookie_name.
	cfg.LoginCookieName = "grafana_session"

	features := featuremgmt.WithFeatures()
	tracer := tracing.InitializeTracerForTest()
	secretsService := secretsmng.SetupTestService(t, fakes.NewFakeSecretsStore())
	secretsStore := secretskvs.NewSQLSecretsKVStore(dbtest.NewFakeDB(), secretsService, log.NewNopLogger())
	dsService, err := datasourceservice.ProvideService(
		nil, secretsService, secretsStore, cfg, features,
		acimpl.ProvideAccessControl(features), &actest.FakePermissionsService{},
		quotatest.New(false, nil), &pluginstore.FakePluginStore{}, &pluginfakes.FakePluginClient{},
		plugincontext.ProvideBaseService(cfg, pluginconfig.NewFakePluginRequestConfigProvider()),
		datasourceservice.ProvideDataSourceRetriever(nil, features),
	)
	require.NoError(t, err)

	provider := httpclientprovider.New(cfg, &validations.OSSDataSourceRequestURLValidator{}, tracer)
	viewer := &user.SignedInUser{UserID: 7, OrgID: 1, OrgRole: org.RoleViewer, Login: "viewer"}

	cases := []struct {
		name     string
		kind     string
		status   int
		location string
	}{
		{name: "datasource proxy 302 to logout", kind: "datasource", status: http.StatusFound, location: "/logout"},
		{name: "datasource proxy 302 to switch org", kind: "datasource", status: http.StatusFound, location: "/profile/switch-org/2"},
		{name: "datasource proxy 307 to logout", kind: "datasource", status: http.StatusTemporaryRedirect, location: "/logout"},
		{name: "plugin proxy 302 to logout", kind: "plugin", status: http.StatusFound, location: "/logout"},
		{name: "plugin proxy 302 to switch org", kind: "plugin", status: http.StatusFound, location: "/profile/switch-org/2"},
		{name: "datasource proxy ordinary response", kind: "datasource", status: http.StatusOK, location: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authnService := &recordingAuthn{}
			var updatedOrg atomic.Int64
			var updatedUser atomic.Int64
			userSvc := &usertest.MockService{}
			userSvc.On("Update", mock.Anything, mock.Anything).Return(nil).Run(func(args mock.Arguments) {
				cmd := args.Get(1).(*user.UpdateUserCommand)
				updatedUser.Store(cmd.UserID)
				if cmd.OrgID != nil {
					updatedOrg.Store(*cmd.OrgID)
				}
			})
			orgSvc := &orgtest.MockService{}
			orgSvc.On("GetUserOrgList", mock.Anything, mock.Anything).Return([]*org.UserOrgDTO{
				{OrgID: 1, Name: "home"},
				{OrgID: 2, Name: "other"},
			}, nil)

			h := &redirectHarness{
				t:         t,
				cfg:       cfg,
				viewer:    viewer,
				kind:      tc.kind,
				provider:  provider,
				dsService: dsService,
				tracer:    tracer,
				features:  features,
				auth:      authnService,
				hs: &HTTPServer{
					log:          log.New("test"),
					Cfg:          cfg,
					authnService: authnService,
					userService:  userSvc,
					orgService:   orgSvc,
				},
			}

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.upstreamHits.Add(1)
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "upstream-body")
			}))
			t.Cleanup(upstream.Close)
			h.upstreamURL = upstream.URL

			grafana := httptest.NewServer(h)
			t.Cleanup(grafana.Close)

			jar, err := cookiejar.New(nil)
			require.NoError(t, err)
			grafanaURL, err := url.Parse(grafana.URL)
			require.NoError(t, err)
			jar.SetCookies(grafanaURL, []*http.Cookie{{
				Name:  cfg.LoginCookieName,
				Value: sessionPlaceholder,
				Path:  "/",
			}})

			client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
			req, err := http.NewRequest(http.MethodGet, grafana.URL+h.proxyPath(), nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}

			require.NoError(t, err)
			require.Greater(t, int(h.upstreamHits.Load()), 0, "upstream was not queried through the proxy")
			require.True(t, h.sawSessionCookieOnProxy.Load(), "session cookie was not sent on the proxied query")

			h.mu.Lock()
			sessionRequests := append([]string(nil), h.sessionHits...)
			h.mu.Unlock()

			if len(sessionRequests) > 0 || authnService.loggedOut.Load() || updatedOrg.Load() != 0 || !jarHasSession(jar, grafanaURL, cfg.LoginCookieName) {
				t.Fatalf("proxied response applied a viewer session action: requests=%v loggedOut=%v updatedUser=%d activeOrg=%d sessionCookieKept=%v",
					sessionRequests, authnService.loggedOut.Load(), updatedUser.Load(), updatedOrg.Load(), jarHasSession(jar, grafanaURL, cfg.LoginCookieName))
			}
		})
	}
}

type redirectHarness struct {
	t           *testing.T
	cfg         *setting.Cfg
	viewer      *user.SignedInUser
	kind        string
	upstreamURL string
	provider    httpclient.Provider
	dsService   datasources.DataSourceService
	tracer      tracing.Tracer
	features    featuremgmt.FeatureToggles
	auth        *recordingAuthn
	hs          *HTTPServer

	upstreamHits            atomic.Int32
	sawSessionCookieOnProxy atomic.Bool
	mu                      sync.Mutex
	sessionHits             []string
}

func (h *redirectHarness) proxyPath() string {
	if h.kind == "plugin" {
		return "/api/plugin-proxy/myapp"
	}
	return "/api/datasources/proxy/uid/grafanads/render"
}

func (h *redirectHarness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/logout":
		h.noteSession(r.URL.Path)
		if requestHasSession(r, h.cfg.LoginCookieName) {
			h.serveLogout(w, r)
			return
		}
		http.NotFound(w, r)
	case strings.HasPrefix(r.URL.Path, "/profile/switch-org/"):
		h.noteSession(r.URL.Path)
		if requestHasSession(r, h.cfg.LoginCookieName) {
			h.serveSwitchOrg(w, r)
			return
		}
		http.NotFound(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/datasources/proxy/"):
		h.noteProxyCookie(r)
		h.serveDataSource(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/plugin-proxy/"):
		h.noteProxyCookie(r)
		h.servePlugin(w, r)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (h *redirectHarness) noteSession(path string) {
	h.mu.Lock()
	h.sessionHits = append(h.sessionHits, path)
	h.mu.Unlock()
}

func (h *redirectHarness) noteProxyCookie(r *http.Request) {
	if requestHasSession(r, h.cfg.LoginCookieName) {
		h.sawSessionCookieOnProxy.Store(true)
	}
}

func (h *redirectHarness) serveDataSource(w http.ResponseWriter, r *http.Request) {
	r = r.WithContext(identity.WithRequester(r.Context(), h.viewer))
	ds := &datasources.DataSource{
		ID:       1,
		UID:      "grafanads",
		OrgID:    h.viewer.OrgID,
		Name:     "graphite",
		Type:     datasources.DS_GRAPHITE,
		URL:      h.upstreamURL,
		Access:   datasources.DS_ACCESS_PROXY,
		JsonData: simplejson.New(),
		Updated:  time.Now(),
	}
	loader, err := pluginproxy.NewDataSourceLoader(ds, h.dsService)
	if err != nil {
		h.t.Errorf("NewDataSourceLoader: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	proxy, err := pluginproxy.NewDataSourceProxy(
		loader, nil,
		pluginproxy.HTTPContext{Req: r, Resp: w},
		"render",
		pluginproxy.NewDataSourceProxySettings(h.cfg),
		h.provider,
		&oauthtoken.Service{},
		h.tracer,
		h.features,
	)
	if err != nil {
		h.t.Errorf("NewDataSourceProxy: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	proxy.HandleRequest()
}

func (h *redirectHarness) servePlugin(w http.ResponseWriter, r *http.Request) {
	routes := []*plugins.Route{{
		Path:   "/",
		URL:    h.upstreamURL,
		Method: http.MethodGet,
	}}
	proxy, err := pluginproxy.NewPluginProxy(
		&pluginsettings.DTO{PluginID: "myapp"},
		routes,
		r,
		w,
		h.viewer,
		"",
		false,
		false,
		nil,
		h.tracer,
		&http.Transport{},
		acimpl.ProvideAccessControl(h.features),
		h.features,
	)
	if err != nil {
		h.t.Errorf("NewPluginProxy: %v", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	proxy.HandleRequest()
}

func (h *redirectHarness) serveLogout(w http.ResponseWriter, r *http.Request) {
	h.withViewer(w, r, func(c *contextmodel.ReqContext) {
		h.hs.Logout(c)
	})
}

func (h *redirectHarness) serveSwitchOrg(w http.ResponseWriter, r *http.Request) {
	orgID := strings.TrimPrefix(r.URL.Path, "/profile/switch-org/")
	orgID = strings.Trim(orgID, "/")
	r = web.SetURLParams(r, map[string]string{":id": orgID})
	h.withViewer(w, r, func(c *contextmodel.ReqContext) {
		h.hs.ChangeActiveOrgAndRedirectToHome(c)
	})
}

func (h *redirectHarness) withViewer(w http.ResponseWriter, r *http.Request, fn func(*contextmodel.ReqContext)) {
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  r,
			Resp: web.Rw(w, r),
		},
		SignedInUser: h.viewer,
		UserToken:    &usertoken.UserToken{UserId: h.viewer.UserID},
		IsSignedIn:   true,
	}
	fn(reqCtx)
}

func requestHasSession(r *http.Request, name string) bool {
	c, err := r.Cookie(name)
	return err == nil && c.Value != ""
}

func jarHasSession(jar http.CookieJar, u *url.URL, name string) bool {
	for _, c := range jar.Cookies(u) {
		if c.Name == name && c.Value != "" {
			return true
		}
	}
	return false
}
