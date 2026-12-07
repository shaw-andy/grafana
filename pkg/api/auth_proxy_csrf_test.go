package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/plugins"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/accesscontrol/permreg"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginchecker"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
	"github.com/grafana/grafana/pkg/services/provisioning"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

const (
	authProxyVictimID    int64 = 1
	authProxyVictimLogin       = "admin"
	authProxyLocalUser   int64 = 2
	authProxyExternal    int64 = 3
	authProxyPluginID          = "sample-app"
	authProxyPluginVer         = "1.2.3"
)

// authProxyCSRFConfig is the shipped auth-proxy configuration: the proxy is
// enabled, and enable_login_token and csrf_always_check stay at their defaults.
func authProxyCSRFConfig(t *testing.T, csrfAlwaysCheck bool) *setting.Cfg {
	t.Helper()
	always := "false"
	if csrfAlwaysCheck {
		always = "true"
	}
	cfg, err := setting.NewCfgFromBytes([]byte(`
[security]
csrf_always_check = ` + always + `

[auth.proxy]
enabled = true
header_name = X-WEBAUTH-USER
header_property = username
auto_sign_up = true
sync_ttl = 15
whitelist =
headers =
headers_encoded = false
enable_login_token = false
`))
	require.NoError(t, err)
	require.False(t, cfg.AuthProxy.EnableLoginToken)
	require.Equal(t, "grafana_session", cfg.LoginCookieName)
	require.Equal(t, csrfAlwaysCheck, cfg.SectionWithEnvOverrides("security").Key("csrf_always_check").MustBool(false))
	require.True(t, cfg.PluginAdminEnabled)
	require.False(t, cfg.RBAC.SingleOrganization)
	return cfg
}

// TestAuthProxyCrossSiteFormPostWithoutLoginCookie exercises the request path
// a browser form POST takes after a reverse proxy has added the victim's auth
// proxy header. These tests expect the origin check to reject cross-site
// state changes. They fail while a missing login cookie skips that check.
func TestAuthProxyCrossSiteFormPostWithoutLoginCookie(t *testing.T) {
	env := newAuthProxyCSRFEnv(t, false)

	t.Run("same origin form post is allowed for the proxy user", func(t *testing.T) {
		for _, op := range authProxyCSRFOperations() {
			t.Run(op.name, func(t *testing.T) {
				env.reset()
				res, body := env.send(t, http.MethodPost, op.path, env.serverOrigin(), false)
				require.Equalf(t, http.StatusOK, res.StatusCode, "body: %s", body)
				require.Equal(t, authProxyVictimID, env.callerID, "action ran as a different user than the proxy header")
				op.assertEffect(t, env)
			})
		}
	})

	t.Run("cross site form post without a login cookie is rejected before the action", func(t *testing.T) {
		for _, op := range authProxyCSRFOperations() {
			t.Run(op.name, func(t *testing.T) {
				env.reset()
				res, body := env.send(t, http.MethodPost, op.path, "https://attacker.example", false)
				require.Equalf(t, http.StatusForbidden, res.StatusCode, "body: %s", body)
				require.Contains(t, body, "origin not allowed")
				require.Zero(t, env.callerID)
				op.assertNoEffect(t, env)
			})
		}
	})

	t.Run("cross site state changing methods without a login cookie are rejected", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			t.Run(method, func(t *testing.T) {
				env.reset()
				res, body := env.send(t, method, "/api/admin/provisioning/dashboards/reload", "https://attacker.example", false)
				require.Equalf(t, http.StatusForbidden, res.StatusCode, "body: %s", body)
				require.Contains(t, body, "origin not allowed")
				require.Zero(t, env.callerID)
				require.Empty(t, env.provisioning.Calls.ProvisionDashboards)
			})
		}
	})

	t.Run("cross site form post with a login cookie is rejected", func(t *testing.T) {
		env.reset()
		res, body := env.send(t, http.MethodPost, "/api/admin/provisioning/dashboards/reload", "https://attacker.example", true)
		require.Equalf(t, http.StatusForbidden, res.StatusCode, "body: %s", body)
		require.Contains(t, body, "origin not allowed")
		require.Empty(t, env.provisioning.Calls.ProvisionDashboards)
	})

	t.Run("cross site disable of an external account is rejected before the handler", func(t *testing.T) {
		env.reset()
		res, body := env.send(t, http.MethodPost, "/api/admin/users/3/disable", "https://attacker.example", false)
		require.Equalf(t, http.StatusForbidden, res.StatusCode, "body: %s", body)
		require.Contains(t, body, "origin not allowed")
		require.NotContains(t, body, "Could not disable external user")
		require.Empty(t, env.disabledUserIDs)
	})
}

func TestAuthProxyCrossSiteFormPostRespectsCSRFAlwaysCheck(t *testing.T) {
	env := newAuthProxyCSRFEnv(t, true)
	env.reset()
	res, body := env.send(t, http.MethodPost, "/api/plugins/"+authProxyPluginID+"/uninstall", "https://attacker.example", false)
	require.Equalf(t, http.StatusForbidden, res.StatusCode, "body: %s", body)
	require.Contains(t, body, "origin not allowed")
	require.Empty(t, env.installer.removed)
}

type authProxyCSRFOp struct {
	name           string
	path           string
	assertEffect   func(t *testing.T, env *authProxyCSRFEnv)
	assertNoEffect func(t *testing.T, env *authProxyCSRFEnv)
}

func authProxyCSRFOperations() []authProxyCSRFOp {
	return []authProxyCSRFOp{
		{
			name: "uninstall plugin",
			path: "/api/plugins/" + authProxyPluginID + "/uninstall",
			assertEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Equal(t, []string{authProxyPluginID + "@" + authProxyPluginVer}, env.installer.removed)
			},
			assertNoEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Empty(t, env.installer.removed)
			},
		},
		{
			name: "reload provisioned dashboards",
			path: "/api/admin/provisioning/dashboards/reload",
			assertEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Len(t, env.provisioning.Calls.ProvisionDashboards, 1)
			},
			assertNoEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Empty(t, env.provisioning.Calls.ProvisionDashboards)
			},
		},
		{
			name: "reload provisioned datasources",
			path: "/api/admin/provisioning/datasources/reload",
			assertEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Len(t, env.provisioning.Calls.ProvisionDatasources, 1)
			},
			assertNoEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Empty(t, env.provisioning.Calls.ProvisionDatasources)
			},
		},
		{
			name: "reload provisioned plugins",
			path: "/api/admin/provisioning/plugins/reload",
			assertEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Len(t, env.provisioning.Calls.ProvisionPlugins, 1)
			},
			assertNoEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Empty(t, env.provisioning.Calls.ProvisionPlugins)
			},
		},
		{
			name: "reload provisioned alert rules",
			path: "/api/admin/provisioning/alerting/reload",
			assertEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Len(t, env.provisioning.Calls.ProvisionAlerting, 1)
			},
			assertNoEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Empty(t, env.provisioning.Calls.ProvisionAlerting)
			},
		},
		{
			name: "disable local user",
			path: "/api/admin/users/2/disable",
			assertEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Equal(t, []int64{authProxyLocalUser}, env.disabledUserIDs)
			},
			assertNoEffect: func(t *testing.T, env *authProxyCSRFEnv) {
				t.Helper()
				require.Empty(t, env.disabledUserIDs)
			},
		},
	}
}

type authProxyCSRFEnv struct {
	cfg             *setting.Cfg
	server          *webtest.Server
	installer       *recordingPluginInstaller
	provisioning    *provisioning.ProvisioningServiceMock
	disabledUserIDs []int64
	callerID        int64
}

func (e *authProxyCSRFEnv) reset() {
	e.installer.removed = nil
	e.provisioning.Calls = &provisioning.Calls{}
	e.disabledUserIDs = nil
	e.callerID = 0
}

func (e *authProxyCSRFEnv) serverOrigin() string {
	return "http://" + e.server.TestServer.Listener.Addr().String()
}

func (e *authProxyCSRFEnv) send(t *testing.T, method, path, origin string, withLoginCookie bool) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.server.TestServer.URL+path, strings.NewReader("unused=1"))
	require.NoError(t, err)
	req.Host = e.server.TestServer.Listener.Addr().String()
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(e.cfg.AuthProxy.HeaderName, authProxyVictimLogin)
	if withLoginCookie {
		req.AddCookie(&http.Cookie{Name: e.cfg.LoginCookieName, Value: "session-placeholder"})
	}
	res, err := e.server.Send(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res, string(body)
}

func newAuthProxyCSRFEnv(t *testing.T, csrfAlwaysCheck bool) *authProxyCSRFEnv {
	t.Helper()
	cfg := authProxyCSRFConfig(t, csrfAlwaysCheck)
	tracer := tracing.InitializeTracerForTest()
	features := featuremgmt.WithFeatures()

	victim := &user.User{
		ID:      authProxyVictimID,
		UID:     "victim",
		Login:   authProxyVictimLogin,
		Email:   "admin@example.com",
		IsAdmin: true,
		OrgID:   1,
	}
	users := &usertest.FakeUserService{ExpectedUser: victim}
	users.GetByLoginFn = func(_ context.Context, query *user.GetUserByLoginQuery) (*user.User, error) {
		if query.LoginOrEmail == authProxyVictimLogin || query.LoginOrEmail == victim.Email {
			return victim, nil
		}
		return nil, user.ErrUserNotFound
	}
	users.GetByEmailFn = func(_ context.Context, query *user.GetUserByEmailQuery) (*user.User, error) {
		if query.Email == victim.Email {
			return victim, nil
		}
		return nil, user.ErrUserNotFound
	}
	users.GetSignedInUserFn = func(_ context.Context, query *user.GetSignedInUserQuery) (*user.SignedInUser, error) {
		if query.UserID != authProxyVictimID {
			return nil, user.ErrUserNotFound
		}
		return &user.SignedInUser{
			UserID:         authProxyVictimID,
			UserUID:        victim.UID,
			OrgID:          1,
			OrgRole:        org.RoleAdmin,
			Login:          authProxyVictimLogin,
			Email:          victim.Email,
			IsGrafanaAdmin: true,
		}, nil
	}
	env := &authProxyCSRFEnv{cfg: cfg}
	users.UpdateFn = func(_ context.Context, cmd *user.UpdateUserCommand) error {
		if cmd.IsDisabled != nil && *cmd.IsDisabled {
			if cmd.UserID != authProxyLocalUser {
				t.Errorf("disable acted on user %d, which was not the authorized user", cmd.UserID)
			}
			env.disabledUserIDs = append(env.disabledUserIDs, cmd.UserID)
		}
		return nil
	}

	authInfo := &authProxyAuthInfoStub{}
	authnSvc := authnimpl.ProvideService(cfg, tracer, nil, &usagestats.NoopUsageStats{}, nil, authInfo)
	grafanaClient := clients.ProvideGrafana(cfg, users, tracer)
	proxyClient, err := clients.ProvideProxy(cfg, remotecache.NewFakeCacheStorage(), tracer, grafanaClient)
	require.NoError(t, err)
	authnSvc.RegisterClient(proxyClient)

	userSync := sync.ProvideUserSync(users, authProxyProtection{}, authInfo, quotatest.New(false, nil), tracer, features, cfg, nil)
	authnSvc.RegisterPostAuthHook(userSync.SyncUserHook, 10)
	authnSvc.RegisterPostAuthHook(userSync.EnableUserHook, 20)
	authnSvc.RegisterPostAuthHook(userSync.FetchSyncedUserHook, 100)
	authnSvc.RegisterPostAuthHook(userSync.SyncLastSeenHook, 130)
	perms := victimPermissions{
		userID: authProxyVictimID,
		perms: []accesscontrol.Permission{
			{Action: pluginaccesscontrol.ActionInstall},
			{Action: ActionProvisioningReload, Scope: "provisioners:*"},
			{Action: accesscontrol.ActionUsersDisable, Scope: "global.users:id:*"},
		},
	}
	rbacSync := sync.ProvideRBACSync(cfg, perms, tracer, permreg.ProvidePermissionRegistry())
	authnSvc.RegisterPostAuthHook(rbacSync.SyncPermissionsHook, 120)
	authnSvc.RegisterPostAuthHook(sync.ProvideNamespaceSync(cfg).SyncNamespace, 150)
	authnSvc.RegisterPostAuthHook(sync.AccessClaimsHook, 160)

	ac := acimpl.ProvideAccessControlTest()
	authorize := accesscontrol.Middleware(ac)
	authorizeInOrg := accesscontrol.AuthorizeInOrgMiddleware(ac, authnSvc)

	installer := &recordingPluginInstaller{}
	prov := provisioning.NewProvisioningServiceMock(context.Background())
	hs := &HTTPServer{
		Cfg:                 cfg,
		log:                 log.New("test"),
		authnService:        authnSvc,
		AuthTokenService:    authtest.NewFakeUserAuthTokenService(),
		authInfoService:     authInfo,
		userService:         users,
		pluginStore:         pluginstore.NewFakePluginStore(pluginstore.Plugin{JSONData: plugins.JSONData{ID: authProxyPluginID, Info: plugins.Info{Version: authProxyPluginVer}}}),
		pluginInstaller:     installer,
		pluginPreinstall:    &pluginchecker.FakePluginPreinstall{},
		ProvisioningService: prov,
	}

	routeRegister := routing.NewRouteRegister()
	capture := func(c *contextmodel.ReqContext) {
		env.callerID = c.UserID
	}
	routeRegister.Group("/api", func(apiRoute routing.RouteRegister) {
		if hs.Cfg.PluginAdminEnabled {
			apiRoute.Group("/plugins", func(pluginRoute routing.RouteRegister) {
				pluginRoute.Post("/:pluginId/uninstall", authorizeInOrg(accesscontrol.UseGlobalOrSingleOrg(hs.Cfg), accesscontrol.EvalPermission(pluginaccesscontrol.ActionInstall)), routing.Wrap(hs.UninstallPlugin))
				// The production route is POST. The same handlers are also
				// mounted for the other state-changing methods so the origin
				// check is required for each of them, not only POST.
				pluginRoute.Put("/:pluginId/uninstall", authorizeInOrg(accesscontrol.UseGlobalOrSingleOrg(hs.Cfg), accesscontrol.EvalPermission(pluginaccesscontrol.ActionInstall)), routing.Wrap(hs.UninstallPlugin))
				pluginRoute.Patch("/:pluginId/uninstall", authorizeInOrg(accesscontrol.UseGlobalOrSingleOrg(hs.Cfg), accesscontrol.EvalPermission(pluginaccesscontrol.ActionInstall)), routing.Wrap(hs.UninstallPlugin))
				pluginRoute.Delete("/:pluginId/uninstall", authorizeInOrg(accesscontrol.UseGlobalOrSingleOrg(hs.Cfg), accesscontrol.EvalPermission(pluginaccesscontrol.ActionInstall)), routing.Wrap(hs.UninstallPlugin))
			})
		}
	}, middleware.ReqSignedIn, capture)

	userUIDResolver := middlewareUserUIDResolver(users, ":id")
	routeRegister.Group("/api/admin", func(adminRoute routing.RouteRegister) {
		adminRoute.Post("/provisioning/dashboards/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersDashboards)), routing.Wrap(hs.AdminProvisioningReloadDashboards))
		adminRoute.Put("/provisioning/dashboards/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersDashboards)), routing.Wrap(hs.AdminProvisioningReloadDashboards))
		adminRoute.Patch("/provisioning/dashboards/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersDashboards)), routing.Wrap(hs.AdminProvisioningReloadDashboards))
		adminRoute.Delete("/provisioning/dashboards/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersDashboards)), routing.Wrap(hs.AdminProvisioningReloadDashboards))
		adminRoute.Post("/provisioning/plugins/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersPlugins)), routing.Wrap(hs.AdminProvisioningReloadPlugins))
		adminRoute.Post("/provisioning/datasources/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersDatasources)), routing.Wrap(hs.AdminProvisioningReloadDatasources))
		adminRoute.Post("/provisioning/alerting/reload", authorize(accesscontrol.EvalPermission(ActionProvisioningReload, ScopeProvisionersAlertRules)), routing.Wrap(hs.AdminProvisioningReloadAlerting))

		userIDScope := accesscontrol.Scope("global.users", "id", accesscontrol.Parameter(":id"))
		adminRoute.Post("/users/:id/disable", userUIDResolver, authorizeInOrg(accesscontrol.UseGlobalOrSingleOrg(hs.Cfg), accesscontrol.EvalPermission(accesscontrol.ActionUsersDisable, userIDScope)), routing.Wrap(hs.AdminDisableUser))
	}, middleware.ReqSignedIn, capture)

	server := webtest.NewServer(t, routeRegister)
	server.Mux.UseMiddleware(csrf.ProvideCSRFFilter(cfg).Middleware())
	server.Mux.UseMiddleware(contexthandler.ProvideService(cfg, authnSvc, features).Middleware)

	env.server = server
	env.installer = installer
	env.provisioning = prov
	return env
}

type recordingPluginInstaller struct {
	removed []string
}

func (r *recordingPluginInstaller) Add(context.Context, string, string, plugins.AddOpts) error {
	return nil
}

func (r *recordingPluginInstaller) Remove(_ context.Context, pluginID, version string) error {
	r.removed = append(r.removed, pluginID+"@"+version)
	return nil
}

type victimPermissions struct {
	actest.FakeService
	userID int64
	perms  []accesscontrol.Permission
}

func (v victimPermissions) GetUserPermissions(_ context.Context, requester identity.Requester, _ accesscontrol.Options) ([]accesscontrol.Permission, error) {
	id, err := requester.GetInternalID()
	if err != nil || id != v.userID {
		return nil, nil
	}
	return v.perms, nil
}

type authProxyProtection struct{}

func (authProxyProtection) AllowUserMapping(context.Context, *user.User, string) error { return nil }
func (authProxyProtection) ShouldProtect(context.Context, *user.User) (bool, error) {
	return false, nil
}

type authProxyAuthInfoStub struct{}

func (authProxyAuthInfoStub) GetAuthInfo(_ context.Context, query *login.GetAuthInfoQuery) (*login.UserAuth, error) {
	if query != nil && query.UserId == authProxyExternal {
		return &login.UserAuth{UserId: query.UserId, AuthModule: login.SAMLAuthModule}, nil
	}
	return nil, user.ErrUserNotFound
}

func (authProxyAuthInfoStub) GetUsersRecentlyUsedLabel(context.Context, login.GetUserLabelsQuery) (map[int64]string, error) {
	return nil, nil
}

func (authProxyAuthInfoStub) GetUserAuthModuleLabels(context.Context, int64) ([]string, error) {
	return nil, nil
}

func (authProxyAuthInfoStub) SetAuthInfo(context.Context, *login.SetAuthInfoCommand) error {
	return nil
}
func (authProxyAuthInfoStub) UpdateAuthInfo(context.Context, *login.UpdateAuthInfoCommand) error {
	return nil
}
func (authProxyAuthInfoStub) DeleteUserAuthInfo(context.Context, int64) error { return nil }
