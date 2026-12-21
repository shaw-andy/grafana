package anonimpl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/middleware"
	"github.com/grafana/grafana/pkg/services/accesscontrol/actest"
	"github.com/grafana/grafana/pkg/services/anonymous/validator"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// authAnonymousINI is the operator configuration the device cap is supposed to enforce.
// device_limit is unset in conf/defaults.ini, which leaves the cap off; a positive value
// is what makes anonymous sign-in refuse devices past the cap.
const authAnonymousINI = `
[auth]
login_cookie_name = grafana_session

[auth.anonymous]
enabled = true
org_name = Main Org.
org_role = Viewer
device_limit = 1
`

type dashboardGateResult struct {
	reached        bool
	anonymous      bool
	allowAnonymous bool
	orgRole        org.RoleType
	status         int
}

// TestIntegrationAnonymousSignIn_OmittedDeviceHeaderBypassesLimit checks that a request
// with no usable X-Grafana-Device-Id cannot take the anonymous organization role once
// auth.anonymous.device_limit is full, and that it does not consume a device slot.
// A device that was already stored under the limit keeps that role.
func TestIntegrationAnonymousSignIn_OmittedDeviceHeaderBypassesLimit(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	cfg, err := setting.NewCfgFromBytesWithoutJSValidation([]byte(authAnonymousINI))
	require.NoError(t, err)
	require.True(t, cfg.Anonymous.Enabled)
	require.Equal(t, int64(1), cfg.Anonymous.DeviceLimit)
	require.Equal(t, "grafana_session", cfg.LoginCookieName)
	require.NotEmpty(t, cfg.Anonymous.OrgRole)

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // same DB harness as the other anonymous device tests
	tracer := tracing.InitializeTracerForTest()
	authnSvc := authnimpl.ProvideService(cfg, tracer, nil, &usagestats.UsageStatsMock{}, nil, nil)

	// Clients registered ahead of anonymous in a normal Grafana process. None of them
	// match a request that carries no credentials, so authentication falls through.
	authnSvc.RegisterClient(clients.ProvideRender(nil))
	authnSvc.RegisterClient(clients.ProvideAPIKey(nil, tracer))
	authnSvc.RegisterClient(clients.ProvideBasic(nil))
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	authnSvc.RegisterClient(clients.ProvideSession(cfgProvider, nil, nil, tracer))

	orgSvc := &orgtest.FakeOrgService{ExpectedOrg: &org.Org{ID: 1, Name: cfg.Anonymous.OrgName}}
	anonSvc := ProvideAnonymousDeviceService(
		&usagestats.UsageStatsMock{},
		authnSvc,
		sqlStore,
		cfg,
		orgSvc,
		nil,
		actest.FakeAccessControl{},
		&routing.RouteRegisterImpl{},
		validator.ProvideAnonUserLimitValidator(),
	)

	var last dashboardGateResult
	server := web.New()
	server.Use(contexthandler.ProvideService(cfg, authnSvc, featuremgmt.WithFeatures()).Middleware)
	server.Use(middleware.ReqSignedIn)
	// Same gate as the dashboard UI and the authed /api group: anonymous is allowed
	// through when the request was signed in with the anonymous organization role.
	record := func(c *contextmodel.ReqContext) {
		last.reached = true
		last.anonymous = c.IsAnonymous
		last.allowAnonymous = c.AllowAnonymous
		last.orgRole = c.OrgRole
		c.Resp.WriteHeader(http.StatusOK)
	}
	server.Get("/dashboards/*", record)
	server.Get("/api/dashboards/uid/:uid", record)

	const keptDevice = "kept-device"
	kept := keptDevice

	// Fill the cap with one real device. That device stays inside the limit.
	hit(t, server, &last, "/dashboards/uid/overview", "203.0.113.10", &kept)
	require.Equal(t, http.StatusOK, last.status)
	require.True(t, last.reached)
	require.True(t, last.anonymous)
	require.True(t, last.allowAnonymous)
	require.Equal(t, org.RoleType(cfg.Anonymous.OrgRole), last.orgRole)
	requireAnonymousRole(t, authnSvc, "203.0.113.10", &kept, cfg.Anonymous.OrgRole)
	requireDeviceCount(t, anonSvc, 1)

	// A distinct device id is refused and does not raise the count.
	extra := "extra-device"
	requireDenied(t, server, &last, "/dashboards/uid/overview", "203.0.113.20", &extra)
	requireDenied(t, server, &last, "/api/dashboards/uid/overview", "203.0.113.20", &extra)
	requireNoAnonymousIdentity(t, authnSvc, "203.0.113.20", &extra)
	requireDeviceCount(t, anonSvc, 1)

	// No header, an empty header, and the same address as the stored device but
	// still no device id. Each must be refused and must not take a slot.
	requireDenied(t, server, &last, "/dashboards/uid/overview", "203.0.113.30", nil)
	requireDenied(t, server, &last, "/api/dashboards/uid/overview", "203.0.113.30", nil)
	requireNoAnonymousIdentity(t, authnSvc, "203.0.113.30", nil)

	blank := ""
	requireDenied(t, server, &last, "/dashboards/uid/overview", "203.0.113.31", &blank)
	requireDenied(t, server, &last, "/api/dashboards/uid/overview", "203.0.113.31", &blank)
	requireNoAnonymousIdentity(t, authnSvc, "203.0.113.31", &blank)

	requireDenied(t, server, &last, "/dashboards/uid/overview", "203.0.113.10", nil)
	requireNoAnonymousIdentity(t, authnSvc, "203.0.113.10", nil)

	requireDeviceCount(t, anonSvc, 1)
	devices, err := anonSvc.ListDevices(context.Background(), nil, nil)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	require.Equal(t, keptDevice, devices[0].DeviceID)

	// The device that was stored before the cap filled still receives the role.
	hit(t, server, &last, "/dashboards/uid/overview", "203.0.113.10", &kept)
	require.Equal(t, http.StatusOK, last.status)
	require.True(t, last.reached)
	require.True(t, last.anonymous)
	require.Equal(t, org.RoleType(cfg.Anonymous.OrgRole), last.orgRole)
	requireAnonymousRole(t, authnSvc, "203.0.113.10", &kept, cfg.Anonymous.OrgRole)
	requireDeviceCount(t, anonSvc, 1)
}

func requireDeviceCount(t *testing.T, anonSvc *AnonDeviceService, want int64) {
	t.Helper()
	count, err := anonSvc.CountDevices(context.Background(), time.Now().Add(-time.Hour), time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, want, count)
}

func requireAnonymousRole(t *testing.T, svc *authnimpl.Service, ip string, deviceID *string, orgRole string) {
	t.Helper()
	ident, err := svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: deviceRequest(ip, deviceID)})
	require.NoError(t, err)
	require.NotNil(t, ident)
	require.True(t, ident.IsIdentityType(claims.TypeAnonymous))
	require.Equal(t, org.RoleType(orgRole), ident.GetOrgRole())
}

func requireNoAnonymousIdentity(t *testing.T, svc *authnimpl.Service, ip string, deviceID *string) {
	t.Helper()
	ident, err := svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: deviceRequest(ip, deviceID)})
	require.Error(t, err)
	require.Nil(t, ident)
}

func requireDenied(t *testing.T, server *web.Macaron, last *dashboardGateResult, path, ip string, deviceID *string) {
	t.Helper()
	hit(t, server, last, path, ip, deviceID)
	require.False(t, last.reached, "signed-in gate accepted a request outside the anonymous device cap")
	require.NotEqual(t, http.StatusOK, last.status)
}

func hit(t *testing.T, server *web.Macaron, last *dashboardGateResult, path, ip string, deviceID *string) {
	t.Helper()
	*last = dashboardGateResult{}
	req := deviceRequest(ip, deviceID)
	req.URL.Path = path
	req.RequestURI = path
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)
	last.status = recorder.Code
}

func deviceRequest(ip string, deviceID *string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/dashboards/uid/overview", nil)
	req.RemoteAddr = ip + ":4242"
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", "device-limit-test")
	if deviceID != nil {
		req.Header.Set(deviceIDHeader, *deviceID)
	}
	return req
}
