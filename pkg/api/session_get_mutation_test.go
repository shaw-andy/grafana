package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

func TestGETLogoutDoesNotEndSession(t *testing.T) {
	cfg := setting.NewCfg()
	cfg.LoginCookieName = "grafana_session"
	cfg.CookieSameSiteMode = http.SameSiteLaxMode

	revoked := false
	tokens := authtest.NewFakeUserAuthTokenService()
	tokens.RevokeTokenProvider = func(_ context.Context, token *auth.UserToken, soft bool) error {
		if token != nil {
			revoked = true
		}
		return nil
	}

	authnService := authnimpl.ProvideService(
		cfg,
		tracing.InitializeTracerForTest(),
		tokens,
		&usagestats.NoopUsageStats{},
		prometheus.NewRegistry(),
		&authinfotest.FakeService{},
	)

	viewer := &user.SignedInUser{UserID: 7, OrgID: 1, Login: "viewer"}
	session := &auth.UserToken{Id: 99, UserId: viewer.UserID}

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.log = log.New("session-get-test")
		hs.authnService = authnService
	})
	server.HttpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	req := webtest.RequestWithWebContext(server.NewGetRequest("/logout"), &contextmodel.ReqContext{
		SignedInUser: viewer,
		IsSignedIn:   true,
		UserToken:    session,
	})
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, res.Body.Close())
	}()

	require.False(t, revoked, "GET /logout revoked the viewer session")
	require.Empty(t, clearedSessionCookies(res, cfg.LoginCookieName, "grafana_session_expiry"))
}

func TestGETSwitchOrgDoesNotChangeActiveOrg(t *testing.T) {
	const (
		viewerID   int64 = 7
		currentOrg int64 = 1
		targetOrg  int64 = 2
	)

	activeOrg := currentOrg
	userSvc := usertest.NewUserServiceFake()
	userSvc.UpdateFn = func(_ context.Context, cmd *user.UpdateUserCommand) error {
		if cmd.OrgID != nil {
			activeOrg = *cmd.OrgID
		}
		return nil
	}

	orgSvc := orgtest.NewOrgServiceFake()
	orgSvc.ExpectedUserOrgDTO = []*org.UserOrgDTO{
		{OrgID: currentOrg, Name: "current"},
		{OrgID: targetOrg, Name: "target"},
	}

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = setting.NewCfg()
		hs.log = log.New("session-get-test")
		hs.userService = userSvc
		hs.orgService = orgSvc
	})
	server.HttpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	viewer := &user.SignedInUser{UserID: viewerID, OrgID: currentOrg, Login: "viewer"}
	req := webtest.RequestWithSignedInUser(server.NewGetRequest("/profile/switch-org/2"), viewer)
	res, err := server.Send(req)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, res.Body.Close())
	}()

	require.Equal(t, currentOrg, activeOrg)
}

func clearedSessionCookies(res *http.Response, names ...string) []string {
	var cleared []string
	for _, line := range res.Header.Values("Set-Cookie") {
		for _, name := range names {
			if strings.HasPrefix(line, name+"=") {
				cleared = append(cleared, line)
			}
		}
	}
	return cleared
}
