package api

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// sessionCookieName matches conf/defaults.ini login_cookie_name.
const sessionCookieName = "grafana_session"

// recordingAuthn records session termination. A GET that reaches the logout
// route must not call it for the viewer's token.
type recordingAuthn struct {
	authntest.FakeService
	logoutTokens []*usertoken.UserToken
}

func (r *recordingAuthn) Logout(_ context.Context, _ identity.Requester, token *usertoken.UserToken) (*authn.Redirect, error) {
	r.logoutTokens = append(r.logoutTokens, token)
	return &authn.Redirect{URL: "/login"}, nil
}

func TestGETLogoutDoesNotEndSession(t *testing.T) {
	recorder := &recordingAuthn{}
	cfg := setting.NewCfg()
	cfg.LoginCookieName = sessionCookieName

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.log = log.New("session-get-test")
		hs.authnService = recorder
	})
	server.HttpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	viewer := &user.SignedInUser{UserID: 7, OrgID: 1}
	viewerToken := &usertoken.UserToken{Id: 42, UserId: viewer.UserID}
	req := webtest.RequestWithWebContext(server.NewGetRequest("/logout"), &contextmodel.ReqContext{
		SignedInUser: viewer,
		IsSignedIn:   true,
		UserToken:    viewerToken,
	})

	resp, err := server.Send(req)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	})

	require.False(t, sessionCookieCleared(resp), "GET /logout cleared the session cookie")
	require.Empty(t, recorder.logoutTokens, "GET /logout ended the viewer session")
}

func TestGETSwitchOrgDoesNotChangeActiveOrg(t *testing.T) {
	const viewerID int64 = 7
	const currentOrg int64 = 1
	const targetOrg int64 = 2

	var updates []*user.UpdateUserCommand
	userSvc := &usertest.FakeUserService{
		UpdateFn: func(_ context.Context, cmd *user.UpdateUserCommand) error {
			copied := *cmd
			updates = append(updates, &copied)
			return nil
		},
	}
	orgSvc := &orgtest.FakeOrgService{
		ExpectedUserOrgDTO: []*org.UserOrgDTO{
			{OrgID: currentOrg, Name: "current"},
			{OrgID: targetOrg, Name: "target"},
		},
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

	req := webtest.RequestWithSignedInUser(server.NewGetRequest("/profile/switch-org/2"), &user.SignedInUser{
		UserID: viewerID,
		OrgID:  currentOrg,
	})
	resp, err := server.Send(req)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	})

	for _, cmd := range updates {
		require.NotNil(t, cmd.OrgID)
		require.NotEqual(t, targetOrg, *cmd.OrgID, "GET /profile/switch-org changed the viewer's active organization")
		require.Equal(t, viewerID, cmd.UserID, "GET /profile/switch-org updated a different user than the viewer")
	}
	require.Empty(t, updates, "GET /profile/switch-org changed the viewer's active organization")
}

func sessionCookieCleared(resp *http.Response) bool {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == sessionCookieName && (cookie.MaxAge < 0 || cookie.Value == "") {
			return true
		}
	}
	return false
}
