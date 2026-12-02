package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/accesscontrol"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/web/webtest"
)

func TestChangeActiveOrgRejectsRenderCalls(t *testing.T) {
	const userID, homeOrgID, targetOrgID = int64(1), int64(1), int64(2)

	routes := []struct {
		name          string
		method        string
		url           string
		allowedStatus int
	}{
		{name: "profile switch-org", method: http.MethodGet, url: "/profile/switch-org/2", allowedStatus: http.StatusFound},
		{name: "signed in user using", method: http.MethodPost, url: "/api/user/using/2", allowedStatus: http.StatusOK},
		{name: "admin user using", method: http.MethodPost, url: "/api/users/1/using/2", allowedStatus: http.StatusOK},
	}

	for _, route := range routes {
		for _, isRenderCall := range []bool{true, false} {
			name := route.name
			if isRenderCall {
				name += " via render key"
			}
			t.Run(name, func(t *testing.T) {
				var updates []*user.UpdateUserCommand
				server := SetupAPITestServer(t, func(hs *HTTPServer) {
					hs.userService = &usertest.FakeUserService{
						UpdateFn: func(_ context.Context, cmd *user.UpdateUserCommand) error {
							updates = append(updates, cmd)
							return nil
						},
					}
					hs.orgService = &orgtest.FakeOrgService{
						ExpectedUserOrgDTO: []*org.UserOrgDTO{{OrgID: homeOrgID}, {OrgID: targetOrgID}},
					}
				})

				signedIn := authedUserWithPermissions(userID, homeOrgID, []accesscontrol.Permission{
					{Action: accesscontrol.ActionUsersWrite, Scope: accesscontrol.ScopeGlobalUsersAll},
				})
				req := webtest.RequestWithWebContext(server.NewRequest(route.method, route.url, nil), &contextmodel.ReqContext{
					SignedInUser: signedIn,
					IsSignedIn:   true,
					IsRenderCall: isRenderCall,
				})

				client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				res, err := client.Do(req)
				require.NoError(t, err)
				require.NoError(t, res.Body.Close())

				if isRenderCall {
					assert.Equal(t, http.StatusForbidden, res.StatusCode)
					assert.Empty(t, updates)
					return
				}
				assert.Equal(t, route.allowedStatus, res.StatusCode)
				require.Len(t, updates, 1)
				require.NotNil(t, updates[0].OrgID)
				assert.Equal(t, targetOrgID, *updates[0].OrgID)
			})
		}
	}
}
