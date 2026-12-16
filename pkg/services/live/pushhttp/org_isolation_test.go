package pushhttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/live"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// Editors are granted live:push. This test calls the push gateway the HTTP
// route calls, then lists streams as a signed-in user in another organization.
func TestLivePushDoesNotLeakAcrossOrganizations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stackID string
	}{
		{name: "without stack id", stackID: ""},
		{name: "with stack id", stackID: "4242"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := livePushConfig(t, tc.stackID)
			grafanaLive, err := live.ProvideService(cfg, routing.NewRouteRegister(), nil, nil, nil, nil,
				&usagestats.UsageStatsMock{T: t}, featuremgmt.WithFeatures(), &dashboards.FakeDashboardService{}, nil)
			require.NoError(t, err)

			nsSync := sync.ProvideNamespaceSync(cfg)
			editor := pushSignedInUser(t, nsSync, 11, 2, org.RoleEditor)
			other := pushSignedInUser(t, nsSync, 21, 3, org.RoleViewer)

			gateway := ProvideService(cfg, grafanaLive)
			reqCtx, rec := pushHTTPContext(t, http.MethodPost, "/api/live/push/probe", strings.NewReader("crossorgprobe value=424242"), editor, map[string]string{":streamId": "probe"})
			gateway.Handle(reqCtx)
			require.Equal(t, http.StatusOK, rec.Code)

			sameOrg := pushSignedInUser(t, nsSync, 12, 2, org.RoleViewer)
			require.Contains(t, pushList(t, grafanaLive, sameOrg), "crossorgprobe")
			require.NotContains(t, pushList(t, grafanaLive, other), "crossorgprobe")
		})
	}
}

func livePushConfig(t *testing.T, stackID string) *setting.Cfg {
	t.Helper()
	body := "app_mode = development\n\n[server]\nroot_url = http://localhost:3000/\n\n[live]\nmax_connections = 100\n"
	if stackID != "" {
		body += "\n[environment]\nstack_id = " + stackID + "\n"
	}
	cfg, err := setting.NewCfgFromBytes([]byte(body))
	require.NoError(t, err)
	return cfg
}

func pushSignedInUser(t *testing.T, nsSync *sync.NamespaceSync, userID, orgID int64, role org.RoleType) *user.SignedInUser {
	t.Helper()
	ident := &authn.Identity{
		ID:       strconv.FormatInt(userID, 10),
		UID:      "uid-" + strconv.FormatInt(userID, 10),
		Type:     claims.TypeUser,
		OrgID:    orgID,
		OrgRoles: map[int64]org.RoleType{orgID: role},
		Login:    "user-" + strconv.FormatInt(userID, 10),
	}
	require.NoError(t, nsSync.SyncNamespace(context.Background(), ident, nil))
	return ident.SignedInUser()
}

func pushHTTPContext(t *testing.T, method, target string, body io.Reader, signedIn *user.SignedInUser, params map[string]string) (*contextmodel.ReqContext, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if params != nil {
		req = web.SetURLParams(req, params)
	}
	rec := httptest.NewRecorder()
	return &contextmodel.ReqContext{
		Context:      &web.Context{Req: req, Resp: web.NewResponseWriter(method, rec)},
		SignedInUser: signedIn,
		IsSignedIn:   true,
		Logger:       log.New("live-push-test"),
	}, rec
}

func pushList(t *testing.T, grafanaLive *live.GrafanaLive, signedIn *user.SignedInUser) string {
	t.Helper()
	reqCtx, rec := pushHTTPContext(t, http.MethodGet, "/api/live/list", nil, signedIn, nil)
	grafanaLive.HandleListHTTP(reqCtx).WriteTo(reqCtx)
	require.Equal(t, http.StatusOK, rec.Code)
	return rec.Body.String()
}
