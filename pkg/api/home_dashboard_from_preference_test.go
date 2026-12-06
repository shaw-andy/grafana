package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	preferences "github.com/grafana/grafana/apps/preferences/pkg/apis/preferences/v1"
	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/response"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/preference/prefapi"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

func TestGetHomeDashboard_RedirectsToPreferenceUID(t *testing.T) {
	httpReq, err := http.NewRequest(http.MethodGet, "/api/dashboards/home", nil)
	require.NoError(t, err)
	req := &contextmodel.ReqContext{
		SignedInUser: &user.SignedInUser{UserID: 7, OrgID: 1},
		IsSignedIn:   true,
		Context:      &web.Context{Req: httpReq},
	}

	uid := "attacker-dash"
	prefClient := prefapi.NewMockK8sClient(t)
	prefClient.EXPECT().GetMerged(mock.Anything).Return(&preferences.PreferencesSpec{HomeDashboardUID: &uid}, nil)

	dashSvc := dashboards.NewFakeDashboardService(t)
	dashSvc.On("GetDashboard", mock.Anything, mock.MatchedBy(func(q *dashboards.GetDashboardQuery) bool {
		return q != nil && q.UID == uid && q.OrgID == 1
	})).Return(&dashboards.Dashboard{UID: uid, Slug: "attacker"}, nil)

	hs := &HTTPServer{
		Cfg:                  setting.NewCfg(),
		preferenceK8sHandler: prefapi.NewK8sHandler(prefClient, dashSvc, preferences.PreferencesSpec{}),
		DashboardService:     dashSvc,
	}

	res := hs.GetHomeDashboard(req)
	nr, ok := res.(*response.NormalResponse)
	require.True(t, ok)
	require.Equal(t, http.StatusOK, nr.Status())

	var redirect dtos.DashboardRedirect
	require.NoError(t, json.Unmarshal(nr.Body(), &redirect))
	require.Contains(t, redirect.RedirectUri, "/d/"+uid+"/")
}
