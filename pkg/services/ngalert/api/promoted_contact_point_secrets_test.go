package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	acmock "github.com/grafana/grafana/pkg/services/accesscontrol/mock"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// placeholderContactPointSecret is an obvious stand-in for a webhook credential.
const placeholderContactPointSecret = "PLACEHOLDER_CONTACT_POINT_SECRET"

const promotedWebhookAlertmanagerConfig = `
route:
  receiver: imported-webhook
receivers:
  - name: imported-webhook
    webhook_configs:
      - url: https://alerts.example.test/hook
        http_config:
          basic_auth:
            username: alert-bot
            password: PLACEHOLDER_CONTACT_POINT_SECRET
`

// alertmanagerWithoutExternalSync delegates to a real MultiOrgAlertmanager.
// This test process has no apiserver client, so the production sync check cannot
// report "not configured". The wrapper returns that result and leaves promotion
// and configuration reads on the real alertmanager.
type alertmanagerWithoutExternalSync struct {
	*notifier.MultiOrgAlertmanager
}

func (alertmanagerWithoutExternalSync) IsExternalAMSyncConfiguredForOrg(context.Context, int64) (bool, error) {
	return false, nil
}

func TestPromotedImportDoesNotDiscloseContactPointSecrets(t *testing.T) {
	mam := notifier.NewTestMultiOrgAlertmanager(t)
	ac := acmock.New()
	ft := featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI)
	convertSrv := NewConvertPrometheusSrv(
		&setting.UnifiedAlertingSettings{},
		log.NewNopLogger(),
		nil,
		nil,
		nil,
		ft,
		alertmanagerWithoutExternalSync{MultiOrgAlertmanager: mam},
		ngaccesscontrol.NewAlertmanagerImportsAccess(ac),
		fakeRulerSyncChecker{},
	)
	alertmanagerSrv := AlertmanagerSrv{mam: mam}

	importer := &user.SignedInUser{
		OrgID: 1,
		Permissions: map[int64]map[string][]string{
			1: {
				accesscontrol.ActionAlertingAlertmanagerImportsCreate: nil,
				accesscontrol.ActionAlertingReceiversCreate:           nil,
				accesscontrol.ActionAlertingManagedRoutesCreate:       nil,
			},
		},
	}
	historyReader := &user.SignedInUser{
		OrgID: 1,
		Permissions: map[int64]map[string][]string{
			1: {
				accesscontrol.ActionAlertingNotificationsConfigHistoryRead: nil,
			},
		},
	}

	api := &API{AccessControl: ac}
	require.NotEqual(t, http.StatusForbidden, authorizeStatus(t, api, http.MethodPost, "/api/convert/api/v1/alerts", importer))

	importCtx := requestCtx(http.MethodPost, "/api/convert/api/v1/alerts", importer)
	importCtx.Req.Header.Set(configIdentifierHeader, "import-with-secret")
	importCtx.Req.Header.Set(promoteHeader, "true")
	importResp := convertSrv.RouteConvertPrometheusPostAlertmanagerConfig(importCtx, apimodels.AlertmanagerUserConfig{
		AlertmanagerConfig: promotedWebhookAlertmanagerConfig,
	})
	require.Equal(t, http.StatusAccepted, importResp.Status())
	require.NotContains(t, string(importResp.Body()), placeholderContactPointSecret)

	for _, path := range []string{
		"/api/alertmanager/grafana/config/api/v1/alerts",
		"/api/alertmanager/grafana/config/history",
	} {
		require.NotEqual(t, http.StatusForbidden, authorizeStatus(t, api, http.MethodGet, path, historyReader), path)
	}

	historyCtx := requestCtx(http.MethodGet, "/api/alertmanager/grafana/config/history?limit=10", historyReader)
	historyResp := alertmanagerSrv.RouteGetAlertingConfigHistory(historyCtx)
	require.Equal(t, http.StatusOK, historyResp.Status())
	require.NotContains(t, string(historyResp.Body()), placeholderContactPointSecret,
		"configuration history response included the promoted contact point secret")

	configCtx := requestCtx(http.MethodGet, "/api/alertmanager/grafana/config/api/v1/alerts", historyReader)
	configResp := alertmanagerSrv.RouteGetAlertingConfig(configCtx)
	require.Equal(t, http.StatusOK, configResp.Status())
	require.NotContains(t, string(configResp.Body()), placeholderContactPointSecret,
		"configuration response included the promoted contact point secret")

	// A caller without configuration history read is not the history reader this finding describes.
	outsider := &user.SignedInUser{OrgID: 1, Permissions: map[int64]map[string][]string{1: {}}}
	require.Equal(t, http.StatusForbidden, authorizeStatus(t, api, http.MethodGet, "/api/alertmanager/grafana/config/history", outsider))
}

func requestCtx(method, target string, usr *user.SignedInUser) *contextmodel.ReqContext {
	req := httptest.NewRequest(method, target, nil)
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(method, httptest.NewRecorder()),
		},
		SignedInUser: usr,
		Logger:       log.NewNopLogger(),
	}
}

func authorizeStatus(t *testing.T, api *API, method, path string, usr *user.SignedInUser) int {
	t.Helper()
	rc := requestCtx(method, path, usr)
	handler := api.authorize(method, path).(func(*contextmodel.ReqContext))
	handler(rc)
	return rc.Resp.Status()
}
