package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/metrics"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/merge"
	ngfakes "github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	promoteImportID = "imported-am"
	allowedRuleUID  = "allowed-rule"
	promoteRoute    = "/api/convert/api/v1/alerts/{Identifier}/promote"
)

func promotePermissions(inhibitionScope string) []accesscontrol.Permission {
	importScope := models.ScopeAlertmanagerImportsProvider.GetResourceScopeUID(promoteImportID)
	return []accesscontrol.Permission{
		{Action: accesscontrol.ActionAlertingReceiversCreate},
		{Action: accesscontrol.ActionAlertingManagedRoutesCreate},
		{Action: accesscontrol.ActionAlertingAlertmanagerImportsCreate},
		{Action: accesscontrol.ActionAlertingAlertmanagerImportsRead, Scope: importScope},
		{Action: accesscontrol.ActionAlertingAlertmanagerImportsWrite, Scope: importScope},
		{Action: accesscontrol.ActionAlertingAlertmanagerImportsDelete, Scope: importScope},
		{Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite, Scope: inhibitionScope},
	}
}

func promoteUser(perms ...accesscontrol.Permission) *user.SignedInUser {
	return &user.SignedInUser{
		OrgID:   1,
		OrgRole: org.RoleNone,
		Permissions: map[int64]map[string][]string{
			1: accesscontrol.GroupScopesByAction(perms),
		},
	}
}

func hiddenInhibitImport() v1.ExtraConfiguration {
	return v1.ExtraConfiguration{
		Identifier: promoteImportID,
		AlertmanagerConfig: `
route:
  receiver: imported-receiver
receivers:
  - name: imported-receiver
inhibit_rules:
  - source_matchers:
      - alertname = HideThisAlert
    target_matchers:
      - alertname = HideThisAlert
    equal:
      - cluster
`,
	}
}

// allowImportAuthz is only used to stage an import before the caller under test promotes it.
type allowImportAuthz struct{}

func (allowImportAuthz) AuthorizeCreate(context.Context, identity.Requester) error { return nil }
func (allowImportAuthz) AuthorizeUpdate(context.Context, identity.Requester, string) error {
	return nil
}
func (allowImportAuthz) AuthorizeDelete(context.Context, identity.Requester, string) error {
	return nil
}
func (allowImportAuthz) AuthorizePromote(context.Context, identity.Requester, merge.MergeResult) error {
	return nil
}

func setupPromoteMam(t *testing.T) *notifier.MultiOrgAlertmanager {
	t.Helper()
	cfg := &setting.Cfg{
		DataPath: t.TempDir(),
		UnifiedAlerting: setting.UnifiedAlertingSettings{
			AlertmanagerConfigPollInterval: 3 * time.Minute,
			DefaultConfiguration:           promoteDefaultAlertmanagerConfig,
		},
	}
	secretsService := secretsManager.SetupTestService(t, fakes.NewFakeSecretsStore())
	reg := prometheus.NewPedanticRegistry()
	m := metrics.NewNGAlert(reg)
	mam, err := notifier.NewMultiOrgAlertmanager(
		cfg,
		notifier.NewFakeConfigStore(t, map[int64]*models.AlertConfiguration{}),
		notifier.NewFakeOrgStore(t, []int64{1}),
		ngfakes.NewFakeKVStore(t),
		ngfakes.NewFakeProvisioningStore(),
		secretsService.GetDecryptedValue,
		m.GetMultiOrgAlertmanagerMetrics(),
		nil,
		ngfakes.NewFakeReceiverPermissionsService(),
		ngfakes.NewFakeRoutePermissionsService(),
		log.New("test"),
		secretsService,
		featuremgmt.WithFeatures(),
		nil,
		false,
		notifier.NewExternalAMSyncer(nil, nil, cfg, m.GetMultiOrgAlertmanagerMetrics(), log.New("test"), nil, nil, nil),
	)
	require.NoError(t, err)
	require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(context.Background()))
	return mam
}

func promoteRequestContext(usr *user.SignedInUser) *contextmodel.ReqContext {
	req := httptest.NewRequest(http.MethodPost, "/api/convert/api/v1/alerts/"+promoteImportID+"/promote", nil)
	req = web.SetURLParams(req, map[string]string{":Identifier": promoteImportID})
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodPost, httptest.NewRecorder()),
		},
		SignedInUser: usr,
		Logger:       log.New("test"),
		IsSignedIn:   true,
	}
}

func newPromoteHandler(t *testing.T, mam *notifier.MultiOrgAlertmanager) *ConvertPrometheusSrv {
	t.Helper()
	return NewConvertPrometheusSrv(
		&setting.UnifiedAlertingSettings{},
		log.New("test"),
		nil,
		nil,
		nil,
		featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI),
		mam,
		ngac.NewAlertmanagerImportsAccess(acimpl.ProvideAccessControlTest()),
		nil,
	)
}

func TestPromoteRouteMiddleware_SingleInhibitionRuleWriter(t *testing.T) {
	ac := acimpl.ProvideAccessControlTest()
	handler := (&API{AccessControl: ac}).authorize(http.MethodPost, promoteRoute).(func(*contextmodel.ReqContext))

	t.Run("import update and one inhibition rule do not pass the route", func(t *testing.T) {
		importScope := models.ScopeAlertmanagerImportsProvider.GetResourceScopeUID(promoteImportID)
		usr := promoteUser(
			accesscontrol.Permission{Action: accesscontrol.ActionAlertingAlertmanagerImportsWrite, Scope: importScope},
			accesscontrol.Permission{
				Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite,
				Scope:  models.ScopeInhibitionRulesProvider.GetResourceScopeUID(allowedRuleUID),
			},
		)
		rc := promoteRequestContext(usr)
		handler(rc)
		require.Equal(t, http.StatusForbidden, rc.Resp.Status())
	})

	t.Run("route allows a caller who holds the other promote grants and write on one inhibition rule", func(t *testing.T) {
		usr := promoteUser(promotePermissions(models.ScopeInhibitionRulesProvider.GetResourceScopeUID(allowedRuleUID))...)
		rc := promoteRequestContext(usr)
		handler(rc)
		require.Zero(t, rc.Resp.Status())
	})
}

func TestRouteConvertPrometheusPromote_SingleInhibitionRuleWrite(t *testing.T) {
	singleRule := models.ScopeInhibitionRulesProvider.GetResourceScopeUID(allowedRuleUID)

	t.Run("does not promote imported inhibit rules", func(t *testing.T) {
		mam := setupPromoteMam(t)
		ctx := context.Background()
		_, err := mam.SaveAndApplyExtraConfiguration(ctx, 1, &user.SignedInUser{OrgID: 1}, allowImportAuthz{}, hiddenInhibitImport(), false, false, false)
		require.NoError(t, err)

		resp := newPromoteHandler(t, mam).RouteConvertPrometheusPromoteAlertmanagerConfig(
			promoteRequestContext(promoteUser(promotePermissions(singleRule)...)),
			promoteImportID,
		)
		require.Equal(t, http.StatusForbidden, resp.Status())

		stored, err := mam.GetAlertmanagerConfiguration(ctx, 1, false)
		require.NoError(t, err)
		require.NotEmpty(t, stored.ExtraConfigs, "a refused promote must leave the staged import in place")
	})

	t.Run("wildcard inhibition write promotes the import", func(t *testing.T) {
		mam := setupPromoteMam(t)
		ctx := context.Background()
		_, err := mam.SaveAndApplyExtraConfiguration(ctx, 1, &user.SignedInUser{OrgID: 1}, allowImportAuthz{}, hiddenInhibitImport(), false, false, false)
		require.NoError(t, err)

		resp := newPromoteHandler(t, mam).RouteConvertPrometheusPromoteAlertmanagerConfig(
			promoteRequestContext(promoteUser(promotePermissions(models.ScopeInhibitionRulesAll)...)),
			promoteImportID,
		)
		require.Equal(t, http.StatusAccepted, resp.Status())

		stored, err := mam.GetAlertmanagerConfiguration(ctx, 1, false)
		require.NoError(t, err)
		require.Empty(t, stored.ExtraConfigs)
	})
}

const promoteDefaultAlertmanagerConfig = `
{
	"alertmanager_config": {
		"route": {
			"receiver": "grafana-default-email",
			"group_by": ["grafana_folder", "alertname"]
		},
		"receivers": [{
			"name": "grafana-default-email",
			"grafana_managed_receiver_configs": [{
				"uid": "",
				"name": "email receiver",
				"type": "email",
				"disableResolveMessage": false,
				"settings": {"addresses": "<example@example.com>"}
			}]
		}]
	}
}`
