package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/datasources"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	disclosureOrgID         int64 = 7
	disclosureDatasourceUID       = "disclosure-ds"
	disclosureWritableUID         = "writablefolderuid"
	disclosureSecretUID           = "secretfolderuid"
	disclosureSecretRuleUID       = "secretruleuid"
	disclosureWritableTitle       = "writable-namespace"
	disclosureTargetGroup         = "imported-group"
)

// TestFolderUIDNotDisclosed locks the client-visible outcome of choosing another
// folder's alert rule UID. A caller who can write rules in one folder must not
// learn the folder UID of a rule they cannot read, and the hidden rule must stay
// where it is. The tests fail while the org-wide UID lookup reports that folder.
func TestFolderUIDNotDisclosed(t *testing.T) {
	t.Run("prometheus import", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, true, map[string]string{
			":NamespaceTitle": disclosureWritableTitle,
		})
		req.Req.URL.Path = "/api/convert/prometheus/config/v1/rules/" + disclosureWritableTitle
		requireRouteAllows(t, http.MethodPost, "/api/convert/prometheus/config/v1/rules/{NamespaceTitle}", req)
		requireRouteAllows(t, http.MethodPost, "/api/convert/api/prom/rules/{NamespaceTitle}", disclosureRequest(t, true, nil))
		requireRouteAllows(t, http.MethodPost, "/api/convert/prometheus/config/v1/rules", disclosureRequest(t, true, nil))
		requireRouteAllows(t, http.MethodPost, "/api/convert/api/prom/rules", disclosureRequest(t, true, nil))

		denied := disclosureRequest(t, false, nil)
		denied.Req.URL.Path = "/api/convert/prometheus/config/v1/rules"
		requireRouteDenies(t, http.MethodPost, "/api/convert/prometheus/config/v1/rules", denied)

		srv := newDisclosureConvertService(t, ruleStore)
		forDuration := model.Duration(time.Minute)
		resp := srv.RouteConvertPrometheusPostRuleGroup(req, disclosureWritableTitle, apimodels.PrometheusRuleGroup{
			Name:     disclosureTargetGroup,
			Interval: model.Duration(time.Minute),
			Rules: []apimodels.PrometheusRule{{
				Alert:  "chosen-uid",
				Expr:   "up == 0",
				For:    &forDuration,
				Labels: map[string]string{"__grafana_alert_rule_uid__": disclosureSecretRuleUID},
			}},
		})

		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})

	t.Run("ruler group write", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, false, map[string]string{":Namespace": disclosureWritableUID})
		req.Req.URL.Path = "/api/ruler/grafana/api/v1/rules/" + disclosureWritableUID
		requireRouteAllows(t, http.MethodPost, "/api/ruler/grafana/api/v1/rules/{Namespace}", req)

		forDuration := model.Duration(time.Minute)
		resp := createService(ruleStore, nil).RoutePostNameRulesConfig(req, apimodels.PostableRuleGroupConfig{
			Name:     disclosureTargetGroup,
			Interval: model.Duration(time.Minute),
			Rules: []apimodels.PostableExtendedRuleNode{{
				ApiRuleNode: &apimodels.ApiRuleNode{For: &forDuration},
				GrafanaManagedAlert: &apimodels.PostableGrafanaRule{
					Title:        "chosen-uid",
					Condition:    "A",
					Data:         []apimodels.AlertQuery{disclosureQuery()},
					UID:          disclosureSecretRuleUID,
					NoDataState:  apimodels.NoData,
					ExecErrState: apimodels.ErrorErrState,
				},
			}},
		}, disclosureWritableUID)

		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})

	t.Run("ruler get by uid", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, false, map[string]string{":RuleUID": disclosureSecretRuleUID})
		req.Req.URL.Path = "/api/ruler/grafana/api/v1/rule/" + disclosureSecretRuleUID
		requireRouteAllows(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/{RuleUID}", req)

		resp := createService(ruleStore, nil).RouteGetRuleByUID(req, disclosureSecretRuleUID)
		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})

	t.Run("ruler get versions by uid", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, false, map[string]string{":RuleUID": disclosureSecretRuleUID})
		req.Req.URL.Path = "/api/ruler/grafana/api/v1/rule/" + disclosureSecretRuleUID + "/versions"
		requireRouteAllows(t, http.MethodGet, "/api/ruler/grafana/api/v1/rule/{RuleUID}/versions", req)

		resp := createService(ruleStore, nil).RouteGetRuleVersionsByUID(req, disclosureSecretRuleUID)
		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})

	t.Run("provisioning update", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, true, map[string]string{":UID": disclosureSecretRuleUID})
		req.Req.Header.Set(disableProvenanceHeaderName, "true")
		req.Req.URL.Path = "/api/v1/provisioning/alert-rules/" + disclosureSecretRuleUID
		requireRouteAllows(t, http.MethodPut, "/api/v1/provisioning/alert-rules/{UID}", req)

		resp := newDisclosureProvisioningService(t, ruleStore).RoutePutAlertRule(req, disclosureProvisionedRule(), disclosureSecretRuleUID)
		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})

	t.Run("provisioning delete", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, true, map[string]string{":UID": disclosureSecretRuleUID})
		req.Req.Header.Set(disableProvenanceHeaderName, "true")
		req.Req.URL.Path = "/api/v1/provisioning/alert-rules/" + disclosureSecretRuleUID
		requireRouteAllows(t, http.MethodDelete, "/api/v1/provisioning/alert-rules/{UID}", req)

		denied := disclosureRequest(t, false, map[string]string{":UID": disclosureSecretRuleUID})
		denied.Req.URL.Path = req.Req.URL.Path
		requireRouteDenies(t, http.MethodDelete, "/api/v1/provisioning/alert-rules/{UID}", denied)

		resp := newDisclosureProvisioningService(t, ruleStore).RouteDeleteAlertRule(req, disclosureSecretRuleUID)
		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})

	t.Run("provisioning group replace", func(t *testing.T) {
		ruleStore, hidden := newDisclosureFixture(t)
		req := disclosureRequest(t, true, map[string]string{
			":FolderUID": disclosureWritableUID,
			":Group":     disclosureTargetGroup,
		})
		req.Req.Header.Set(disableProvenanceHeaderName, "true")
		req.Req.URL.Path = "/api/v1/provisioning/folder/" + disclosureWritableUID + "/rule-groups/" + disclosureTargetGroup
		requireRouteAllows(t, http.MethodPut, "/api/v1/provisioning/folder/{FolderUID}/rule-groups/{Group}", req)

		resp := newDisclosureProvisioningService(t, ruleStore).RoutePutAlertRuleGroup(req, apimodels.AlertRuleGroup{
			Title:     disclosureTargetGroup,
			FolderUID: disclosureWritableUID,
			Interval:  60,
			Rules:     []apimodels.ProvisionedAlertRule{disclosureProvisionedRule()},
		}, disclosureWritableUID, disclosureTargetGroup)
		assertHiddenFolderNotDisclosed(t, ruleStore, hidden, resp.Status(), resp.Body())
	})
}

func newDisclosureFixture(t *testing.T) (*fakes.RuleStore, *ngmodels.AlertRule) {
	t.Helper()

	ruleStore := fakes.NewRuleStore(t)
	writable := &folder.Folder{
		UID:   disclosureWritableUID,
		Title: disclosureWritableTitle,
		OrgID: disclosureOrgID,
	}
	ruleStore.Folders[disclosureOrgID] = []*folder.Folder{writable}

	hidden := ngmodels.RuleGen.With(
		ngmodels.RuleGen.WithOrgID(disclosureOrgID),
		ngmodels.RuleGen.WithNamespaceUID(disclosureSecretUID),
		ngmodels.RuleGen.WithUID(disclosureSecretRuleUID),
		ngmodels.RuleGen.WithGroupName("hidden-group"),
	).GenerateRef()
	hidden.NotificationSettings = nil
	hidden.Title = "hidden-rule"
	hidden.IntervalSeconds = 60
	ruleStore.PutRule(t.Context(), hidden)
	ruleStore.RecordedOps = nil
	return ruleStore, hidden
}

func newDisclosureConvertService(t *testing.T, ruleStore *fakes.RuleStore) *ConvertPrometheusSrv {
	t.Helper()

	quotas := &provisioning.MockQuotaChecker{}
	quotas.EXPECT().LimitOK()
	folderSvc := foldertest.NewFakeService()
	folderSvc.AddFolder(&folder.Folder{UID: disclosureWritableUID, Title: disclosureWritableTitle, OrgID: disclosureOrgID})

	alertRules := provisioning.NewAlertRuleService(
		ruleStore,
		fakes.NewFakeProvisioningStore(),
		folderSvc,
		quotas,
		&provisioning.NopTransactionManager{},
		60,
		10,
		100,
		log.New("test"),
		&provisioning.NotificationSettingsValidatorProviderFake{},
		accesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		provisioning.NoopRuleMutationValidator{},
	)

	dsCache := &dsfakes.FakeCacheService{DataSources: []*datasources.DataSource{{
		UID:  disclosureDatasourceUID,
		Type: datasources.DS_PROMETHEUS,
	}}}
	cfg := &setting.UnifiedAlertingSettings{
		BaseInterval:                  10 * time.Second,
		DefaultRuleEvaluationInterval: time.Minute,
	}
	return NewConvertPrometheusSrv(cfg, log.New("test"), ruleStore, dsCache, alertRules, featuremgmt.WithFeatures(), nil, nil, fakeRulerSyncChecker{})
}

func newDisclosureProvisioningService(t *testing.T, ruleStore *fakes.RuleStore) *ProvisioningSrv {
	t.Helper()

	quotas := &provisioning.MockQuotaChecker{}
	quotas.EXPECT().LimitOK()
	folderSvc := foldertest.NewFakeService()
	folderSvc.AddFolder(&folder.Folder{UID: disclosureWritableUID, Title: disclosureWritableTitle, OrgID: disclosureOrgID})

	alertRules := provisioning.NewAlertRuleService(
		ruleStore,
		fakes.NewFakeProvisioningStore(),
		folderSvc,
		quotas,
		ruleStore,
		60,
		10,
		100,
		log.New("test"),
		&provisioning.NotificationSettingsValidatorProviderFake{},
		accesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		provisioning.NoopRuleMutationValidator{},
	)
	return &ProvisioningSrv{
		log:            log.New("test"),
		alertRules:     alertRules,
		folderSvc:      folderSvc,
		featureManager: featuremgmt.WithFeatures(),
	}
}

func disclosureRequest(t *testing.T, provenance bool, params map[string]string) *contextmodel.ReqContext {
	t.Helper()

	req := createRequestContextWithPerms(disclosureOrgID, disclosurePermissions(provenance), params)
	req.Logger = log.New("test")
	req.Req.Header.Set(datasourceUIDHeader, disclosureDatasourceUID)
	if req.Req.URL.Path == "" {
		req.Req.URL.Path = "/api/test"
	}
	return req
}

func disclosurePermissions(provenance bool) map[int64]map[string][]string {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(disclosureWritableUID)
	dsScope := datasources.ScopeProvider.GetResourceScopeUID(disclosureDatasourceUID)
	perms := map[string][]string{
		folder.ActionFoldersRead:    {scope},
		folder.ActionFoldersWrite:   {scope},
		ac.ActionAlertingRuleRead:   {scope},
		ac.ActionAlertingRuleCreate: {scope},
		ac.ActionAlertingRuleUpdate: {scope},
		ac.ActionAlertingRuleDelete: {scope},
		datasources.ActionQuery:     {dsScope},
	}
	if provenance {
		perms[ac.ActionAlertingProvisioningSetStatus] = []string{""}
	}
	return map[int64]map[string][]string{disclosureOrgID: perms}
}

func disclosureQuery() apimodels.AlertQuery {
	return apimodels.AlertQuery{
		RefID:             "A",
		DatasourceUID:     disclosureDatasourceUID,
		RelativeTimeRange: apimodels.RelativeTimeRange{From: 600, To: 0},
		Model:             json.RawMessage(`{"refId":"A"}`),
	}
}

func disclosureProvisionedRule() apimodels.ProvisionedAlertRule {
	return apimodels.ProvisionedAlertRule{
		UID:          disclosureSecretRuleUID,
		FolderUID:    disclosureWritableUID,
		RuleGroup:    disclosureTargetGroup,
		Title:        "chosen-uid",
		Condition:    "A",
		Data:         []apimodels.AlertQuery{disclosureQuery()},
		NoDataState:  apimodels.NoData,
		ExecErrState: apimodels.ErrorErrState,
		For:          model.Duration(time.Minute),
	}
}

func requireRouteAllows(t *testing.T, method, path string, req *contextmodel.ReqContext) {
	t.Helper()

	before := req.Resp.Status()
	invokeAuthorize(method, path, req)
	require.Equalf(t, before, req.Resp.Status(), "route %s %s rejected a folder editor: status %d", method, path, req.Resp.Status())
}

func requireRouteDenies(t *testing.T, method, path string, req *contextmodel.ReqContext) {
	t.Helper()

	req.IsSignedIn = true
	invokeAuthorize(method, path, req)
	require.Equal(t, http.StatusForbidden, req.Resp.Status(), "route %s %s allowed a caller missing provenance permission", method, path)
}

func invokeAuthorize(method, path string, req *contextmodel.ReqContext) {
	handler := (&API{AccessControl: acimpl.ProvideAccessControl(featuremgmt.WithFeatures())}).authorize(method, path)
	handler.(func(*contextmodel.ReqContext))(req)
}

func assertHiddenFolderNotDisclosed(t *testing.T, ruleStore *fakes.RuleStore, hidden *ngmodels.AlertRule, status int, body []byte) {
	t.Helper()

	require.NotContainsf(t, string(body), disclosureSecretUID, "status %d disclosed hidden folder UID: %s", status, body)
	require.NotContainsf(t, string(body), "folders:uid:"+disclosureSecretUID, "status %d disclosed hidden folder scope: %s", status, body)
	assertNoCrossFolderLookup(t, ruleStore)
	assertHiddenRuleUntouched(t, ruleStore, hidden)
}

func assertNoCrossFolderLookup(t *testing.T, ruleStore *fakes.RuleStore) {
	t.Helper()

	for _, op := range ruleStore.RecordedOps {
		switch q := op.(type) {
		case ngmodels.GetAlertRulesGroupByRuleUIDQuery:
			require.NotEqualf(t, disclosureSecretRuleUID, q.UID, "looked up hidden rule by UID across the organization")
		case ngmodels.GetAlertRuleByUIDQuery:
			require.NotEqualf(t, disclosureSecretRuleUID, q.UID, "looked up hidden rule by UID across the organization")
		case ngmodels.ListAlertRulesQuery:
			for _, uid := range q.RuleUIDs {
				require.NotEqualf(t, disclosureSecretRuleUID, uid, "listed hidden rule by UID outside its folder")
			}
			for _, ns := range q.NamespaceUIDs {
				require.NotEqualf(t, disclosureSecretUID, ns, "listed rules in the hidden folder")
			}
		}
	}
}

func assertHiddenRuleUntouched(t *testing.T, ruleStore *fakes.RuleStore, hidden *ngmodels.AlertRule) {
	t.Helper()

	var stored *ngmodels.AlertRule
	for _, rule := range ruleStore.Rules[disclosureOrgID] {
		if rule.UID == disclosureSecretRuleUID {
			stored = rule
			break
		}
	}
	require.NotNil(t, stored, "hidden rule was removed")
	require.Equal(t, disclosureSecretUID, stored.NamespaceUID)
	require.Equal(t, hidden.Title, stored.Title)
	require.Equal(t, "hidden-group", stored.RuleGroup)
}
