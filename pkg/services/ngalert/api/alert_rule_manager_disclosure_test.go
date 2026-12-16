package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

// UpdateAlertRule, ReplaceRuleGroup, and DeleteRuleGroup compare provenance only
// after folder authorization, so they are not covered here.

const (
	disclosureAllowedFolder = "folder-caller-may-delete"
	disclosureSecretFolder  = "folder-caller-cannot-read"
)

func TestDeleteAlertRuleDoesNotDiscloseManagerBeforeFolderAuthorization(t *testing.T) {
	sqlStore, _ := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	logger := log.NewNopLogger()
	folderSvc := foldertest.NewFakeService()
	folderSvc.ExpectedFolders = []*folder.Folder{
		{UID: disclosureAllowedFolder, Title: "Allowed", OrgID: 1},
		{UID: disclosureSecretFolder, Title: "Secret", OrgID: 1},
	}
	dbStore := store.DBstore{
		Cfg:              setting.UnifiedAlertingSettings{BaseInterval: 10 * time.Second},
		FeatureToggles:   featuremgmt.WithFeatures(),
		SQLStore:         sqlStore,
		Logger:           logger,
		FolderService:    folderSvc,
		DashboardService: dashboards.NewFakeDashboardService(t),
		Bus:              bus.ProvideBus(tracing.InitializeTracerForTest()),
	}
	ac := acimpl.ProvideAccessControlTest()
	rules := provisioning.NewAlertRuleService(
		dbStore,
		dbStore,
		folderSvc,
		allowQuotaChecker{},
		&provisioning.NopTransactionManager{},
		60,
		10,
		100,
		logger,
		&provisioning.NotificationSettingsValidatorProviderFake{},
		ngaccesscontrol.NewRuleService(ac),
		provisioning.NoopRuleMutationValidator{},
	)
	srv := &ProvisioningSrv{log: logger, alertRules: rules}
	api := &API{AccessControl: ac}
	caller := folderLimitedCaller(1, disclosureAllowedFolder)

	cases := []struct {
		name              string
		kind              utils.ManagerKind
		disableProvenance bool
	}{
		{name: "terraform manager", kind: utils.ManagerKindTerraform},
		{name: "repository manager", kind: utils.ManagerKindRepo},
		{name: "file provisioning manager", kind: utils.ManagerKindClassicFP}, //nolint:staticcheck
		{name: "repository manager when provenance is cleared", kind: utils.ManagerKindRepo, disableProvenance: true},
		{name: "terraform manager when provenance is cleared", kind: utils.ManagerKindTerraform, disableProvenance: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := insertSecretRule(t, dbStore, disclosureSecretFolder)
			manager := utils.ManagerProperties{Kind: tc.kind, Identity: "owner-" + string(tc.kind)}
			require.NoError(t, dbStore.SetManagerProperties(context.Background(), rule, rule.OrgID, manager))

			_, _, readErr := rules.GetAlertRule(context.Background(), caller, rule.UID)
			require.Error(t, readErr, "caller must not already be able to read the rule")
			require.NotContains(t, publicErrorText(readErr), string(tc.kind))
			require.NotContains(t, publicErrorText(readErr), manager.Identity)

			body := deleteThroughProvisioningRoute(t, api, srv, caller, rule.UID, tc.disableProvenance)
			require.NotContains(t, body, string(tc.kind), "response disclosed the stored manager kind")
			require.NotContains(t, body, manager.Identity, "response disclosed the stored manager identity")

			stored, err := dbStore.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{
				UID:   rule.UID,
				OrgID: rule.OrgID,
			})
			require.NoError(t, err)
			require.Equal(t, rule.UID, stored.UID)
			require.Equal(t, disclosureSecretFolder, stored.NamespaceUID)

			got, err := dbStore.GetManagerProperties(context.Background(), rule, rule.OrgID)
			require.NoError(t, err)
			require.Equal(t, tc.kind, got.Kind)
			require.Equal(t, manager.Identity, got.Identity)
		})
	}
}

func folderLimitedCaller(orgID int64, allowedFolder string) *user.SignedInUser {
	scope := folder.ScopeFoldersProvider.GetResourceScopeUID(allowedFolder)
	return &user.SignedInUser{
		UserID:  1,
		UserUID: "folder-limited-caller",
		OrgID:   orgID,
		Permissions: map[int64]map[string][]string{
			orgID: {
				accesscontrol.ActionAlertingRuleDelete:            {scope},
				accesscontrol.ActionAlertingRuleRead:              {scope},
				folder.ActionFoldersRead:                          {scope},
				accesscontrol.ActionAlertingProvisioningSetStatus: {""},
			},
		},
	}
}

func insertSecretRule(t *testing.T, dbStore store.DBstore, folderUID string) *models.AlertRule {
	t.Helper()
	orgID := int64(1)
	inserter := &user.SignedInUser{UserID: 2, UserUID: "rule-owner", OrgID: orgID}
	inserted, err := dbStore.InsertAlertRules(context.Background(), models.NewUserUID(inserter), []models.InsertRule{{
		AlertRule: models.AlertRule{
			OrgID:     orgID,
			Title:     "secret-rule-" + folderUID,
			Condition: "A",
			Data: []models.AlertQuery{{
				RefID: "A",
				Model: []byte(`{"datasourceUid":"__expr__","type":"math","expression":"2 + 2 > 1"}`),
				RelativeTimeRange: models.RelativeTimeRange{
					From: models.Duration(5 * time.Hour),
					To:   models.Duration(3 * time.Hour),
				},
			}},
			IntervalSeconds: 60,
			NamespaceUID:    folderUID,
			RuleGroup:       "secret-group-" + folderUID,
			NoDataState:     models.NoData,
			ExecErrState:    models.AlertingErrState,
		},
	}})
	require.NoError(t, err)
	require.NotEmpty(t, inserted)
	rule, err := dbStore.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{
		UID:   inserted[0].UID,
		OrgID: orgID,
	})
	require.NoError(t, err)
	return rule
}

// deleteThroughProvisioningRoute runs the delete route's access-control middleware
// and, only when that middleware accepts the caller, the delete handler.
func deleteThroughProvisioningRoute(t *testing.T, api *API, srv *ProvisioningSrv, caller *user.SignedInUser, uid string, disableProvenance bool) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/provisioning/alert-rules/"+uid, nil)
	if disableProvenance {
		req.Header.Set(disableProvenanceHeaderName, "true")
	}
	rec := httptest.NewRecorder()
	reqCtx := &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodDelete, rec),
		},
		SignedInUser: caller,
		Logger:       log.NewNopLogger(),
	}

	guard := api.authorize(http.MethodDelete, "/api/v1/provisioning/alert-rules/{UID}").(func(*contextmodel.ReqContext))
	guard(reqCtx)
	if rec.Body.Len() > 0 {
		return rec.Body.String()
	}

	resp := srv.RouteDeleteAlertRule(reqCtx, uid)
	nr, ok := resp.(*response.NormalResponse)
	require.True(t, ok)
	return string(nr.Body())
}

func publicErrorText(err error) string {
	var grafanaErr errutil.Error
	if errors.As(err, &grafanaErr) {
		encoded, marshalErr := json.Marshal(grafanaErr.Public())
		if marshalErr == nil {
			return string(encoded)
		}
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

type allowQuotaChecker struct{}

func (allowQuotaChecker) CheckQuotaReached(context.Context, quota.TargetSrv, *quota.ScopeParameters) (bool, error) {
	return false, nil
}
