package notifier

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	alertingNotify "github.com/grafana/alerting/notify"

	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

const (
	promoteOrgID    = int64(1)
	promoteImportID = "imported-am"
	allowedRuleUID  = "allowed-rule"
	hiddenAlertName = "HideThisAlert"
)

// importedConfigWithHiddenInhibitRule is a valid Alertmanager document whose
// inhibit rule silences alerts named hiddenAlertName. Promotion merges that
// rule into the main configuration under a different UID than allowedRuleUID.
func importedConfigWithHiddenInhibitRule() v1.ExtraConfiguration {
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

// promotePermissions are the grants AuthorizePromote requires besides a
// correctly scoped inhibition-rule write: receivers create, managed-route
// create, and read/write/delete/create on this one import. inhibitionScope is
// the only inhibition-rule write scope the caller holds.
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
		OrgID:   promoteOrgID,
		OrgRole: org.RoleNone,
		Permissions: map[int64]map[string][]string{
			promoteOrgID: accesscontrol.GroupScopesByAction(perms),
		},
	}
}

func newPromoteAccess(t *testing.T) *ngac.AlertmanagerImportsAccess {
	t.Helper()
	return ngac.NewAlertmanagerImportsAccess(acimpl.ProvideAccessControlTest())
}

func seedAllowedInhibitionRule(t *testing.T, mam *MultiOrgAlertmanager) {
	t.Helper()
	ctx := context.Background()
	raw, err := mam.configStore.GetLatestAlertmanagerConfiguration(ctx, promoteOrgID)
	require.NoError(t, err)
	cfg, err := Load([]byte(raw.AlertmanagerConfiguration))
	require.NoError(t, err)
	if cfg.InhibitionRules == nil {
		cfg.InhibitionRules = map[v1.ResourceUID]v1.InhibitionRule{}
	}
	// The caller is granted write on this rule only. It is a different object
	// from the inhibit rule the import adds.
	cfg.InhibitionRules[allowedRuleUID] = v1.NewInhibitionRule(
		allowedRuleUID,
		[]v1.Matcher{v1.NewMatcher(v1.MatcherEqual, "alertname", "AllowedSource")},
		[]v1.Matcher{v1.NewMatcher(v1.MatcherEqual, "alertname", "AllowedTarget")},
		[]string{"instance"},
		models.ProvenanceNone,
	)
	blob, err := legacy_storage.SerializeAlertmanagerConfig(*cfg)
	require.NoError(t, err)
	require.NoError(t, mam.configStore.SaveAlertmanagerConfiguration(ctx, &models.SaveAlertmanagerConfigurationCmd{
		AlertmanagerConfiguration: string(blob),
		OrgID:                     promoteOrgID,
		ConfigurationVersion:      "v1",
	}))
}

func loadOrgConfig(t *testing.T, mam *MultiOrgAlertmanager) *v1.AMConfigV1 {
	t.Helper()
	raw, err := mam.configStore.GetLatestAlertmanagerConfiguration(context.Background(), promoteOrgID)
	require.NoError(t, err)
	cfg, err := Load([]byte(raw.AlertmanagerConfiguration))
	require.NoError(t, err)
	return cfg
}

func configSilencesAlert(t *testing.T, cfg *v1.AMConfigV1, alertName string) bool {
	t.Helper()
	notif, err := PostableAPIConfigToNotificationsConfiguration(*cfg, alertingNotify.DynamicLimits{})
	require.NoError(t, err)
	body, err := json.Marshal(notif.InhibitRules)
	require.NoError(t, err)
	return strings.Contains(string(body), alertName)
}

func TestPromoteExtraConfiguration_SingleInhibitionRuleWrite(t *testing.T) {
	// RouteConvertPrometheusPromoteAlertmanagerConfig calls PromoteExtraConfiguration
	// after the import API feature flag check. This test starts at that call.
	singleRule := models.ScopeInhibitionRulesProvider.GetResourceScopeUID(allowedRuleUID)

	t.Run("does not merge imported inhibit rules", func(t *testing.T) {
		mam := setupMam(t, nil)
		ctx := context.Background()
		require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(ctx))
		seedAllowedInhibitionRule(t, mam)
		_, err := mam.SaveAndApplyExtraConfiguration(ctx, promoteOrgID, &user.SignedInUser{OrgID: promoteOrgID}, noopExtraConfigAuthz{}, importedConfigWithHiddenInhibitRule(), false, false, false)
		require.NoError(t, err)

		_, err = mam.PromoteExtraConfiguration(ctx, promoteOrgID, promoteUser(promotePermissions(singleRule)...), newPromoteAccess(t), promoteImportID)
		require.Error(t, err)

		cfg := loadOrgConfig(t, mam)
		require.NotEmpty(t, cfg.ExtraConfigs, "promotion must not remove the import when authorization fails")
		require.Contains(t, cfg.InhibitionRules, v1.ResourceUID(allowedRuleUID))
		require.False(t, configSilencesAlert(t, cfg, hiddenAlertName), "imported inhibit rule was copied into the configuration handed to Alertmanager")
	})

	t.Run("wildcard inhibition write merges rules into the applied configuration", func(t *testing.T) {
		mam := setupMam(t, nil)
		ctx := context.Background()
		require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(ctx))
		seedAllowedInhibitionRule(t, mam)
		_, err := mam.SaveAndApplyExtraConfiguration(ctx, promoteOrgID, &user.SignedInUser{OrgID: promoteOrgID}, noopExtraConfigAuthz{}, importedConfigWithHiddenInhibitRule(), false, false, false)
		require.NoError(t, err)

		_, err = mam.PromoteExtraConfiguration(ctx, promoteOrgID, promoteUser(promotePermissions(models.ScopeInhibitionRulesAll)...), newPromoteAccess(t), promoteImportID)
		require.NoError(t, err)

		cfg := loadOrgConfig(t, mam)
		require.Empty(t, cfg.ExtraConfigs)
		require.Contains(t, cfg.InhibitionRules, v1.ResourceUID(allowedRuleUID))
		require.True(t, configSilencesAlert(t, cfg, hiddenAlertName))
	})
}

func TestSaveAndApplyPromote_SingleInhibitionRuleWrite(t *testing.T) {
	// RouteConvertPrometheusPostAlertmanagerConfig calls SaveAndApplyExtraConfiguration
	// with promote=true when X-Grafana-Alerting-Promote is set. The feature flag and
	// the external-sync rejection run before that call; this test starts at the call.
	singleRule := models.ScopeInhibitionRulesProvider.GetResourceScopeUID(allowedRuleUID)

	t.Run("does not persist imported inhibit rules", func(t *testing.T) {
		mam := setupMam(t, nil)
		require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(context.Background()))
		seedAllowedInhibitionRule(t, mam)

		_, err := mam.SaveAndApplyExtraConfiguration(
			context.Background(),
			promoteOrgID,
			promoteUser(promotePermissions(singleRule)...),
			newPromoteAccess(t),
			importedConfigWithHiddenInhibitRule(),
			false,
			false,
			true,
		)
		require.Error(t, err)

		cfg := loadOrgConfig(t, mam)
		require.Empty(t, cfg.ExtraConfigs, "a refused promote must not leave the import saved")
		require.Contains(t, cfg.InhibitionRules, v1.ResourceUID(allowedRuleUID))
		require.False(t, configSilencesAlert(t, cfg, hiddenAlertName))
	})

	t.Run("wildcard inhibition write persists rules into the applied configuration", func(t *testing.T) {
		mam := setupMam(t, nil)
		require.NoError(t, mam.LoadAndSyncAlertmanagersForOrgs(context.Background()))
		seedAllowedInhibitionRule(t, mam)

		_, err := mam.SaveAndApplyExtraConfiguration(
			context.Background(),
			promoteOrgID,
			promoteUser(promotePermissions(models.ScopeInhibitionRulesAll)...),
			newPromoteAccess(t),
			importedConfigWithHiddenInhibitRule(),
			false,
			false,
			true,
		)
		require.NoError(t, err)

		cfg := loadOrgConfig(t, mam)
		require.Empty(t, cfg.ExtraConfigs)
		require.Contains(t, cfg.InhibitionRules, v1.ResourceUID(allowedRuleUID))
		require.True(t, configSilencesAlert(t, cfg, hiddenAlertName))
	})
}
