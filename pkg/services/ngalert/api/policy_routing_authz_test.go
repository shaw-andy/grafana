package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

const (
	restrictedPolicyName   = "restricted-policy"
	siblingPolicyName      = "sibling-policy"
	restrictedReceiverName = "restricted-receiver"
	siblingReceiverName    = "sibling-receiver"
	defaultReceiverName    = "default-receiver"
)

// policyRoutingAlertmanagerConfig is the configuration an administrator saved:
// a named policy whose receiver the caller cannot select, and a sibling policy
// the caller can read. Saving a rule must authorize the policy that is persisted.
func policyRoutingAlertmanagerConfig() string {
	return `{
		"alertmanager_config": {
			"route": {"receiver": "` + defaultReceiverName + `"},
			"receivers": [
				{"name": "` + defaultReceiverName + `"},
				{"name": "` + restrictedReceiverName + `"},
				{"name": "` + siblingReceiverName + `"}
			]
		},
		"managed_routes": {
			"` + restrictedPolicyName + `": {"receiver": "` + restrictedReceiverName + `"},
			"` + siblingPolicyName + `": {"receiver": "` + siblingReceiverName + `"}
		}
	}`
}

type staticAlertmanagerConfig struct {
	raw string
}

func (s staticAlertmanagerConfig) GetLatestAlertmanagerConfiguration(context.Context, int64) (*models.AlertConfiguration, error) {
	return &models.AlertConfiguration{AlertmanagerConfiguration: s.raw}, nil
}

func (s staticAlertmanagerConfig) ApplyConfig(context.Context, int64, *models.AlertConfiguration) (bool, error) {
	return false, nil
}

func TestPolicyRoutingSaveRequiresRouteReadOnThatPolicy(t *testing.T) {
	cfg := &setting.UnifiedAlertingSettings{
		BaseInterval:                  10 * time.Second,
		DefaultRuleEvaluationInterval: 10 * time.Second,
	}
	am := staticAlertmanagerConfig{raw: policyRoutingAlertmanagerConfig()}

	newService := func(ruleStore *fakes.RuleStore) *RulerSrv {
		return &RulerSrv{
			xactManager:        ruleStore,
			store:              ruleStore,
			QuotaService:       quotatest.New(false, nil),
			provenanceStore:    fakes.NewFakeProvisioningStore(),
			log:                log.New("test"),
			cfg:                cfg,
			authz:              ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
			amConfigStore:      am,
			amRefresher:        am,
			conditionValidator: &recordingConditionValidator{},
		}
	}

	post := func(t *testing.T, svc *RulerSrv, folderUID string, caller *user.SignedInUser, group apimodels.PostableRuleGroupConfig) capturedResponse {
		t.Helper()
		reqCtx := createRequestContextWithPerms(caller.OrgID, map[int64]map[string][]string{caller.OrgID: caller.Permissions[caller.OrgID]}, nil)
		reqCtx.SignedInUser = caller
		resp := svc.RoutePostNameRulesConfig(reqCtx, group, folderUID)
		return capturedResponse{status: resp.Status(), body: string(resp.Body())}
	}

	t.Run("create with a policy the caller cannot read is rejected and nothing is stored", func(t *testing.T) {
		ruleStore := fakes.NewRuleStore(t)
		fldr := randFolder()
		orgID := int64(1)
		ruleStore.Folders[orgID] = []*folder.Folder{fldr}
		caller := policyRoutingCaller(orgID, fldr.UID, siblingPolicyName)

		resp := post(t, newService(ruleStore), fldr.UID, caller, validGroup(cfg, ruleWithPolicy(restrictedPolicyName)))

		require.Equalf(t, http.StatusForbidden, resp.status, "body: %s", resp.body)
		require.Empty(t, insertedRules(ruleStore))
		require.Empty(t, updatedRules(ruleStore))
		require.Empty(t, ruleStore.Rules[orgID])
	})

	t.Run("update onto a policy the caller cannot read is rejected and the stored rule is unchanged", func(t *testing.T) {
		ruleStore := fakes.NewRuleStore(t)
		fldr := randFolder()
		orgID := int64(1)
		ruleStore.Folders[orgID] = []*folder.Folder{fldr}
		caller := policyRoutingCaller(orgID, fldr.UID, siblingPolicyName)
		svc := newService(ruleStore)

		created := validGroup(cfg, ruleWithPolicy(""))
		createdResp := post(t, svc, fldr.UID, caller, created)
		require.Equalf(t, http.StatusAccepted, createdResp.status, "body: %s", createdResp.body)
		require.Len(t, insertedRules(ruleStore), 1)
		stored := insertedRules(ruleStore)[0].AlertRule
		require.Nil(t, stored.NotificationSettings)

		updated := created
		updated.Rules[0].GrafanaManagedAlert.UID = stored.UID
		updated.Rules[0].GrafanaManagedAlert.NotificationSettings = &apimodels.AlertRuleNotificationSettings{
			Policy: new(restrictedPolicyName),
		}
		opsBefore := len(ruleStore.RecordedOps)
		resp := post(t, svc, fldr.UID, caller, updated)

		require.Equalf(t, http.StatusForbidden, resp.status, "body: %s", resp.body)
		require.Empty(t, updatedRulesSince(ruleStore, opsBefore))
		require.Nil(t, ruleStore.Rules[orgID][0].NotificationSettings)
	})

	t.Run("contact point routing to the restricted receiver is still rejected", func(t *testing.T) {
		ruleStore := fakes.NewRuleStore(t)
		fldr := randFolder()
		orgID := int64(1)
		ruleStore.Folders[orgID] = []*folder.Folder{fldr}
		caller := policyRoutingCaller(orgID, fldr.UID, siblingPolicyName)

		rule := ruleWithPolicy("")
		rule.GrafanaManagedAlert.NotificationSettings = &apimodels.AlertRuleNotificationSettings{
			Receiver: restrictedReceiverName,
		}
		resp := post(t, newService(ruleStore), fldr.UID, caller, validGroup(cfg, rule))

		require.Equalf(t, http.StatusForbidden, resp.status, "body: %s", resp.body)
		require.Empty(t, insertedRules(ruleStore))
	})

	t.Run("a policy the caller can read is stored under that same name", func(t *testing.T) {
		ruleStore := fakes.NewRuleStore(t)
		fldr := randFolder()
		orgID := int64(1)
		ruleStore.Folders[orgID] = []*folder.Folder{fldr}
		caller := policyRoutingCaller(orgID, fldr.UID, restrictedPolicyName)

		resp := post(t, newService(ruleStore), fldr.UID, caller, validGroup(cfg, ruleWithPolicy(restrictedPolicyName)))

		require.Equalf(t, http.StatusAccepted, resp.status, "body: %s", resp.body)
		require.Len(t, insertedRules(ruleStore), 1)
		stored := insertedRules(ruleStore)[0].AlertRule
		require.NotNil(t, stored.PolicyRouting())
		require.Equal(t, restrictedPolicyName, stored.PolicyRouting().Policy)
		require.Nil(t, stored.ContactPointRouting())
		labels := stored.NotificationSettings.ToLabels(featuremgmt.WithFeatures())
		require.Equal(t, restrictedPolicyName, labels[models.NamedRouteLabel])
	})

	t.Run("managed route label without route read is rejected and nothing is stored", func(t *testing.T) {
		ruleStore := fakes.NewRuleStore(t)
		fldr := randFolder()
		orgID := int64(1)
		ruleStore.Folders[orgID] = []*folder.Folder{fldr}
		caller := policyRoutingCaller(orgID, fldr.UID, siblingPolicyName)

		rule := ruleWithPolicy("")
		rule.Labels[models.NamedRouteLabel] = restrictedPolicyName
		rule.GrafanaManagedAlert.NotificationSettings = nil
		resp := post(t, newService(ruleStore), fldr.UID, caller, validGroup(cfg, rule))

		require.Contains(t, []int{http.StatusForbidden, http.StatusBadRequest}, resp.status, "body: %s", resp.body)
		if resp.status == http.StatusBadRequest {
			require.Contains(t, resp.body, models.NamedRouteLabel)
		}
		require.Empty(t, insertedRules(ruleStore))
		require.Empty(t, ruleStore.Rules[orgID])
	})
}

func TestAuthorizeRuleChangesRequiresRouteReadForPolicyRouting(t *testing.T) {
	svc := ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures()))
	ctx := context.Background()

	newRule := func(policy string) *models.AlertRule {
		rule := models.RuleGen.With(
			models.RuleGen.WithOrgID(1),
			models.RuleGen.WithNamespaceUID("folder-1"),
		).GenerateRef()
		rule.Data = nil
		settings := models.NotificationSettingsFromPolicy(policy)
		rule.NotificationSettings = &settings
		return rule
	}

	t.Run("create", func(t *testing.T) {
		rule := newRule(restrictedPolicyName)
		delta := &store.GroupDelta{GroupKey: rule.GetGroupKey(), New: []*models.AlertRule{rule}}
		err := svc.AuthorizeRuleChanges(ctx, policyRoutingCaller(1, "folder-1", siblingPolicyName), delta)
		require.ErrorIs(t, err, ngaccesscontrol.ErrAuthorizationBase)
		require.Equal(t, restrictedPolicyName, delta.New[0].PolicyRouting().Policy)
	})

	t.Run("update", func(t *testing.T) {
		existing := newRule(siblingPolicyName)
		updated := models.CopyRule(existing)
		settings := models.NotificationSettingsFromPolicy(restrictedPolicyName)
		updated.NotificationSettings = &settings
		delta := &store.GroupDelta{
			GroupKey: existing.GetGroupKey(),
			AffectedGroups: map[models.AlertRuleGroupKey]models.RulesGroup{
				existing.GetGroupKey(): {existing},
			},
			Update: []store.RuleDelta{{Existing: existing, New: updated}},
		}
		err := svc.AuthorizeRuleChanges(ctx, policyRoutingCaller(1, "folder-1", siblingPolicyName), delta)
		require.ErrorIs(t, err, ngaccesscontrol.ErrAuthorizationBase)
		require.Equal(t, siblingPolicyName, existing.PolicyRouting().Policy)
		require.Equal(t, restrictedPolicyName, updated.PolicyRouting().Policy)
	})

	t.Run("read on the named policy allows that policy only", func(t *testing.T) {
		rule := newRule(restrictedPolicyName)
		delta := &store.GroupDelta{GroupKey: rule.GetGroupKey(), New: []*models.AlertRule{rule}}
		require.NoError(t, svc.AuthorizeRuleChanges(ctx, policyRoutingCaller(1, "folder-1", restrictedPolicyName), delta))
		require.Equal(t, restrictedPolicyName, rule.PolicyRouting().Policy)

		other := newRule(siblingPolicyName)
		otherDelta := &store.GroupDelta{GroupKey: other.GetGroupKey(), New: []*models.AlertRule{other}}
		err := svc.AuthorizeRuleChanges(ctx, policyRoutingCaller(1, "folder-1", restrictedPolicyName), otherDelta)
		require.ErrorIs(t, err, ngaccesscontrol.ErrAuthorizationBase)
	})
}

func policyRoutingCaller(orgID int64, folderUID, readablePolicy string) *user.SignedInUser {
	folderScope := folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID)
	dsScope := datasources.ScopeProvider.GetResourceScopeUID("DATASOURCE_TEST")
	return &user.SignedInUser{
		UserID:  7,
		OrgID:   orgID,
		OrgRole: identity.RoleEditor,
		Permissions: map[int64]map[string][]string{
			orgID: {
				accesscontrol.ActionAlertingRuleCreate: {folderScope},
				accesscontrol.ActionAlertingRuleRead:   {folderScope},
				accesscontrol.ActionAlertingRuleUpdate: {folderScope},
				folder.ActionFoldersRead:               {folderScope},
				datasources.ActionQuery:                {dsScope},
				accesscontrol.ActionAlertingManagedRoutesRead: {
					models.ScopeRoutesProvider.GetResourceScopeUID(readablePolicy),
				},
			},
		},
	}
}

func ruleWithPolicy(policy string) apimodels.PostableExtendedRuleNode {
	rule := validRule()
	for i := range rule.GrafanaManagedAlert.Data {
		// A non-empty model keeps rule diffing on update from hitting the empty
		// json.RawMessage comparer used by AlertRule.Diff.
		rule.GrafanaManagedAlert.Data[i].Model = json.RawMessage(`{"refId":"A"}`)
	}
	if policy == "" {
		rule.GrafanaManagedAlert.NotificationSettings = nil
		return rule
	}
	rule.GrafanaManagedAlert.NotificationSettings = &apimodels.AlertRuleNotificationSettings{
		Policy: new(policy),
	}
	return rule
}

func insertedRules(ruleStore *fakes.RuleStore) []models.InsertRule {
	var out []models.InsertRule
	for _, op := range ruleStore.RecordedOps {
		inserts, ok := op.([]models.InsertRule)
		if ok {
			out = append(out, inserts...)
		}
	}
	return out
}

func updatedRules(ruleStore *fakes.RuleStore) []models.UpdateRule {
	return updatedRulesSince(ruleStore, 0)
}

func updatedRulesSince(ruleStore *fakes.RuleStore, start int) []models.UpdateRule {
	var out []models.UpdateRule
	ops := ruleStore.RecordedOps
	if start > len(ops) {
		return nil
	}
	for _, op := range ops[start:] {
		updates, ok := op.([]models.UpdateRule)
		if ok {
			out = append(out, updates...)
		}
	}
	return out
}

type capturedResponse struct {
	status int
	body   string
}
