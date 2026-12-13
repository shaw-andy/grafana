package provisioning_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	claims "github.com/grafana/authlib/types"
	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/expr"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/recordingrule"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	"github.com/grafana/grafana/pkg/services/ngalert"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

const (
	allowedFolderUID   = "folder-ok"
	forbiddenFolderUID = "folder-no"
	forbiddenMarker    = "FORBIDDENDELETEDQUERY"
	allowedMarker      = "allowed-deleted-query"
)

// TestIntegrationTrashListDoesNotMaterializeUnreadableRuleBodies is the folder half of the
// deleted-rule trash load. A caller who can read one folder lists alert rules and recording
// rules with the trash label. Tombstones in another folder must not be unmarshalled on that
// request, including when they were deleted later than the caller's own rules.
func TestIntegrationTrashListDoesNotMaterializeUnreadableRuleBodies(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const forbiddenBytes = 2 << 20

	svc, ruleStore, orgID := newTrashTestService(t, 0)
	editor := trashUser(orgID, 2, "editor", folderScopes(allowedFolderUID, forbiddenFolderUID), true)
	viewer := trashUser(orgID, 3, "viewer", folderScopes(allowedFolderUID), false)

	// Allowed rules are deleted first. Forbidden rules are deleted after them, so a
	// newest-first page still has to skip those bodies before it can return the caller's rules.
	plantDeletedRule(t, svc, editor, allowedFolderUID, "allowed-alert", allowedMarker, false)
	plantDeletedRule(t, svc, editor, allowedFolderUID, "allowed-recording", allowedMarker, true)
	plantDeletedRule(t, svc, editor, forbiddenFolderUID, "forbidden-alert", strings.Repeat(forbiddenMarker, forbiddenBytes/len(forbiddenMarker)), false)
	plantDeletedRule(t, svc, editor, forbiddenFolderUID, "forbidden-recording", strings.Repeat(forbiddenMarker, forbiddenBytes/len(forbiddenMarker)), true)

	ac := acimpl.ProvideAccessControlTest()
	ctx := trashContext(orgID, viewer)
	assertTrashListAllowed(t, ctx, ac, alertrule.Authorize, alertrule.ResourceInfo.GroupResource().Group, alertrule.ResourceInfo.GroupResource().Resource)
	assertTrashListAllowed(t, ctx, ac, recordingrule.Authorize, recordingrule.ResourceInfo.GroupResource().Group, recordingrule.ResourceInfo.GroupResource().Resource)

	sel := trashSelector(t)
	namespacer := requestNamespaceMapper()
	alertStorage := alertrule.NewStorage(*svc, namespacer)
	recordingStorage := recordingrule.NewStorage(*svc, namespacer)
	listOpts := &internalversion.ListOptions{LabelSelector: sel}

	alertAlloc, alertObj := allocated(t, func() (any, error) {
		return alertStorage.List(ctx, listOpts)
	})
	recordingAlloc, recordingObj := allocated(t, func() (any, error) {
		return recordingStorage.List(ctx, listOpts)
	})

	// One forbidden body is enough to blow this budget. Both lists share GetDeletedAlertRules,
	// which today reads every tombstone before the folder and rule-type filters.
	budget := uint64(forbiddenBytes / 2)
	require.Less(t, alertAlloc, budget, "alert trash list allocated %d bytes; unreadable deleted rule bodies were loaded", alertAlloc)
	require.Less(t, recordingAlloc, budget, "recording trash list allocated %d bytes; unreadable deleted rule bodies were loaded", recordingAlloc)

	alertList, ok := alertObj.(*model.AlertRuleList)
	require.True(t, ok)
	recordingList, ok := recordingObj.(*model.RecordingRuleList)
	require.True(t, ok)

	require.ElementsMatch(t, []string{"allowed-alert"}, alertTitles(alertList))
	require.ElementsMatch(t, []string{"allowed-recording"}, recordingTitles(recordingList))
	requireNoForbiddenBody(t, alertList)
	requireNoForbiddenBody(t, recordingList)

	// The ruler deleted=true path calls ListDeletedRules directly. The same request must not
	// hand the caller bodies from folders they cannot read.
	filteredAlloc, filtered := allocated(t, func() (any, error) {
		return svc.GetDeletedAlertRules(ctx, viewer)
	})
	require.Less(t, filteredAlloc, budget, "GetDeletedAlertRules allocated %d bytes before the folder filter", filteredAlloc)
	rules := filtered.([]*models.AlertRule)
	got := make([]string, 0, len(rules))
	for _, rule := range rules {
		got = append(got, rule.Title)
		require.NotContains(t, queryText(rule), forbiddenMarker)
	}
	require.ElementsMatch(t, []string{"allowed-alert", "allowed-recording"}, got)
	_ = ruleStore
}

// TestIntegrationDeletedRuleRetentionCannotOutgrowLiveQuota is the quota half of the same bug.
// Create-and-delete keeps a full tombstone while the live quota counts only rows that still
// exist. One later list of that set, from the k8s trash label or from ListDeletedRules (the
// ruler deleted=true query), must not materialize more full rule bodies than the org quota.
func TestIntegrationDeletedRuleRetentionCannotOutgrowLiveQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		quotaLimit  = 2
		keptCycles  = quotaLimit
		extraCycles = 6
		payload     = 256 << 10
	)

	svc, ruleStore, orgID := newTrashTestService(t, quotaLimit)

	editor := trashUser(orgID, 2, "editor", folderScopes(allowedFolderUID), true)
	ctx := trashContext(orgID, editor)

	for i := 0; i < keptCycles; i++ {
		plantDeletedRule(t, svc, editor, allowedFolderUID, uniqueTitle("kept", i), strings.Repeat("k", payload), false)
	}

	warmupTrash(t, svc, ctx, editor)
	baseAlloc := measureTrash(t, svc, ctx, editor)

	plantedExtra := 0
	for i := 0; i < extraCycles; i++ {
		err := tryPlantDeletedRule(svc, editor, allowedFolderUID, uniqueTitle("extra", i), strings.Repeat("e", payload), false)
		if errors.Is(err, models.ErrQuotaReached) {
			break
		}
		require.NoError(t, err)
		plantedExtra++
	}

	extraAlloc, listed := measureTrashResult(t, svc, ctx, editor)
	require.LessOrEqual(t, len(listed), quotaLimit, "trash list returned %d deleted rules; org alert-rule quota is %d", len(listed), quotaLimit)
	require.Less(t, extraAlloc, baseAlloc*2, "listing trash after %d more create-delete cycles allocated %d bytes, up from %d", plantedExtra, extraAlloc, baseAlloc)

	// RouteGetRulesConfig(?deleted=true) reads this query with no folder predicate and no limit.
	directAlloc, direct := allocated(t, func() (any, error) {
		return ruleStore.ListDeletedRules(ctx, orgID)
	})
	directRules := direct.([]*models.AlertRule)
	require.LessOrEqual(t, len(directRules), quotaLimit, "ListDeletedRules returned %d tombstones; org alert-rule quota is %d", len(directRules), quotaLimit)
	require.Less(t, directAlloc, baseAlloc*2, "ListDeletedRules allocated %d bytes for the uncapped tombstone set", directAlloc)

	for _, rule := range listed {
		require.Greater(t, len(queryText(rule)), payload/2, "a retained tombstone must still carry its query")
	}
}

type noopNotificationValidators struct{}

func (noopNotificationValidators) Validator(context.Context, int64) (notifier.NotificationSettingsValidator, error) {
	return notifier.NoValidation{}, nil
}

func newTrashTestService(t *testing.T, orgAlertRuleQuota int64) (*provisioning.AlertRuleService, *store.DBstore, int64) {
	t.Helper()

	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	cfg := setting.NewCfg()
	cfg.UnifiedAlerting = setting.UnifiedAlertingSettings{
		BaseInterval:           10 * time.Second,
		DeletedRuleRetention:   30 * 24 * time.Hour,
		RuleVersionRecordLimit: 0,
	}
	folderSvc := foldertest.NewFakeService()
	folderSvc.ExpectedFolder = &folder.Folder{UID: allowedFolderUID, Title: "Allowed"}

	ruleStore := &store.DBstore{
		SQLStore:       sqlStore,
		FolderService:  folderSvc,
		Logger:         log.NewNopLogger(),
		Cfg:            cfg.UnifiedAlerting,
		Bus:            bus.ProvideBus(tracing.InitializeTracerForTest()),
		FeatureToggles: featuremgmt.WithFeatures(featuremgmt.FlagAlertRuleRestore),
	}
	var quotas provisioning.QuotaChecker
	if orgAlertRuleQuota > 0 {
		quotas = enableOrgAlertRuleQuota(t, cfg, sqlStore, ruleStore, orgAlertRuleQuota)
	} else {
		checker := provisioning.NewMockQuotaChecker(t)
		checker.EXPECT().LimitOK()
		quotas = checker
	}

	ac := ngac.NewRuleService(acimpl.ProvideAccessControlTest())
	svc := provisioning.NewAlertRuleService(
		ruleStore,
		ruleStore,
		folderSvc,
		quotas,
		sqlStore,
		60,
		10,
		100,
		log.New("alerting.test"),
		noopNotificationValidators{},
		ac,
		provisioning.NoopRuleMutationValidator{},
	)
	return svc, ruleStore, 1
}

func enableOrgAlertRuleQuota(t *testing.T, cfg *setting.Cfg, sqlStore db.DB, ruleStore *store.DBstore, orgLimit int64) quota.Service {
	t.Helper()
	cfg.Quota.Enabled = true
	cfg.Quota.Org.AlertRule = orgLimit
	cfg.Quota.Global.AlertRule = -1
	provider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaSvc := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), provider)
	require.NoError(t, ngalert.RegisterQuotas(cfg, quotaSvc, ruleStore))
	return quotaSvc
}

func trashUser(orgID, userID int64, name string, scopes []string, write bool) *user.SignedInUser {
	perms := map[string][]string{
		accesscontrol.ActionAlertingRuleRead: scopes,
		folder.ActionFoldersRead:             scopes,
	}
	if write {
		perms[accesscontrol.ActionAlertingRuleCreate] = scopes
		perms[accesscontrol.ActionAlertingRuleDelete] = scopes
		perms[accesscontrol.ActionAlertingRuleUpdate] = scopes
	}
	return &user.SignedInUser{
		UserID:  userID,
		UserUID: name,
		OrgID:   orgID,
		Permissions: map[int64]map[string][]string{
			orgID: perms,
		},
	}
}

func folderScopes(uids ...string) []string {
	scopes := make([]string, 0, len(uids))
	for _, uid := range uids {
		scopes = append(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID(uid))
	}
	return scopes
}

func trashContext(orgID int64, user identity.Requester) context.Context {
	ctx := request.WithNamespace(context.Background(), claims.OrgNamespaceFormatter(orgID))
	return identity.WithRequester(ctx, user)
}

func requestNamespaceMapper() func(int64) string {
	return func(orgID int64) string { return claims.OrgNamespaceFormatter(orgID) }
}

func trashSelector(t *testing.T) labels.Selector {
	t.Helper()
	sel, err := labels.Parse(utils.LabelKeyGetTrash + "=true")
	require.NoError(t, err)
	return sel
}

func assertTrashListAllowed(t *testing.T, ctx context.Context, ac accesscontrol.AccessControl, authz func(context.Context, accesscontrol.AccessControl, authorizer.Attributes) (authorizer.Decision, string, error), group, resource string) {
	t.Helper()
	decision, _, err := authz(ctx, ac, authorizer.AttributesRecord{
		Verb:            "list",
		APIGroup:        group,
		Resource:        resource,
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)
}

func plantDeletedRule(t *testing.T, svc *provisioning.AlertRuleService, editor identity.Requester, folderUID, title, exprText string, recording bool) {
	t.Helper()
	require.NoError(t, tryPlantDeletedRule(svc, editor, folderUID, title, exprText, recording))
}

func tryPlantDeletedRule(svc *provisioning.AlertRuleService, editor identity.Requester, folderUID, title, exprText string, recording bool) error {
	ctx := context.Background()
	rule := deletedRule(editor.GetOrgID(), folderUID, title, exprText, recording)
	created, err := svc.CreateAlertRule(ctx, editor, rule, models.ProvenanceToManagerProperties(models.ProvenanceNone))
	if err != nil {
		return err
	}
	return svc.DeleteAlertRule(ctx, editor, created.UID, models.ProvenanceToManagerProperties(models.ProvenanceNone))
}

func deletedRule(orgID int64, folderUID, title, exprText string, recording bool) models.AlertRule {
	gen := models.RuleGen.With(
		models.RuleMuts.WithOrgID(orgID),
		models.RuleMuts.WithNamespaceUID(folderUID),
		models.RuleMuts.WithTitle(title),
		models.RuleMuts.WithFor(0),
		models.RuleMuts.WithNoNotificationSettings(),
	)
	rule := gen.Generate()
	rule.IntervalSeconds = 60
	rule.DashboardUID = nil
	rule.PanelID = nil
	rule.Labels = nil
	rule.Annotations = nil
	rule.Data = []models.AlertQuery{{
		RefID:             "A",
		DatasourceUID:     expr.DatasourceUID,
		RelativeTimeRange: models.RelativeTimeRange{From: models.Duration(10 * time.Minute)},
		Model:             json.RawMessage(`{"refId":"A","datasource":{"type":"` + expr.DatasourceType + `","uid":"` + expr.DatasourceUID + `"},"type":"math","expression":"` + exprText + `"}`),
	}}
	if recording {
		models.ConvertToRecordingRule(&rule)
		rule.Record.Metric = "recorded_metric"
		rule.Record.From = "A"
		rule.Record.TargetDatasourceUID = "target-ds"
	}
	return rule
}

func uniqueTitle(prefix string, n int) string {
	return fmt.Sprintf("%s-%d", prefix, n)
}

func warmupTrash(t *testing.T, svc *provisioning.AlertRuleService, ctx context.Context, user identity.Requester) {
	t.Helper()
	_, err := svc.GetDeletedAlertRules(ctx, user)
	require.NoError(t, err)
}

func measureTrash(t *testing.T, svc *provisioning.AlertRuleService, ctx context.Context, user identity.Requester) uint64 {
	t.Helper()
	alloc, _ := measureTrashResult(t, svc, ctx, user)
	return alloc
}

func measureTrashResult(t *testing.T, svc *provisioning.AlertRuleService, ctx context.Context, user identity.Requester) (uint64, []*models.AlertRule) {
	t.Helper()
	alloc, got := allocated(t, func() (any, error) {
		return svc.GetDeletedAlertRules(ctx, user)
	})
	return alloc, got.([]*models.AlertRule)
}

func allocated(t *testing.T, fn func() (any, error)) (uint64, any) {
	t.Helper()
	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := fn()
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	if after.TotalAlloc < before.TotalAlloc {
		return 0, got
	}
	return after.TotalAlloc - before.TotalAlloc, got
}

func alertTitles(list *model.AlertRuleList) []string {
	titles := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		titles = append(titles, item.Spec.Title)
	}
	return titles
}

func recordingTitles(list *model.RecordingRuleList) []string {
	titles := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		titles = append(titles, item.Spec.Title)
	}
	return titles
}

func requireNoForbiddenBody(t *testing.T, obj any) {
	t.Helper()
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	require.NotContains(t, string(raw), forbiddenMarker)
}

func queryText(rule *models.AlertRule) string {
	raw, err := json.Marshal(rule.Data)
	if err != nil {
		return ""
	}
	return string(raw)
}
