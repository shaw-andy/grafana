package recordingrule

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util"
)

func TestRecordingRuleHistoryListDoesNotDiscloseUnauthorizedFolders(t *testing.T) {
	st, rule, privateFolder, privateExpr, privateMetric, publicFolder, publicExpr := seedMovedRecordingRule(t)
	storage := &legacyStorage{
		service:    *newHistoryService(st),
		namespacer: nsMapperForTest(),
	}
	reader := folderScopedReader(publicFolder)

	obj, err := storage.List(historyContext(reader), historyListOptions(rule.UID))
	require.NoError(t, err)
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	body := string(raw)
	require.Contains(t, body, publicExpr)
	require.NotContains(t, body, privateExpr)
	require.NotContains(t, body, privateMetric)
	require.NotContains(t, body, privateFolder)

	versions, err := st.GetAlertRuleVersions(context.Background(), rule.OrgID, rule.GUID)
	require.NoError(t, err)
	stillThere := false
	for _, version := range versions {
		if version.NamespaceUID == privateFolder {
			stillThere = true
		}
	}
	require.True(t, stillThere, "listing history must not delete the stored version")
}

func seedMovedRecordingRule(t *testing.T) (*store.DBstore, *models.AlertRule, string, string, string, string, string) {
	t.Helper()
	sqlStore := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	st := store.SetupStoreForTesting(t, sqlStore)
	st.Cfg.RuleVersionRecordLimit = 0
	st.Cfg.BaseInterval = time.Second

	privateFolder := util.GenerateShortUID()
	publicFolder := util.GenerateShortUID()
	const privateExpr = "privhist_expr_selector"
	const publicExpr = "pubhist_expr_selector"
	const privateMetric = "privhist_metric"
	const publicMetric = "pubhist_metric"

	gen := models.RuleGen.With(models.RuleMuts.WithOrgID(1), models.RuleMuts.WithIntervalMatching(st.Cfg.BaseInterval))
	rule := gen.Generate()
	rule.NamespaceUID = privateFolder
	rule.Title = "history-authz-recording"
	rule.Labels = map[string]string{"team": "privhist_label_value"}
	rule.Annotations = map[string]string{"summary": "privhist_annotation_value"}
	rule.Data = []models.AlertQuery{historyQuery(privateExpr)}
	rule.Condition = "A"
	rule.For = 0
	models.ConvertToRecordingRule(&rule)
	rule.Record.Metric = privateMetric
	rule.Record.From = "A"
	rule.Record.TargetDatasourceUID = "privhisttarget"
	rule.NotificationSettings = nil

	actor := models.AlertingUserUID
	inserted, err := st.InsertAlertRules(context.Background(), &actor, []models.InsertRule{{AlertRule: rule, Message: "privhist_revision_message"}})
	require.NoError(t, err)
	current, err := st.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{UID: inserted[0].UID, OrgID: 1})
	require.NoError(t, err)

	moved := models.CopyRule(current)
	moved.NamespaceUID = publicFolder
	moved.Title = "history-authz-recording-moved"
	moved.Labels = map[string]string{"team": "pubhist_label_value"}
	moved.Annotations = map[string]string{"summary": "pubhist_annotation_value"}
	moved.Data = []models.AlertQuery{historyQuery(publicExpr)}
	moved.Condition = ""
	moved.Record.Metric = publicMetric
	moved.Record.From = "A"
	moved.Record.TargetDatasourceUID = "pubhisttarget"
	moved.NotificationSettings = nil
	require.NoError(t, st.UpdateAlertRules(context.Background(), &actor, []models.UpdateRule{{
		Existing: current,
		New:      *moved,
		Message:  "pubhist_revision_message",
	}}))
	current, err = st.GetAlertRuleByUID(context.Background(), &models.GetAlertRuleByUIDQuery{UID: current.UID, OrgID: 1})
	require.NoError(t, err)
	return st, current, privateFolder, privateExpr, privateMetric, publicFolder, publicExpr
}

func historyQuery(expr string) models.AlertQuery {
	return models.AlertQuery{
		RefID:         "A",
		DatasourceUID: "promds",
		Model:         json.RawMessage(`{"expr":"` + expr + `","refId":"A"}`),
		RelativeTimeRange: models.RelativeTimeRange{
			From: models.Duration(time.Minute),
			To:   0,
		},
	}
}

func newHistoryService(st *store.DBstore) *provisioning.AlertRuleService {
	return provisioning.NewAlertRuleService(
		st,
		fakes.NewFakeProvisioningStore(),
		st.FolderService,
		nil,
		&provisioning.NopTransactionManager{},
		60,
		int64(st.Cfg.BaseInterval.Seconds()),
		100,
		log.New("test"),
		nil,
		ngaccesscontrol.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())),
		nil,
	)
}

func folderScopedReader(folders ...string) *user.SignedInUser {
	scopes := make([]string, 0, len(folders))
	for _, uid := range folders {
		scopes = append(scopes, folder.ScopeFoldersProvider.GetResourceScopeUID(uid))
	}
	return &user.SignedInUser{
		OrgID: 1,
		Permissions: map[int64]map[string][]string{
			1: {
				folder.ActionFoldersRead:  scopes,
				ac.ActionAlertingRuleRead: scopes,
			},
		},
	}
}

func historyContext(user identity.Requester) context.Context {
	ctx := genericapirequest.WithNamespace(context.Background(), "default")
	return identity.WithRequester(ctx, user)
}

func historyListOptions(ruleUID string) *internalversion.ListOptions {
	requirement, err := labels.NewRequirement(utils.LabelKeyGetHistory, selection.Equals, []string{"true"})
	if err != nil {
		panic(err)
	}
	return &internalversion.ListOptions{
		LabelSelector: labels.NewSelector().Add(*requirement),
		FieldSelector: fields.OneTermEqualSelector("metadata.name", ruleUID),
	}
}
