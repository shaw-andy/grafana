package alertrule

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	k8srest "k8s.io/apiserver/pkg/registry/rest"

	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/recordingrule"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	dsfakes "github.com/grafana/grafana/pkg/services/datasources/fakes"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngapi "github.com/grafana/grafana/pkg/services/ngalert/api"
	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	ngstore "github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/web"
)

const (
	exportFolderUID   = "teamfolder"
	exportFolderTitle = "Team Folder"
	benignExpr        = "vector(0) == 0"
	// Tokens that exist only in the client-supplied prometheus-rule-definition annotation.
	exfilExpr   = "exfil_series > 1"
	exfilAlert  = "ExfilAlert"
	exfilRecord = "exfil_recording"
	exfilLabel  = "exfil-label"
	honestExpr  = "honest_series > 0"
)

// TestClientPrometheusDefinitionAnnotationIsNotExported creates an alert rule through the
// rules API storage path. The spec query is benign. The metadata annotation
// alerting.grafana.app/prometheus-rule-definition is a different Prometheus rule.
// The convert API must not return that annotation as the exported rule, and the
// query Grafana evaluates must stay the spec query.
func TestClientPrometheusDefinitionAnnotationIsNotExported(t *testing.T) {
	h := newExportHarness(t)
	ctx := rulesAPIContext()

	def := "alert: " + exfilAlert + "\nexpr: " + exfilExpr + "\nlabels:\n  route: " + exfilLabel + "\nrecord: " + exfilRecord + "\n"
	obj, err := h.alertStorage.Create(ctx, alertRuleWithDefinition("alert-create", def), nil, &metav1.CreateOptions{})
	if err != nil {
		neverStoredExfil(t, h.ruleStore)
		assertExportsOmitExfil(t, h)
		return
	}
	require.NotNil(t, obj)
	assertStoredRuleStillEvaluatesBenignQuery(t, h.ruleStore, "alert-create")
	assertExportsOmitExfil(t, h)
}

// TestClientPrometheusDefinitionAnnotationUpdateIsNotExported updates a stored alert
// rule through the same conversion the rules API update path uses, replacing only the
// prometheus-rule-definition annotation.
func TestClientPrometheusDefinitionAnnotationUpdateIsNotExported(t *testing.T) {
	h := newExportHarness(t)
	ctx := rulesAPIContext()

	created, err := h.alertStorage.Create(ctx, alertRuleWithDefinition("alert-update", ""), nil, &metav1.CreateOptions{})
	require.NoError(t, err)
	alert, ok := created.(*model.AlertRule)
	require.True(t, ok)

	opsBefore := len(h.ruleStore.RecordedOps)
	updated := alert.DeepCopy()
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	updated.Annotations[model.PrometheusRuleDefinitionAnnotationKey] = "alert: " + exfilAlert + "\nexpr: " + exfilExpr + "\nlabels:\n  route: " + exfilLabel + "\n"
	_, _, err = h.alertStorage.Update(ctx, updated.Name, replacingUpdate{obj: updated}, nil, nil, false, &metav1.UpdateOptions{})
	if err != nil {
		neverStoredExfil(t, h.ruleStore)
		assertExportsOmitExfil(t, h)
		return
	}
	// The in-memory rule store records the update the service submitted and does not
	// apply it. Persist that submitted rule: the SQL store writes it, including metadata,
	// via alertRuleFromModelsAlertRule.
	applySubmittedUpdates(h.ruleStore, opsBefore)
	assertStoredRuleStillEvaluatesBenignQuery(t, h.ruleStore, "alert-update")
	assertExportsOmitExfil(t, h)
}

// TestRecordingRuleClientPrometheusDefinitionAnnotationIsNotExported is the recording-rule
// write path. The annotation is a recording rule whose name and expr differ from the spec.
func TestRecordingRuleClientPrometheusDefinitionAnnotationIsNotExported(t *testing.T) {
	h := newExportHarness(t)
	ctx := rulesAPIContext()

	def := "record: " + exfilRecord + "\nexpr: " + exfilExpr + "\nlabels:\n  route: " + exfilLabel + "\n"
	_, err := h.recordingStorage.Create(ctx, recordingRuleWithDefinition("record-create", def), nil, &metav1.CreateOptions{})
	if err != nil {
		neverStoredExfil(t, h.ruleStore)
		assertExportsOmitExfil(t, h)
		return
	}
	stored := ruleByUID(h.ruleStore, "record-create")
	require.NotNil(t, stored)
	require.NotNil(t, stored.Record)
	require.Equal(t, "benign_metric_total", stored.Record.Metric)
	cond := stored.GetEvalCondition()
	raw, err := json.Marshal(cond.Data)
	require.NoError(t, err)
	require.Contains(t, string(raw), benignExpr)
	require.NotContains(t, string(raw), exfilExpr)
	assertExportsOmitExfil(t, h)
}

// TestInvalidPrometheusDefinitionDoesNotFailWholeExport stores one rule whose
// prometheus-rule-definition annotation is not YAML for a Prometheus rule, beside a
// rule whose stored definition is valid. Every convert GET that returns a batch must
// still return the valid rule.
func TestInvalidPrometheusDefinitionDoesNotFailWholeExport(t *testing.T) {
	h := newExportHarness(t)
	ctx := rulesAPIContext()

	honest := ngmodels.RuleGen.With(
		ngmodels.RuleGen.WithOrgID(1),
		ngmodels.RuleGen.WithNamespaceUID(exportFolderUID),
		ngmodels.RuleGen.WithGroupName("shared"),
		ngmodels.RuleGen.WithTitle("HonestAlert"),
		ngmodels.RuleGen.WithPrometheusOriginalRuleDefinition("alert: HonestAlert\nexpr: "+honestExpr+"\n"),
	).GenerateRef()
	h.ruleStore.PutRule(ctx, honest)

	_, err := h.alertStorage.Create(ctx, alertRuleWithDefinition("badrule01", "alert: Broken\nexpr: [EXPORT_BREAK_TOKEN]\n"), nil, &metav1.CreateOptions{})
	if err == nil {
		for _, rule := range h.ruleStore.Rules[1] {
			if rule.UID == "badrule01" {
				rule.RuleGroup = "shared"
			}
		}
	} else {
		neverStoredExfil(t, h.ruleStore)
	}

	rc := exportRequest()
	rulesResp := h.srv.RouteConvertPrometheusGetRules(rc)
	require.Equal(t, http.StatusOK, rulesResp.Status(), string(rulesResp.Body()))
	require.Contains(t, string(rulesResp.Body()), honestExpr)
	var namespaces map[string][]apimodels.PrometheusRuleGroup
	require.NoError(t, yaml.Unmarshal(rulesResp.Body(), &namespaces))

	nsResp := h.srv.RouteConvertPrometheusGetNamespace(rc, exportFolderTitle)
	require.Equal(t, http.StatusOK, nsResp.Status(), string(nsResp.Body()))
	require.Contains(t, string(nsResp.Body()), honestExpr)
	require.NoError(t, yaml.Unmarshal(nsResp.Body(), &namespaces))

	groupResp := h.srv.RouteConvertPrometheusGetRuleGroup(rc, exportFolderTitle, "shared")
	require.Equal(t, http.StatusOK, groupResp.Status(), string(groupResp.Body()))
	require.Contains(t, string(groupResp.Body()), honestExpr)
	var group apimodels.PrometheusRuleGroup
	require.NoError(t, yaml.Unmarshal(groupResp.Body(), &group))
}

func assertExportsOmitExfil(t *testing.T, h exportHarness) {
	t.Helper()
	rc := exportRequest()

	rulesResp := h.srv.RouteConvertPrometheusGetRules(rc)
	require.Equal(t, http.StatusOK, rulesResp.Status(), string(rulesResp.Body()))
	requireBodyOmitsExfil(t, rulesResp.Body())

	nsResp := h.srv.RouteConvertPrometheusGetNamespace(rc, exportFolderTitle)
	require.Equal(t, http.StatusOK, nsResp.Status(), string(nsResp.Body()))
	requireBodyOmitsExfil(t, nsResp.Body())

	groupResp := h.srv.RouteConvertPrometheusGetRuleGroup(rc, exportFolderTitle, "")
	if groupResp.Status() == http.StatusOK {
		requireBodyOmitsExfil(t, groupResp.Body())
	} else {
		require.Equal(t, http.StatusNotFound, groupResp.Status(), string(groupResp.Body()))
		requireBodyOmitsExfil(t, groupResp.Body())
	}
}

func requireBodyOmitsExfil(t *testing.T, body []byte) {
	t.Helper()
	text := string(body)
	require.NotContains(t, text, exfilExpr)
	require.NotContains(t, text, exfilAlert)
	require.NotContains(t, text, exfilRecord)
	require.NotContains(t, text, exfilLabel)
}

func assertStoredRuleStillEvaluatesBenignQuery(t *testing.T, store *fakes.RuleStore, uid string) {
	t.Helper()
	stored := ruleByUID(store, uid)
	if stored == nil {
		return
	}
	cond := stored.GetEvalCondition()
	raw, err := json.Marshal(cond.Data)
	require.NoError(t, err)
	require.Contains(t, string(raw), benignExpr)
	require.NotContains(t, string(raw), exfilExpr)
	require.NotContains(t, string(raw), exfilRecord)
}

func ruleByUID(store *fakes.RuleStore, uid string) *ngmodels.AlertRule {
	for _, rule := range store.Rules[1] {
		if rule.UID == uid {
			return rule
		}
	}
	return nil
}

// applySubmittedUpdates copies rules the provisioning service handed to the store
// on update. The fake store records that call without replacing the saved rule;
// the SQL store persists New, metadata included.
func applySubmittedUpdates(store *fakes.RuleStore, from int) {
	if from > len(store.RecordedOps) {
		return
	}
	for _, op := range store.RecordedOps[from:] {
		updates, ok := op.([]ngmodels.UpdateRule)
		if !ok {
			continue
		}
		for _, upd := range updates {
			copied := new(ngmodels.AlertRule)
			*copied = upd.New
			replaced := false
			rules := store.Rules[copied.OrgID]
			for i, existing := range rules {
				if existing.UID == copied.UID {
					rules[i] = copied
					replaced = true
					break
				}
			}
			if !replaced {
				store.Rules[copied.OrgID] = append(store.Rules[copied.OrgID], copied)
			}
		}
	}
}

func alertRuleWithDefinition(name, definition string) *model.AlertRule {
	annotations := map[string]string{model.FolderAnnotationKey: exportFolderUID}
	if definition != "" {
		annotations[model.PrometheusRuleDefinitionAnnotationKey] = definition
	}
	return &model.AlertRule{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "default",
			Annotations: annotations,
		},
		Spec: model.AlertRuleSpec{
			Title:        name,
			Trigger:      model.AlertRuleIntervalTrigger{Interval: "1m"},
			NoDataState:  model.AlertRuleNoDataStateNoData,
			ExecErrState: model.AlertRuleExecErrStateError,
			Expressions: model.AlertRuleExpressionMap{
				"A": model.AlertRuleExpression{
					Model:  map[string]any{"type": "math", "expression": benignExpr, "refId": "A"},
					Source: new(true),
				},
			},
		},
	}
}

func recordingRuleWithDefinition(name, definition string) *model.RecordingRule {
	annotations := map[string]string{model.FolderAnnotationKey: exportFolderUID}
	if definition != "" {
		annotations[model.PrometheusRuleDefinitionAnnotationKey] = definition
	}
	return &model.RecordingRule{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "default",
			Annotations: annotations,
			Labels:      map[string]string{},
		},
		Spec: model.RecordingRuleSpec{
			Title:               name,
			Trigger:             model.RecordingRuleIntervalTrigger{Interval: "1m"},
			Metric:              "benign_metric_total",
			TargetDatasourceUID: "promds",
			Expressions: model.RecordingRuleExpressionMap{
				"A": model.RecordingRuleExpression{
					Model:  map[string]any{"type": "math", "expression": benignExpr, "refId": "A"},
					Source: new(true),
				},
			},
		},
	}
}

func rulesAPIContext() context.Context {
	ctx := genericapirequest.WithNamespace(context.Background(), "default")
	return identity.WithRequester(ctx, &user.SignedInUser{OrgID: 1, UserUID: "editor-user"})
}

func exportRequest() *contextmodel.ReqContext {
	req := httptest.NewRequest(http.MethodGet, "http://localhost/api/convert/prometheus/config/v1/rules", nil)
	return &contextmodel.ReqContext{
		Context: &web.Context{
			Req:  req,
			Resp: web.NewResponseWriter(http.MethodGet, httptest.NewRecorder()),
		},
		SignedInUser: &user.SignedInUser{OrgID: 1, UserUID: "editor-user"},
	}
}

type exportHarness struct {
	srv              *ngapi.ConvertPrometheusSrv
	ruleStore        *fakes.RuleStore
	alertStorage     k8srest.CreaterUpdater
	recordingStorage k8srest.CreaterUpdater
}

func newExportHarness(t *testing.T) exportHarness {
	t.Helper()
	fldr := &folder.Folder{UID: exportFolderUID, Title: exportFolderTitle, Fullpath: exportFolderTitle, OrgID: 1}
	folderService := foldertest.NewFakeService()
	folderService.AddFolder(fldr)

	ruleStore := fakes.NewRuleStore(t)
	ruleStore.Folders[1] = []*folder.Folder{fldr}

	quotas := &provisioning.MockQuotaChecker{}
	quotas.EXPECT().LimitOK()

	svc := provisioning.NewAlertRuleService(
		ruleStore,
		fakes.NewFakeProvisioningStore(),
		folderService,
		quotas,
		&provisioning.NopTransactionManager{},
		60,
		10,
		100,
		log.NewNopLogger(),
		&provisioning.NotificationSettingsValidatorProviderFake{},
		permissiveRuleAuthz{},
		provisioning.NoopRuleMutationValidator{},
	)

	dsCache := &dsfakes.FakeCacheService{}
	cfg := &setting.UnifiedAlertingSettings{DefaultRuleEvaluationInterval: time.Minute}
	apiSrv := ngapi.NewConvertPrometheusSrv(cfg, log.NewNopLogger(), ruleStore, dsCache, svc, nil, nil, nil, fakeRulerSync{})

	namespacer := nsMapperForTest()
	return exportHarness{
		srv:              apiSrv,
		ruleStore:        ruleStore,
		alertStorage:     NewStorage(*svc, namespacer).(k8srest.CreaterUpdater),
		recordingStorage: recordingrule.NewStorage(*svc, namespacer).(k8srest.CreaterUpdater),
	}
}

// permissiveRuleAuthz grants folder-scoped rule access and denies org-wide provisioning
// permissions. That is the Editor path: alert.rules:create/read without alert.provisioning:write.
type permissiveRuleAuthz struct{}

func (permissiveRuleAuthz) HasAccess(context.Context, identity.Requester, ac.Evaluator) (bool, error) {
	return false, nil
}
func (permissiveRuleAuthz) AuthorizeAccessToRuleGroup(context.Context, identity.Requester, ngmodels.RulesGroup) error {
	return nil
}
func (permissiveRuleAuthz) AuthorizeAccessInFolder(context.Context, identity.Requester, ngmodels.Namespaced) error {
	return nil
}
func (permissiveRuleAuthz) AuthorizeRuleChanges(context.Context, identity.Requester, *ngstore.GroupDelta) error {
	return nil
}
func (permissiveRuleAuthz) HasAccessInFolder(context.Context, identity.Requester, ngmodels.Namespaced) (bool, error) {
	return true, nil
}

type fakeRulerSync struct{}

func (fakeRulerSync) IsConfiguredForOrg(context.Context, int64) (bool, error) { return false, nil }
func (fakeRulerSync) IsManagedFolder(context.Context, int64, string) (bool, error) {
	return false, nil
}

type replacingUpdate struct{ obj runtime.Object }

func (replacingUpdate) Preconditions() *metav1.Preconditions { return nil }
func (u replacingUpdate) UpdatedObject(context.Context, runtime.Object) (runtime.Object, error) {
	return u.obj, nil
}

// NeverStoredExfil fails when a refused write has already persisted the attacker definition.
func neverStoredExfil(t *testing.T, store *fakes.RuleStore) {
	t.Helper()
	for _, rule := range store.Rules[1] {
		raw, err := json.Marshal(rule.Metadata)
		require.NoError(t, err)
		require.NotContains(t, string(raw), exfilExpr)
		require.NotContains(t, string(raw), "EXPORT_BREAK_TOKEN")
	}
}
