package recordingrule

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util"
)

const (
	bypassFolderUID   = "folder-1"
	bypassGroup       = "recorded-group"
	bypassOriginal    = "recorded_metric"
	bypassHijacked    = "hijacked_metric"
	bypassOriginalExp = "up"
	bypassHijackedExp = "vector(1)"
	bypassTargetDS    = "prom-ds"
	bypassHijackedDS  = "evil-ds"
)

// managedRecordingCases are the manager kinds file, API, and tool provisioning
// persist. Each one is immutable to an editor on the legacy ruler.
var managedRecordingCases = []struct {
	name    string
	manager utils.ManagerProperties
}{
	{name: "file", manager: utils.ManagerProperties{Kind: utils.ManagerKindClassicFP}},                                  //nolint:staticcheck
	{name: "api", manager: utils.ManagerProperties{Kind: utils.ManagerKindClassicAPI}},                                  //nolint:staticcheck
	{name: "converted prometheus", manager: utils.ManagerProperties{Kind: utils.ManagerKindClassicConvertedPrometheus}}, //nolint:staticcheck
	{name: "terraform", manager: utils.ManagerProperties{Kind: utils.ManagerKindTerraform, Identity: "tf-workspace"}},
	{name: "kubectl", manager: utils.ManagerProperties{Kind: utils.ManagerKindKubectl, Identity: "cluster-1"}},
	{name: "repo", manager: utils.ManagerProperties{Kind: utils.ManagerKindRepo, Identity: "git-repo"}},
}

// TestEditorCannotChangeProvisionedRecordingRule is the spec for the recording-rule
// provisioning bypass. An editor who can read and write rules in a folder, and who
// does not hold alert.provisioning:write or alert.rules.provisioning:write, must not
// be able to change or delete a recording rule whose stored manager is not unmanaged.
// Repeating the manager and provenance annotations returned by a read, or omitting
// them on delete, is not proof that the caller may act as that manager.
//
// These tests fail while the storage path treats that metadata as authorization.
func TestEditorCannotChangeProvisionedRecordingRule(t *testing.T) {
	for _, tc := range managedRecordingCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("update echoes stored manager and provenance", func(t *testing.T) {
				h := newBypassHarness(t, editorUser())
				target, sibling := h.seedPair(t, tc.manager)
				obj := h.read(t, target.UID)

				obj.Spec.Metric = bypassHijacked
				obj.Spec.TargetDatasourceUID = bypassHijackedDS
				for ref, expression := range obj.Spec.Expressions {
					expression.Model = map[string]any{"expr": bypassHijackedExp, "refId": ref}
					obj.Spec.Expressions[ref] = expression
				}

				_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
				h.requireUnchanged(t, err, target, sibling)
			})

			t.Run("delete supplies no manager of its own", func(t *testing.T) {
				h := newBypassHarness(t, editorUser())
				target, sibling := h.seedPair(t, tc.manager)

				_, _, err := h.storage.Delete(h.ctx, target.UID, nil, &metav1.DeleteOptions{})
				h.requireStillPresent(t, err, target, sibling)
			})

			t.Run("create stamps the caller manager onto a new rule", func(t *testing.T) {
				h := newBypassHarness(t, editorUser())
				template := h.seed(t, util.GenerateShortUID(), bypassOriginal, tc.manager)
				obj := h.read(t, template.UID)
				createdUID := util.GenerateShortUID()
				obj.Name = createdUID
				obj.ResourceVersion = ""
				obj.Spec.Title = "forged-" + createdUID
				obj.Spec.Metric = bypassHijacked
				// Create rejects group labels before it reads provenance. Drop them so
				// the request reaches the manager check with the copied annotations.
				if obj.Labels != nil {
					delete(obj.Labels, model.GroupLabelKey)
					delete(obj.Labels, model.GroupIndexLabelKey)
				}

				_, err := h.storage.Create(h.ctx, obj, nil, &metav1.CreateOptions{})
				if err == nil {
					t.Errorf("editor create of a %s-managed recording rule was accepted", tc.name)
				}
				if _, getErr := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: createdUID}); getErr == nil {
					t.Errorf("editor create persisted recording rule %s", createdUID)
				}
				h.requireRule(t, template.UID, bypassOriginal, bypassOriginalExp, bypassTargetDS)
			})
		})
	}
}

// TestEditorCannotUseCoarseProvenanceAsFileOrAPIManager covers the fallback in
// convertToDomainModel: a request that carries only the provenance annotation, with
// the manager annotations removed, still resolves to the classic file or API kind.
func TestEditorCannotUseCoarseProvenanceAsFileOrAPIManager(t *testing.T) {
	for _, tc := range []utils.ManagerProperties{
		{Kind: utils.ManagerKindClassicFP},                  //nolint:staticcheck
		{Kind: utils.ManagerKindClassicAPI},                 //nolint:staticcheck
		{Kind: utils.ManagerKindClassicConvertedPrometheus}, //nolint:staticcheck
	} {
		t.Run(string(tc.Kind), func(t *testing.T) {
			h := newBypassHarness(t, editorUser())
			target, sibling := h.seedPair(t, tc)
			obj := h.read(t, target.UID)
			stripManagerAnnotations(obj)
			obj.Spec.Metric = bypassHijacked
			for ref, expression := range obj.Spec.Expressions {
				expression.Model = map[string]any{"expr": bypassHijackedExp, "refId": ref}
				obj.Spec.Expressions[ref] = expression
			}

			_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
			h.requireUnchanged(t, err, target, sibling)
		})
	}
}

// TestCoarseProvenanceDoesNotAuthorizeSpecificManager guards the case the legacy
// provenance column collapses terraform, kubectl, and repo to a coarser value.
// Sending only that coarse annotation must not update the rule, and must not be
// treated as a match for the stored manager.
func TestCoarseProvenanceDoesNotAuthorizeSpecificManager(t *testing.T) {
	for _, tc := range []utils.ManagerProperties{
		{Kind: utils.ManagerKindTerraform, Identity: "tf-workspace"},
		{Kind: utils.ManagerKindKubectl, Identity: "cluster-1"},
		{Kind: utils.ManagerKindRepo, Identity: "git-repo"},
	} {
		t.Run(string(tc.Kind), func(t *testing.T) {
			h := newBypassHarness(t, editorUser())
			target, sibling := h.seedPair(t, tc)
			obj := h.read(t, target.UID)
			stripManagerAnnotations(obj)
			obj.Spec.Metric = bypassHijacked

			_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
			h.requireUnchanged(t, err, target, sibling)
			got, gerr := h.provenance.GetManagerProperties(context.Background(), target, target.OrgID)
			require.NoError(t, gerr)
			require.Equal(t, tc.Kind, got.Kind)
			require.Equal(t, tc.Identity, got.Identity)
		})
	}
}

// TestEditorCanChangeUnmanagedRecordingRule keeps ordinary editor edits working.
// A fix that rejects every recording-rule write fails this test.
func TestEditorCanChangeUnmanagedRecordingRule(t *testing.T) {
	h := newBypassHarness(t, editorUser())
	target, sibling := h.seedPair(t, utils.ManagerProperties{})
	obj := h.read(t, target.UID)
	obj.Spec.Metric = bypassHijacked
	obj.Spec.TargetDatasourceUID = bypassHijackedDS
	for ref, expression := range obj.Spec.Expressions {
		expression.Model = map[string]any{"expr": bypassHijackedExp, "refId": ref}
		obj.Spec.Expressions[ref] = expression
	}

	_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	h.requireRule(t, target.UID, bypassHijacked, bypassHijackedExp, bypassHijackedDS)
	h.requireRule(t, sibling.UID, "sibling_metric", "sibling_expr", bypassTargetDS)

	_, _, err = h.storage.Delete(h.ctx, target.UID, nil, &metav1.DeleteOptions{})
	require.NoError(t, err)
	_, getErr := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: target.UID})
	require.ErrorIs(t, getErr, ngmodels.ErrAlertRuleNotFound)
	h.requireRule(t, sibling.UID, "sibling_metric", "sibling_expr", bypassTargetDS)
}

// TestProvisionerCanChangeProvisionedRecordingRule keeps the provisioning write
// permission able to update and delete a rule it manages.
func TestProvisionerCanChangeProvisionedRecordingRule(t *testing.T) {
	manager := utils.ManagerProperties{Kind: utils.ManagerKindClassicFP} //nolint:staticcheck
	h := newBypassHarness(t, provisionerUser())
	target, sibling := h.seedPair(t, manager)
	obj := h.read(t, target.UID)
	obj.Spec.Metric = bypassHijacked
	for ref, expression := range obj.Spec.Expressions {
		expression.Model = map[string]any{"expr": bypassHijackedExp, "refId": ref}
		obj.Spec.Expressions[ref] = expression
	}

	_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	h.requireRule(t, target.UID, bypassHijacked, bypassHijackedExp, bypassTargetDS)
	h.requireRule(t, sibling.UID, "sibling_metric", "sibling_expr", bypassTargetDS)

	_, _, err = h.storage.Delete(h.ctx, target.UID, nil, &metav1.DeleteOptions{})
	require.NoError(t, err)
	_, getErr := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: target.UID})
	require.ErrorIs(t, getErr, ngmodels.ErrAlertRuleNotFound)
}

// TestRecordingRuleAuthorizerAllowsEditorWithoutProvisioningWrite records that the
// Kubernetes authorizer admits an editor who holds alert.rules:write and not the
// provisioning write permission. The provenance decision is not made here, so a
// fix that only denies the verb still has to enforce it in storage.
func TestRecordingRuleAuthorizerAllowsEditorWithoutProvisioningWrite(t *testing.T) {
	editor := editorUser()
	ctx := identity.WithRequester(context.Background(), editor)
	decision, _, err := Authorize(ctx, userPermsAC{}, authorizer.AttributesRecord{
		Verb:            "update",
		Resource:        ResourceInfo.GroupResource().Resource,
		Name:            "rule-uid",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)

	decision, _, err = Authorize(ctx, userPermsAC{}, authorizer.AttributesRecord{
		Verb:            "delete",
		Resource:        ResourceInfo.GroupResource().Resource,
		Name:            "rule-uid",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionAllow, decision)

	ok, err := userPermsAC{}.Evaluate(ctx, editor, ac.EvalAny(
		ac.EvalPermission(ac.ActionAlertingProvisioningWrite),
		ac.EvalPermission(ac.ActionAlertingRulesProvisioningWrite),
	))
	require.NoError(t, err)
	require.False(t, ok, "editor fixture must not hold provisioning write")
}

type bypassHarness struct {
	storage    *legacyStorage
	rules      *applyingRuleStore
	provenance *preservingProvenanceStore
	ctx        context.Context
}

func newBypassHarness(t *testing.T, usr *user.SignedInUser) *bypassHarness {
	t.Helper()
	rules := &applyingRuleStore{RuleStore: fakes.NewRuleStore(t)}
	provenance := newPreservingProvenanceStore()
	folders := foldertest.NewFakeService()
	folders.AddFolder(&folder.Folder{UID: bypassFolderUID, OrgID: 1, Title: "Rules"})
	folders.ExpectedFolder = &folder.Folder{UID: bypassFolderUID, OrgID: 1, Title: "Rules"}

	quotas := &provisioning.MockQuotaChecker{}
	quotas.EXPECT().CheckQuotaReached(mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	svc := provisioning.NewAlertRuleService(
		rules,
		provenance,
		folders,
		quotas,
		rules,
		60,
		10,
		100,
		log.NewNopLogger(),
		nil,
		ngac.NewRuleService(userPermsAC{}),
		nil,
	)
	return &bypassHarness{
		storage:    &legacyStorage{service: *svc, namespacer: nsMapperForTest()},
		rules:      rules,
		provenance: provenance,
		ctx:        identity.WithRequester(genericapirequest.WithNamespace(context.Background(), "default"), usr),
	}
}

func (h *bypassHarness) seed(t *testing.T, uid, metric string, manager utils.ManagerProperties) *ngmodels.AlertRule {
	t.Helper()
	rule := recordingRule(uid, metric, bypassOriginalExp)
	h.rules.PutRule(context.Background(), rule)
	require.NoError(t, h.provenance.SetManagerProperties(context.Background(), rule, rule.OrgID, manager))
	return rule
}

func (h *bypassHarness) seedPair(t *testing.T, manager utils.ManagerProperties) (target, sibling *ngmodels.AlertRule) {
	t.Helper()
	target = h.seed(t, util.GenerateShortUID(), bypassOriginal, manager)
	// The sibling is unmanaged and shares the group. A check that authorizes a
	// different rule than the one it writes fails these assertions.
	sibling = h.seed(t, util.GenerateShortUID(), "sibling_metric", utils.ManagerProperties{})
	sibling.Data[0].Model = json.RawMessage(`{"expr":"sibling_expr","refId":"A"}`)
	h.rules.PutRule(context.Background(), sibling)
	return target, sibling
}

func (h *bypassHarness) read(t *testing.T, uid string) *model.RecordingRule {
	t.Helper()
	obj, err := h.storage.Get(h.ctx, uid, &metav1.GetOptions{})
	require.NoError(t, err)
	rule, ok := obj.(*model.RecordingRule)
	require.True(t, ok)
	return rule
}

func (h *bypassHarness) requireUnchanged(t *testing.T, err error, target, sibling *ngmodels.AlertRule) {
	t.Helper()
	if err == nil {
		t.Errorf("write of provisioned recording rule %s was accepted", target.UID)
	}
	h.requireRule(t, target.UID, bypassOriginal, bypassOriginalExp, bypassTargetDS)
	h.requireRule(t, sibling.UID, "sibling_metric", "sibling_expr", bypassTargetDS)
}

func (h *bypassHarness) requireStillPresent(t *testing.T, err error, target, sibling *ngmodels.AlertRule) {
	t.Helper()
	if err == nil {
		t.Errorf("delete of provisioned recording rule %s was accepted", target.UID)
	}
	h.requireRule(t, target.UID, bypassOriginal, bypassOriginalExp, bypassTargetDS)
	h.requireRule(t, sibling.UID, "sibling_metric", "sibling_expr", bypassTargetDS)
}

func (h *bypassHarness) requireRule(t *testing.T, uid, metric, expr, targetDS string) {
	t.Helper()
	got, err := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: uid})
	require.NoError(t, err)
	require.NotNil(t, got.Record)
	require.Equal(t, metric, got.Record.Metric)
	require.Equal(t, targetDS, got.Record.TargetDatasourceUID)
	require.NotEmpty(t, got.Data)
	require.Contains(t, string(got.Data[0].Model), expr)
}

func recordingRule(uid, metric, expr string) *ngmodels.AlertRule {
	return &ngmodels.AlertRule{
		OrgID:           1,
		UID:             uid,
		GUID:            uid,
		Title:           "record " + uid,
		NamespaceUID:    bypassFolderUID,
		RuleGroup:       bypassGroup,
		IntervalSeconds: 60,
		Version:         1,
		Updated:         time.Unix(1_700_000_000, 0).UTC(),
		Record: &ngmodels.Record{
			Metric:              metric,
			From:                "A",
			TargetDatasourceUID: bypassTargetDS,
		},
		Data: []ngmodels.AlertQuery{{
			RefID:         "A",
			DatasourceUID: bypassTargetDS,
			Model:         json.RawMessage(fmt.Sprintf(`{"expr":%q,"refId":"A"}`, expr)),
			RelativeTimeRange: ngmodels.RelativeTimeRange{
				From: ngmodels.Duration(5 * time.Minute),
				To:   0,
			},
		}},
	}
}

func editorUser() *user.SignedInUser {
	return &user.SignedInUser{
		UserID:  2,
		UserUID: "editor-user",
		OrgID:   1,
		OrgRole: identity.RoleEditor,
		Permissions: map[int64]map[string][]string{
			1: editorPermissions(),
		},
	}
}

func provisionerUser() *user.SignedInUser {
	perms := editorPermissions()
	// Action with an empty scope list still grants an unscoped evaluator.
	perms[ac.ActionAlertingProvisioningWrite] = []string{}
	perms[ac.ActionAlertingRulesProvisioningWrite] = []string{}
	return &user.SignedInUser{
		UserID:      3,
		UserUID:     "provisioner-user",
		OrgID:       1,
		OrgRole:     identity.RoleAdmin,
		Permissions: map[int64]map[string][]string{1: perms},
	}
}

// editorPermissions matches the rules an Editor receives from the alerting writer
// role, plus folder read and datasource query, which editing a rule in a folder
// also requires. It does not include provisioning write.
func editorPermissions() map[string][]string {
	folderScope := []string{folder.ScopeFoldersAll}
	return map[string][]string{
		ac.ActionAlertingRuleRead:   folderScope,
		ac.ActionAlertingRuleCreate: folderScope,
		ac.ActionAlertingRuleUpdate: folderScope,
		ac.ActionAlertingRuleDelete: folderScope,
		folder.ActionFoldersRead:    folderScope,
		datasources.ActionQuery:     []string{datasources.ScopeAll},
	}
}

func stripManagerAnnotations(rule metav1.Object) {
	ann := rule.GetAnnotations()
	if ann == nil {
		return
	}
	delete(ann, utils.AnnoKeyManagerKind)
	delete(ann, utils.AnnoKeyManagerIdentity)
	delete(ann, utils.AnnoKeyManagerAllowsEdits)
	delete(ann, utils.AnnoKeyManagerSuspended)
}

type staticUpdate struct {
	obj runtime.Object
}

func (s staticUpdate) Preconditions() *metav1.Preconditions { return nil }

func (s staticUpdate) UpdatedObject(context.Context, runtime.Object) (runtime.Object, error) {
	return s.obj, nil
}

var _ rest.UpdatedObjectInfo = staticUpdate{}

// applyingRuleStore persists updates. The shared fake records UpdateAlertRules
// and leaves the saved rule untouched, which would hide a write that lands
// before an error is returned.
type applyingRuleStore struct {
	*fakes.RuleStore
}

func (s *applyingRuleStore) UpdateAlertRules(ctx context.Context, user *ngmodels.UserUID, updates []ngmodels.UpdateRule) error {
	if err := s.RuleStore.UpdateAlertRules(ctx, user, updates); err != nil {
		return err
	}
	for _, update := range updates {
		rule := update.New
		s.PutRule(ctx, &rule)
	}
	return nil
}

// preservingProvenanceStore keeps manager kind and identity the way
// DBstore.GetManagerProperties does when manager_kind is set. The shared fake
// collapses every manager to the coarse provenance column.
type preservingProvenanceStore struct {
	mu   sync.Mutex
	rows map[string]utils.ManagerProperties
}

func newPreservingProvenanceStore() *preservingProvenanceStore {
	return &preservingProvenanceStore{rows: map[string]utils.ManagerProperties{}}
}

func provenanceKey(org int64, o ngmodels.Provisionable) string {
	return fmt.Sprintf("%d\x00%s\x00%s", org, o.ResourceType(), o.ResourceID())
}

func (s *preservingProvenanceStore) GetProvenance(_ context.Context, o ngmodels.Provisionable, org int64) (ngmodels.Provenance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	props, ok := s.rows[provenanceKey(org, o)]
	if !ok {
		return ngmodels.ProvenanceNone, nil
	}
	return ngmodels.ManagerPropertiesToProvenance(props), nil
}

func (s *preservingProvenanceStore) GetProvenances(_ context.Context, org int64, resourceType string) (map[string]ngmodels.Provenance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]ngmodels.Provenance{}
	prefix := fmt.Sprintf("%d\x00%s\x00", org, resourceType)
	for key, props := range s.rows {
		if len(key) > len(prefix) && key[:len(prefix)] == prefix {
			out[key[len(prefix):]] = ngmodels.ManagerPropertiesToProvenance(props)
		}
	}
	return out, nil
}

func (s *preservingProvenanceStore) GetProvenancesByUIDs(ctx context.Context, org int64, resourceType string, uids []string) (map[string]ngmodels.Provenance, error) {
	all, err := s.GetProvenances(ctx, org, resourceType)
	if err != nil {
		return nil, err
	}
	out := map[string]ngmodels.Provenance{}
	for _, uid := range uids {
		if prov, ok := all[uid]; ok {
			out[uid] = prov
		}
	}
	return out, nil
}

func (s *preservingProvenanceStore) SetProvenance(_ context.Context, o ngmodels.Provisionable, org int64, p ngmodels.Provenance) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := provenanceKey(org, o)
	stored := s.rows[key]
	if ngmodels.ProvenanceMatchesManager(p, stored) {
		return nil
	}
	s.rows[key] = ngmodels.ProvenanceToManagerProperties(p)
	return nil
}

func (s *preservingProvenanceStore) DeleteProvenance(_ context.Context, o ngmodels.Provisionable, org int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows, provenanceKey(org, o))
	return nil
}

func (s *preservingProvenanceStore) GetManagerProperties(_ context.Context, o ngmodels.Provisionable, org int64) (utils.ManagerProperties, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	props, ok := s.rows[provenanceKey(org, o)]
	if !ok {
		return utils.ManagerProperties{}, nil
	}
	return props, nil
}

func (s *preservingProvenanceStore) GetAllManagerProperties(_ context.Context, org int64, resourceType string) (map[string]utils.ManagerProperties, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]utils.ManagerProperties{}
	prefix := fmt.Sprintf("%d\x00%s\x00", org, resourceType)
	for key, props := range s.rows {
		if len(key) > len(prefix) && key[:len(prefix)] == prefix {
			out[key[len(prefix):]] = props
		}
	}
	return out, nil
}

func (s *preservingProvenanceStore) SetManagerProperties(_ context.Context, o ngmodels.Provisionable, org int64, m utils.ManagerProperties) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[provenanceKey(org, o)] = m
	return nil
}

// userPermsAC evaluates access against the requester's permission map.
type userPermsAC struct{}

func (userPermsAC) Evaluate(_ context.Context, user identity.Requester, evaluator ac.Evaluator) (bool, error) {
	return evaluator.Evaluate(user.GetPermissions()), nil
}

func (userPermsAC) RegisterScopeAttributeResolver(string, ac.ScopeAttributeResolver) {}

func (userPermsAC) WithoutResolvers() ac.AccessControl { return userPermsAC{} }

func (userPermsAC) InvalidateResolverCache(int64, string) {}
