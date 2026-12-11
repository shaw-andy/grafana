package alertrule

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
	bypassGroup       = "alert-group"
	bypassOriginal    = "original-title"
	bypassHijacked    = "hijacked-title"
	bypassOriginalExp = "up"
	bypassHijackedExp = "vector(1)"
)

// Alert rules use the same legacy storage pattern and the same rule service as
// recording rules. These tests cover that entry point for every manager kind
// the service treats as a provenance match.
var managedAlertCases = []struct {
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

func TestEditorCannotChangeProvisionedAlertRule(t *testing.T) {
	for _, tc := range managedAlertCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("update echoes stored manager and provenance", func(t *testing.T) {
				h := newBypassHarness(t, editorUser())
				target, sibling := h.seedPair(t, tc.manager)
				obj := h.read(t, target.UID)
				obj.Spec.Title = bypassHijacked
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
				obj.Spec.Title = bypassHijacked

				_, err := h.storage.Create(h.ctx, obj, nil, &metav1.CreateOptions{})
				if err == nil {
					t.Errorf("editor create of a %s-managed alert rule was accepted", tc.name)
				}
				if _, getErr := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: createdUID}); getErr == nil {
					t.Errorf("editor create persisted alert rule %s", createdUID)
				}
				h.requireRule(t, template.UID, bypassOriginal, bypassOriginalExp)
			})
		})
	}
}

func TestEditorCannotUseCoarseProvenanceAsFileOrAPIAlertManager(t *testing.T) {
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
			obj.Spec.Title = bypassHijacked

			_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
			h.requireUnchanged(t, err, target, sibling)
		})
	}
}

func TestEditorCanChangeUnmanagedAlertRule(t *testing.T) {
	h := newBypassHarness(t, editorUser())
	target, sibling := h.seedPair(t, utils.ManagerProperties{})
	obj := h.read(t, target.UID)
	obj.Spec.Title = bypassHijacked
	for ref, expression := range obj.Spec.Expressions {
		expression.Model = map[string]any{"expr": bypassHijackedExp, "refId": ref}
		obj.Spec.Expressions[ref] = expression
	}

	_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	h.requireRule(t, target.UID, bypassHijacked, bypassHijackedExp)
	h.requireRule(t, sibling.UID, "sibling-title", "sibling_expr")
}

func TestProvisionerCanChangeProvisionedAlertRule(t *testing.T) {
	h := newBypassHarness(t, provisionerUser())
	target, sibling := h.seedPair(t, utils.ManagerProperties{Kind: utils.ManagerKindClassicFP}) //nolint:staticcheck
	obj := h.read(t, target.UID)
	obj.Spec.Title = bypassHijacked

	_, _, err := h.storage.Update(h.ctx, target.UID, staticUpdate{obj}, nil, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	h.requireRule(t, target.UID, bypassHijacked, bypassOriginalExp)
	h.requireRule(t, sibling.UID, "sibling-title", "sibling_expr")

	_, _, err = h.storage.Delete(h.ctx, target.UID, nil, &metav1.DeleteOptions{})
	require.NoError(t, err)
	_, getErr := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: target.UID})
	require.ErrorIs(t, getErr, ngmodels.ErrAlertRuleNotFound)
}

func TestAlertRuleAuthorizerAllowsEditorWithoutProvisioningWrite(t *testing.T) {
	editor := editorUser()
	ctx := identity.WithRequester(context.Background(), editor)
	for _, verb := range []string{"update", "delete", "create"} {
		decision, _, err := Authorize(ctx, userPermsAC{}, authorizer.AttributesRecord{
			Verb:            verb,
			Resource:        ResourceInfo.GroupResource().Resource,
			Name:            "rule-uid",
			ResourceRequest: true,
		})
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionAllow, decision, verb)
	}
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

func (h *bypassHarness) seed(t *testing.T, uid, title string, manager utils.ManagerProperties) *ngmodels.AlertRule {
	t.Helper()
	rule := alertingRule(uid, title, bypassOriginalExp)
	h.rules.PutRule(context.Background(), rule)
	require.NoError(t, h.provenance.SetManagerProperties(context.Background(), rule, rule.OrgID, manager))
	return rule
}

func (h *bypassHarness) seedPair(t *testing.T, manager utils.ManagerProperties) (target, sibling *ngmodels.AlertRule) {
	t.Helper()
	target = h.seed(t, util.GenerateShortUID(), bypassOriginal, manager)
	sibling = h.seed(t, util.GenerateShortUID(), "sibling-title", utils.ManagerProperties{})
	sibling.Data[0].Model = json.RawMessage(`{"expr":"sibling_expr","refId":"A"}`)
	h.rules.PutRule(context.Background(), sibling)
	return target, sibling
}

func (h *bypassHarness) read(t *testing.T, uid string) *model.AlertRule {
	t.Helper()
	obj, err := h.storage.Get(h.ctx, uid, &metav1.GetOptions{})
	require.NoError(t, err)
	rule, ok := obj.(*model.AlertRule)
	require.True(t, ok)
	return rule
}

func (h *bypassHarness) requireUnchanged(t *testing.T, err error, target, sibling *ngmodels.AlertRule) {
	t.Helper()
	if err == nil {
		t.Errorf("write of provisioned alert rule %s was accepted", target.UID)
	}
	h.requireRule(t, target.UID, bypassOriginal, bypassOriginalExp)
	h.requireRule(t, sibling.UID, "sibling-title", "sibling_expr")
}

func (h *bypassHarness) requireStillPresent(t *testing.T, err error, target, sibling *ngmodels.AlertRule) {
	t.Helper()
	if err == nil {
		t.Errorf("delete of provisioned alert rule %s was accepted", target.UID)
	}
	h.requireRule(t, target.UID, bypassOriginal, bypassOriginalExp)
	h.requireRule(t, sibling.UID, "sibling-title", "sibling_expr")
}

func (h *bypassHarness) requireRule(t *testing.T, uid, title, expr string) {
	t.Helper()
	got, err := h.rules.GetAlertRuleByUID(context.Background(), &ngmodels.GetAlertRuleByUIDQuery{OrgID: 1, UID: uid})
	require.NoError(t, err)
	require.Equal(t, title, got.Title)
	require.NotEmpty(t, got.Data)
	require.Contains(t, string(got.Data[0].Model), expr)
}

func alertingRule(uid, title, expr string) *ngmodels.AlertRule {
	return &ngmodels.AlertRule{
		OrgID:           1,
		UID:             uid,
		GUID:            uid,
		Title:           title,
		NamespaceUID:    bypassFolderUID,
		RuleGroup:       bypassGroup,
		IntervalSeconds: 60,
		Version:         1,
		Condition:       "A",
		NoDataState:     ngmodels.NoData,
		ExecErrState:    ngmodels.ErrorErrState,
		Updated:         time.Unix(1_700_000_000, 0).UTC(),
		Data: []ngmodels.AlertQuery{{
			RefID:         "A",
			DatasourceUID: "prom-ds",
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

type userPermsAC struct{}

func (userPermsAC) Evaluate(_ context.Context, user identity.Requester, evaluator ac.Evaluator) (bool, error) {
	return evaluator.Evaluate(user.GetPermissions()), nil
}

func (userPermsAC) RegisterScopeAttributeResolver(string, ac.ScopeAttributeResolver) {}

func (userPermsAC) WithoutResolvers() ac.AccessControl { return userPermsAC{} }

func (userPermsAC) InvalidateResolverCache(int64, string) {}
