package alertrule

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/folder/foldertest"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning"
	"github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/ngalert/tests/fakes"
	"github.com/grafana/grafana/pkg/services/user"
)

func TestToAPIError(t *testing.T) {
	t.Run("validation failure becomes BadRequest", func(t *testing.T) {
		err := toAPIError("my-rule", fmt.Errorf("%w: missing annotations.summary", ngmodels.ErrAlertRuleFailedValidation))
		var statusErr *apierrors.StatusError
		require.ErrorAs(t, err, &statusErr)
		require.Equal(t, int32(400), statusErr.Status().Code)
	})

	t.Run("quota reached becomes Forbidden, naming the rule", func(t *testing.T) {
		err := toAPIError("my-rule", ngmodels.ErrQuotaReached)
		var statusErr *apierrors.StatusError
		require.ErrorAs(t, err, &statusErr)
		require.Equal(t, int32(403), statusErr.Status().Code)
		require.Equal(t, "my-rule", statusErr.Status().Details.Name)
	})

	t.Run("not found stays NotFound, naming the rule", func(t *testing.T) {
		err := toAPIError("my-rule", ngmodels.ErrAlertRuleNotFound)
		var statusErr *apierrors.StatusError
		require.ErrorAs(t, err, &statusErr)
		require.Equal(t, int32(404), statusErr.Status().Code)
		require.Equal(t, "my-rule", statusErr.Status().Details.Name)
	})

	t.Run("unrecognized error passes through unchanged", func(t *testing.T) {
		original := fmt.Errorf("boom")
		require.Same(t, original, toAPIError("my-rule", original))
	})
}

// failingRuleValidator always rejects, standing in for the real quality-policy gate
// without needing enterprise code in an OSS test.
type failingRuleValidator struct{}

func (failingRuleValidator) ValidateRuleMutations(context.Context, []*ngmodels.AlertRule, utils.ManagerProperties) error {
	return fmt.Errorf("%w: missing annotations.summary", ngmodels.ErrAlertRuleFailedValidation)
}

// fakeRuleAccessControl grants everything; only used to exercise the error-mapping path,
// not authorization itself.
type fakeRuleAccessControl struct{}

func (fakeRuleAccessControl) HasAccess(context.Context, identity.Requester, ac.Evaluator) (bool, error) {
	return true, nil
}
func (fakeRuleAccessControl) AuthorizeAccessToRuleGroup(context.Context, identity.Requester, ngmodels.RulesGroup) error {
	return nil
}
func (fakeRuleAccessControl) AuthorizeAccessInFolder(context.Context, identity.Requester, ngmodels.Namespaced) error {
	return nil
}
func (fakeRuleAccessControl) AuthorizeRuleChanges(context.Context, identity.Requester, *store.GroupDelta) error {
	return nil
}
func (fakeRuleAccessControl) AuthorizeNotificationSettings(context.Context, identity.Requester, *ngmodels.NotificationSettings) error {
	return nil
}
func (fakeRuleAccessControl) HasAccessInFolder(context.Context, identity.Requester, ngmodels.Namespaced) (bool, error) {
	return true, nil
}

func newTestLegacyStorage(t *testing.T, validator provisioning.RuleMutationValidator) *legacyStorage {
	t.Helper()
	return newTestLegacyStorageWithAuthz(t, validator, fakeRuleAccessControl{})
}

func newTestLegacyStorageWithAuthz(t *testing.T, validator provisioning.RuleMutationValidator, authz provisioning.RuleAccessControlService) *legacyStorage {
	t.Helper()
	ruleStore := fakes.NewRuleStore(t)
	provenanceStore := fakes.NewFakeProvisioningStore()
	quotas := provisioning.MockQuotaChecker{}
	quotas.EXPECT().LimitOK()
	folderService := foldertest.NewFakeService()
	folderService.ExpectedFolder = &folder.Folder{UID: "test-folder-uid", Title: "Test Folder"}

	svc := provisioning.NewAlertRuleService(
		ruleStore, provenanceStore, folderService, &quotas, ruleStore,
		60, 10, 100, log.NewNopLogger(), &provisioning.NotificationSettingsValidatorProviderFake{}, authz, validator,
	)
	return &legacyStorage{service: *svc, namespacer: nsMapperForTest()}
}

// TestCreate_QualityPolicyRejection exercises Create end-to-end, asserting the status
// code the caller actually receives when the quality policy rejects the rule.
func TestCreate_QualityPolicyRejection(t *testing.T) {
	s := newTestLegacyStorage(t, failingRuleValidator{})
	ctx := genericapirequest.WithNamespace(context.Background(), "default")
	ctx = identity.WithRequester(ctx, &user.SignedInUser{OrgID: 1, UserUID: "test-user"})

	rule := &model.AlertRule{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "no-summary-rule",
			Namespace: "default",
			Annotations: map[string]string{
				"grafana.app/folder": "test-folder-uid",
			},
		},
		Spec: model.AlertRuleSpec{
			Title:        "no-summary-rule",
			Trigger:      model.AlertRuleIntervalTrigger{Interval: "1m"},
			NoDataState:  model.AlertRuleNoDataStateNoData,
			ExecErrState: model.AlertRuleExecErrStateError,
			Expressions: model.AlertRuleExpressionMap{
				"A": model.AlertRuleExpression{
					Model:  map[string]interface{}{"type": "math", "expression": "1 == 1", "refId": "A"},
					Source: new(true),
				},
			},
		},
	}

	_, err := s.Create(ctx, rule, nil, &metav1.CreateOptions{})
	require.Error(t, err)
	var statusErr *apierrors.StatusError
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, int32(400), statusErr.Status().Code)
	require.Contains(t, statusErr.Status().Message, "missing annotations.summary")
}

// TestNotificationSettingsAuthorizedBeforeAdmission checks that receivers referenced by a rule are authorized
// before admission runs, because admission reports whether the referenced receivers and time intervals exist.
func TestNotificationSettingsAuthorizedBeforeAdmission(t *testing.T) {
	const folderUID = "test-folder-uid"
	folderScope := folder.ScopeFoldersProvider.GetResourceScopeUID(folderUID)
	newUser := func(receiverScopes ...string) *user.SignedInUser {
		return &user.SignedInUser{OrgID: 1, UserUID: "test-user", Permissions: map[int64]map[string][]string{
			1: {
				ac.ActionAlertingRuleRead:      {folderScope},
				ac.ActionAlertingRuleCreate:    {folderScope},
				ac.ActionAlertingRuleUpdate:    {folderScope},
				folder.ActionFoldersRead:       {folderScope},
				ac.ActionAlertingReceiversRead: receiverScopes,
			},
		}}
	}
	receiverScope := func(name string) string {
		return ngmodels.ScopeReceiversProvider.GetResourceScopeUID(ngmodels.NameToUid(name))
	}
	newRule := func(name, receiver string) *model.AlertRule {
		return &model.AlertRule{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Namespace:   "default",
				Annotations: map[string]string{model.FolderAnnotationKey: folderUID},
			},
			Spec: model.AlertRuleSpec{
				Title:        name,
				Trigger:      model.AlertRuleIntervalTrigger{Interval: "1m"},
				NoDataState:  model.AlertRuleNoDataStateNoData,
				ExecErrState: model.AlertRuleExecErrStateError,
				Expressions: model.AlertRuleExpressionMap{
					"A": model.AlertRuleExpression{
						Model:  map[string]interface{}{"type": "math", "expression": "1 == 1", "refId": "A"},
						Source: new(true),
					},
				},
				NotificationSettings: &model.AlertRuleNotificationSettings{
					SimplifiedRouting: &model.AlertRuleSimplifiedRouting{
						Type:     model.AlertRuleNotificationSettingsTypeSimplifiedRouting,
						Receiver: receiver,
					},
				},
			},
		}
	}
	withUser := func(u identity.Requester) context.Context {
		return identity.WithRequester(genericapirequest.WithNamespace(context.Background(), "default"), u)
	}

	errAdmission := errors.New("admission rejected the rule")
	var admitted []string
	admitCreate := func(_ context.Context, obj runtime.Object) error {
		admitted = append(admitted, obj.(*model.AlertRule).Name)
		return nil
	}
	rejectUpdate := func(_ context.Context, obj, _ runtime.Object) error {
		admitted = append(admitted, obj.(*model.AlertRule).Name)
		return errAdmission
	}

	s := newTestLegacyStorageWithAuthz(t, provisioning.NoopRuleMutationValidator{}, ngac.NewRuleService(acimpl.ProvideAccessControl(featuremgmt.WithFeatures())))
	restricted := newUser(receiverScope("allowed"))

	_, err := s.Create(withUser(newUser(ngmodels.ScopeReceiversAll)), newRule("existing", "hidden"), admitCreate, &metav1.CreateOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{"existing"}, admitted)

	t.Run("create with a receiver the user cannot read is rejected before admission", func(t *testing.T) {
		admitted = nil
		_, err := s.Create(withUser(restricted), newRule("created", "hidden"), admitCreate, &metav1.CreateOptions{})
		require.ErrorIs(t, err, ngac.ErrAuthorizationBase)
		require.Empty(t, admitted)
	})

	t.Run("update to a receiver the user cannot read is rejected before admission", func(t *testing.T) {
		admitted = nil
		_, _, err := s.Update(withUser(restricted), "existing", rest.DefaultUpdatedObjectInfo(newRule("existing", "other")), nil, rejectUpdate, false, &metav1.UpdateOptions{})
		require.ErrorIs(t, err, ngac.ErrAuthorizationBase)
		require.Empty(t, admitted)
	})

	t.Run("update that keeps the routing reaches admission", func(t *testing.T) {
		admitted = nil
		updated := newRule("existing", "hidden")
		updated.Spec.Title = "renamed"
		_, _, err := s.Update(withUser(restricted), "existing", rest.DefaultUpdatedObjectInfo(updated), nil, rejectUpdate, false, &metav1.UpdateOptions{})
		require.ErrorIs(t, err, errAdmission)
		require.Equal(t, []string{"existing"}, admitted)
	})

	t.Run("create with a receiver the user can read reaches admission", func(t *testing.T) {
		admitted = nil
		_, err := s.Create(withUser(restricted), newRule("allowed-rule", "allowed"), admitCreate, &metav1.CreateOptions{})
		require.NoError(t, err)
		require.Equal(t, []string{"allowed-rule"}, admitted)
	})
}
