package rules

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/require"

	alertingv0alpha1 "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	appalertrule "github.com/grafana/grafana/apps/alerting/rules/pkg/app/alertrule"
	rulesconfig "github.com/grafana/grafana/apps/alerting/rules/pkg/app/config"
	"github.com/grafana/grafana/apps/alerting/rules/pkg/app/validation"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/folder"
	"github.com/grafana/grafana/pkg/services/ngalert"
	ngaccesscontrol "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngapi "github.com/grafana/grafana/pkg/services/ngalert/api"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	ngstore "github.com/grafana/grafana/pkg/services/ngalert/store"
	"github.com/grafana/grafana/pkg/services/user"
)

func TestAdmissionPolicyRoutingRequiresRouteReadOnThatPolicy(t *testing.T) {
	validate := newNotificationSettingsValidator(&ngalert.AlertNG{
		Api: &ngapi.API{
			AlertingStore: admissionConfigStore{raw: admissionAlertmanagerConfig()},
			AccessControl: acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		},
	})

	settings := alertingv0alpha1.AlertRuleNotificationSettings{
		NamedRoutingTree: &alertingv0alpha1.AlertRuleNamedRoutingTree{
			Type:        alertingv0alpha1.AlertRuleNotificationSettingsTypeNamedRoutingTree,
			RoutingTree: "restricted-policy",
		},
	}
	converted, err := alertrule.ConvertNotificationSettings(&settings)
	require.NoError(t, err)
	require.NotNil(t, converted.PolicyRouting)
	require.Equal(t, "restricted-policy", converted.PolicyRouting.Policy)

	t.Run("caller who can read a different policy is denied", func(t *testing.T) {
		ctx := identity.WithRequester(context.Background(), admissionCaller("sibling-policy"))
		err := validate(ctx, settings)
		require.ErrorIs(t, err, ngaccesscontrol.ErrAuthorizationBase)
	})

	t.Run("caller who can read the named policy is allowed and the policy is unchanged", func(t *testing.T) {
		ctx := identity.WithRequester(context.Background(), admissionCaller("restricted-policy"))
		require.NoError(t, validate(ctx, settings))
		again, err := alertrule.ConvertNotificationSettings(&settings)
		require.NoError(t, err)
		require.Equal(t, "restricted-policy", again.PolicyRouting.Policy)
	})

	t.Run("write admission rejects the managed route label when the caller cannot read that policy", func(t *testing.T) {
		cfg := rulesconfig.RuntimeConfig{
			FolderValidator:               func(context.Context, string) (bool, error) { return true, nil },
			BaseEvaluationInterval:        60 * time.Second,
			ReservedLabelKeys:             ngmodels.LabelsUserCannotSpecify,
			NotificationSettingsValidator: validate,
		}
		rule := admissionAlertRule()
		rule.Spec.Labels = map[string]alertingv0alpha1.AlertRuleTemplateString{
			ngmodels.NamedRouteLabel: "restricted-policy",
		}
		ctx := identity.WithRequester(context.Background(), admissionCaller("sibling-policy"))
		err := appalertrule.ValidateWrite(cfg)(ctx, validation.Request[*alertingv0alpha1.AlertRule]{
			Action: resource.AdmissionActionCreate,
			Object: rule,
		})
		require.Error(t, err)
		if !errors.Is(err, ngaccesscontrol.ErrAuthorizationBase) {
			require.ErrorContains(t, err, ngmodels.NamedRouteLabel)
		}
	})
}

type admissionConfigStore struct {
	raw string
}

func (s admissionConfigStore) GetLatestAlertmanagerConfiguration(context.Context, int64) (*ngmodels.AlertConfiguration, error) {
	return &ngmodels.AlertConfiguration{AlertmanagerConfiguration: s.raw}, nil
}

func (s admissionConfigStore) GetAllLatestAlertmanagerConfiguration(context.Context) ([]*ngmodels.AlertConfiguration, error) {
	return nil, errors.New("not used")
}

func (s admissionConfigStore) SaveAlertmanagerConfiguration(context.Context, *ngmodels.SaveAlertmanagerConfigurationCmd) error {
	return errors.New("not used")
}

func (s admissionConfigStore) SaveAlertmanagerConfigurationWithCallback(context.Context, *ngmodels.SaveAlertmanagerConfigurationCmd, ngstore.SaveCallback) error {
	return errors.New("not used")
}

func (s admissionConfigStore) UpdateAlertmanagerConfiguration(context.Context, *ngmodels.SaveAlertmanagerConfigurationCmd) error {
	return errors.New("not used")
}

func (s admissionConfigStore) MarkConfigurationAsApplied(context.Context, *ngmodels.MarkConfigurationAsAppliedCmd) error {
	return errors.New("not used")
}

func (s admissionConfigStore) GetAppliedConfigurations(context.Context, int64, int) ([]*ngmodels.HistoricAlertConfiguration, error) {
	return nil, errors.New("not used")
}

func (s admissionConfigStore) GetHistoricalConfiguration(context.Context, int64, int64) (*ngmodels.HistoricAlertConfiguration, error) {
	return nil, errors.New("not used")
}

func admissionAlertmanagerConfig() string {
	return `{
		"alertmanager_config": {
			"route": {"receiver": "default-receiver"},
			"receivers": [
				{"name": "default-receiver"},
				{"name": "restricted-receiver"},
				{"name": "sibling-receiver"}
			]
		},
		"managed_routes": {
			"restricted-policy": {"receiver": "restricted-receiver"},
			"sibling-policy": {"receiver": "sibling-receiver"}
		}
	}`
}

func admissionCaller(readablePolicy string) *user.SignedInUser {
	return &user.SignedInUser{
		UserID: 7,
		OrgID:  1,
		Permissions: map[int64]map[string][]string{
			1: {
				accesscontrol.ActionAlertingManagedRoutesRead: {
					ngmodels.ScopeRoutesProvider.GetResourceScopeUID(readablePolicy),
				},
				accesscontrol.ActionAlertingRuleCreate: {
					folder.ScopeFoldersProvider.GetResourceScopeUID("f1"),
				},
			},
		},
	}
}

func admissionAlertRule() *alertingv0alpha1.AlertRule {
	rule := &alertingv0alpha1.AlertRule{}
	rule.SetGroupVersionKind(alertingv0alpha1.AlertRuleKind().GroupVersionKind())
	rule.Name = "rule-1"
	rule.Namespace = "org-1"
	rule.Annotations = map[string]string{alertingv0alpha1.FolderAnnotationKey: "f1"}
	rule.Spec = alertingv0alpha1.AlertRuleSpec{
		Title:        "restricted",
		Trigger:      alertingv0alpha1.AlertRuleIntervalTrigger{Interval: alertingv0alpha1.AlertRulePromDuration("60s")},
		Expressions:  alertingv0alpha1.AlertRuleExpressionMap{"A": {Model: map[string]any{"expr": "1"}, Source: new(true)}},
		NoDataState:  alertingv0alpha1.DefaultNoDataState,
		ExecErrState: alertingv0alpha1.DefaultExecErrState,
	}
	return rule
}
