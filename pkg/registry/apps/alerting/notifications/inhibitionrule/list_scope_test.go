package inhibitionrule

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8suser "k8s.io/apiserver/pkg/authentication/user"
	k8sauthz "k8s.io/apiserver/pkg/authorization/authorizer"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	claims "github.com/grafana/authlib/types"
	model "github.com/grafana/grafana/apps/alerting/notifications/pkg/apis/alertingnotifications/v1beta1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	grafanauthz "github.com/grafana/grafana/pkg/services/apiserver/auth/authorizer"
	"github.com/grafana/grafana/pkg/services/apiserver/endpoints/request"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	ngmodels "github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/inhibition_rules"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage"
	v1 "github.com/grafana/grafana/pkg/services/ngalert/notifier/legacy_storage/v1"
	"github.com/grafana/grafana/pkg/services/ngalert/provisioning/validation"
)

const (
	listScopeOrgID      int64 = 1
	listScopeNamespace        = "default"
	allowedRuleUID            = "allowed-rule"
	secretRuleUID             = "secret-rule"
	allowedSourceValue        = "AllowedSource"
	secretSourceValue         = "SecretSource"
	importedSourceValue       = "ImportedSecret"
)

// importedAlertmanagerConfig is a Mimir/Prometheus config whose inhibit rule is
// loaded by the inhibition service when alertingImportAlertmanagerAPI is on.
const importedAlertmanagerConfig = `
route:
  receiver: default
receivers:
  - name: default
inhibit_rules:
  - source_matchers:
      - alertname=` + importedSourceValue + `
    target_matchers:
      - alertname=ImportedTarget
    equal:
      - region
`

func TestInhibitionRuleListIsLimitedToReadableRules(t *testing.T) {
	all, storage, ac, chain := setupInhibitionRuleList(t)

	t.Run("reader of one managed rule", func(t *testing.T) {
		user := inhibitionListUser(t, accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesRead,
			Scope:  ngmodels.ScopeInhibitionRulesProvider.GetResourceScopeUID(allowedRuleUID),
		})
		ctx := inhibitionListContext(user)

		decision, _, err := chain.Authorize(ctx, inhibitionListAttributes("list", "", "v1beta1", user))
		require.NoError(t, err)
		require.Equal(t, k8sauthz.DecisionAllow, decision)

		// v0alpha1 is the same authorizer and the same legacy storage.
		decision, _, err = chain.Authorize(ctx, inhibitionListAttributes("list", "", "v0alpha1", user))
		require.NoError(t, err)
		require.Equal(t, k8sauthz.DecisionAllow, decision)

		t.Run("unfiltered list", func(t *testing.T) {
			listed := listInhibitionRules(t, ctx, storage, nil)
			requireReadableSubset(t, ctx, ac, user, all, listed)
			requireMatcherValue(t, listed, allowedRuleUID, allowedSourceValue)
			requireNoMatcherValue(t, listed, secretSourceValue)
			requireNoMatcherValue(t, listed, importedSourceValue)
		})

		// A field selector that names another rule is still a list. The apiserver
		// keeps the verb as list and copies that name onto the attributes.
		t.Run("field selector for another rule", func(t *testing.T) {
			selector := fields.OneTermEqualSelector("metadata.name", secretRuleUID)
			decision, _, err := chain.Authorize(ctx, inhibitionListAttributes("list", secretRuleUID, "v1beta1", user))
			require.NoError(t, err)
			if decision == k8sauthz.DecisionAllow {
				selected := listInhibitionRules(t, ctx, storage, selector)
				requireReadableSubset(t, ctx, ac, user, all, selected)
				require.Empty(t, selected.Items)
			} else {
				require.Equal(t, k8sauthz.DecisionDeny, decision)
			}
		})

		t.Run("get checks the named rule", func(t *testing.T) {
			allowed := readInhibitionRule(t, ctx, chain, storage, allowedRuleUID, user)
			require.Equal(t, allowedSourceValue, allowed.Spec.SourceMatchers[0].Value)

			denied, ok := readInhibitionRuleIfAllowed(t, ctx, chain, storage, secretRuleUID, user)
			require.False(t, ok)
			require.Nil(t, denied)
			denied, ok = readInhibitionRuleIfAllowed(t, ctx, chain, storage, importedUID(t, all), user)
			require.False(t, ok)
			require.Nil(t, denied)
		})
	})

	t.Run("reader of only the imported rule", func(t *testing.T) {
		imported := importedUID(t, all)
		user := inhibitionListUser(t, accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesRead,
			Scope:  ngmodels.ScopeInhibitionRulesProvider.GetResourceScopeUID(imported),
		})
		ctx := inhibitionListContext(user)

		decision, _, err := chain.Authorize(ctx, inhibitionListAttributes("list", "", "v1beta1", user))
		require.NoError(t, err)
		require.Equal(t, k8sauthz.DecisionAllow, decision)

		listed := listInhibitionRules(t, ctx, storage, nil)
		requireReadableSubset(t, ctx, ac, user, all, listed)
		requireMatcherValue(t, listed, imported, importedSourceValue)
		requireNoMatcherValue(t, listed, secretSourceValue)
		requireNoMatcherValue(t, listed, allowedSourceValue)
	})

	t.Run("wildcard reader", func(t *testing.T) {
		user := inhibitionListUser(t, accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesRead,
			Scope:  ngmodels.ScopeInhibitionRulesAll,
		})
		assertAllRulesVisible(t, chain, storage, ac, user, all)
	})

	t.Run("legacy notifications reader", func(t *testing.T) {
		user := inhibitionListUser(t, accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsRead,
		})
		assertAllRulesVisible(t, chain, storage, ac, user, all)
	})

	t.Run("user with no inhibition read", func(t *testing.T) {
		user := inhibitionListUser(t)
		ctx := inhibitionListContext(user)

		decision, _, err := chain.Authorize(ctx, inhibitionListAttributes("list", "", "v1beta1", user))
		require.NoError(t, err)
		require.Equal(t, k8sauthz.DecisionDeny, decision)

		for _, uid := range []string{allowedRuleUID, secretRuleUID, importedUID(t, all)} {
			decision, _, err = chain.Authorize(ctx, inhibitionListAttributes("get", uid, "v1beta1", user))
			require.NoError(t, err)
			require.Equal(t, k8sauthz.DecisionDeny, decision, uid)
		}
	})
}

func assertAllRulesVisible(t *testing.T, chain k8sauthz.Authorizer, storage grafanarest.Storage, ac *ngac.InhibitionRuleAccess, user identity.Requester, all []v1.InhibitionRule) {
	t.Helper()
	ctx := inhibitionListContext(user)
	decision, _, err := chain.Authorize(ctx, inhibitionListAttributes("list", "", "v1beta1", user))
	require.NoError(t, err)
	require.Equal(t, k8sauthz.DecisionAllow, decision)

	listed := listInhibitionRules(t, ctx, storage, nil)
	requireReadableSubset(t, ctx, ac, user, all, listed)
	require.Len(t, listed.Items, len(all))
	requireMatcherValue(t, listed, allowedRuleUID, allowedSourceValue)
	requireMatcherValue(t, listed, secretRuleUID, secretSourceValue)
	requireMatcherValue(t, listed, importedUID(t, all), importedSourceValue)
}

func setupInhibitionRuleList(t *testing.T) ([]v1.InhibitionRule, grafanarest.Storage, *ngac.InhibitionRuleAccess, k8sauthz.Authorizer) {
	t.Helper()

	allowed := v1.NewInhibitionRule(
		allowedRuleUID,
		[]v1.Matcher{v1.NewMatcher(v1.MatcherEqual, "alertname", allowedSourceValue)},
		[]v1.Matcher{v1.NewMatcher(v1.MatcherEqual, "alertname", "AllowedTarget")},
		[]string{"instance"},
		ngmodels.ProvenanceNone,
	)
	secret := v1.NewInhibitionRule(
		secretRuleUID,
		[]v1.Matcher{v1.NewMatcher(v1.MatcherEqual, "alertname", secretSourceValue)},
		[]v1.Matcher{v1.NewMatcher(v1.MatcherEqual, "alertname", "SecretTarget")},
		[]string{"cluster"},
		ngmodels.ProvenanceNone,
	)

	revision := &legacy_storage.ConfigRevision{
		Config: &v1.AMConfigV1{
			InhibitionRules: map[v1.ResourceUID]v1.InhibitionRule{
				allowed.UID: allowed,
				secret.UID:  secret,
			},
			ExtraConfigs: []v1.ExtraConfiguration{{
				Identifier:         "test-mimir",
				AlertmanagerConfig: importedAlertmanagerConfig,
			}},
		},
	}
	store := &legacy_storage.AlertmanagerConfigStoreFake{
		GetFn: func(context.Context, int64) (*legacy_storage.ConfigRevision, error) {
			return revision, nil
		},
	}
	svc := inhibition_rules.NewService(
		store,
		log.NewNopLogger(),
		featuremgmt.WithFeatures(featuremgmt.FlagAlertingImportAlertmanagerAPI),
		validation.ValidateProvenanceRelaxed,
	)

	all, err := svc.GetInhibitionRules(context.Background(), listScopeOrgID)
	require.NoError(t, err)
	require.Len(t, all, 3)
	require.NotEmpty(t, importedUID(t, all))

	storage := NewStorage(svc, request.GetNamespaceMapper(nil))
	impl := acimpl.ProvideAccessControlTest()
	ruleAccess := ngac.NewInhibitionRuleAccess(impl)

	chain := grafanauthz.NewGrafanaBuiltInSTAuthorizer()
	apiAuthz := k8sauthz.AuthorizerFunc(func(ctx context.Context, attr k8sauthz.Attributes) (k8sauthz.Decision, string, error) {
		return Authorize(ctx, ruleAccess, attr)
	})
	for _, version := range []string{"v1beta1", "v0alpha1"} {
		chain.Register(schema.GroupVersion{Group: model.APIGroup, Version: version}, apiAuthz)
	}

	return all, storage, ruleAccess, chain
}

func inhibitionListUser(t *testing.T, perms ...accesscontrol.Permission) *identity.StaticRequester {
	t.Helper()
	actions := map[string][]string{}
	for _, perm := range perms {
		actions[perm.Action] = append(actions[perm.Action], perm.Scope)
	}
	return &identity.StaticRequester{
		Type:      claims.TypeUser,
		UserID:    42,
		OrgID:     listScopeOrgID,
		Namespace: listScopeNamespace,
		OrgRole:   identity.RoleNone,
		Permissions: map[int64]map[string][]string{
			listScopeOrgID: actions,
		},
	}
}

func inhibitionListContext(user identity.Requester) context.Context {
	return k8srequest.WithNamespace(identity.WithRequester(context.Background(), user), listScopeNamespace)
}

func inhibitionListAttributes(verb, name, version string, user k8suser.Info) k8sauthz.Attributes {
	return k8sauthz.AttributesRecord{
		User:            user,
		Verb:            verb,
		APIGroup:        model.APIGroup,
		APIVersion:      version,
		Resource:        ResourceInfo.GroupResource().Resource,
		Namespace:       listScopeNamespace,
		Name:            name,
		ResourceRequest: true,
	}
}

func listInhibitionRules(t *testing.T, ctx context.Context, storage grafanarest.Storage, selector fields.Selector) *model.InhibitionRuleList {
	t.Helper()
	obj, err := storage.List(ctx, &internalversion.ListOptions{FieldSelector: selector})
	require.NoError(t, err)
	list, ok := obj.(*model.InhibitionRuleList)
	require.True(t, ok)
	return list
}

func requireReadableSubset(t *testing.T, ctx context.Context, ac *ngac.InhibitionRuleAccess, user identity.Requester, stored []v1.InhibitionRule, listed *model.InhibitionRuleList) {
	t.Helper()
	readable := map[string]struct{}{}
	for _, rule := range stored {
		if err := ac.AuthorizeReadByUID(ctx, user, string(rule.UID)); err == nil {
			readable[string(rule.UID)] = struct{}{}
		}
	}
	for _, item := range listed.Items {
		_, ok := readable[item.Name]
		require.Truef(t, ok, "list returned %s, which AuthorizeReadByUID rejects", item.Name)
	}
	require.Len(t, listed.Items, len(readable))
}

func readInhibitionRule(t *testing.T, ctx context.Context, chain k8sauthz.Authorizer, storage grafanarest.Storage, name string, user identity.Requester) *model.InhibitionRule {
	t.Helper()
	got, ok := readInhibitionRuleIfAllowed(t, ctx, chain, storage, name, user)
	require.Truef(t, ok, "expected get of %s to be allowed", name)
	return got
}

func readInhibitionRuleIfAllowed(t *testing.T, ctx context.Context, chain k8sauthz.Authorizer, storage grafanarest.Storage, name string, user identity.Requester) (*model.InhibitionRule, bool) {
	t.Helper()
	decision, _, err := chain.Authorize(ctx, inhibitionListAttributes("get", name, "v1beta1", user))
	require.NoError(t, err)
	if decision != k8sauthz.DecisionAllow {
		return nil, false
	}
	obj, err := storage.Get(ctx, name, nil)
	require.NoError(t, err)
	rule, ok := obj.(*model.InhibitionRule)
	require.True(t, ok)
	require.Equal(t, name, rule.Name)
	return rule, true
}

func importedUID(t *testing.T, rules []v1.InhibitionRule) string {
	t.Helper()
	for _, rule := range rules {
		for _, matcher := range rule.SourceMatchers {
			if matcher.Value == importedSourceValue {
				return string(rule.UID)
			}
		}
	}
	require.FailNow(t, "imported inhibition rule was not loaded")
	return ""
}

func requireMatcherValue(t *testing.T, list *model.InhibitionRuleList, name, value string) {
	t.Helper()
	for _, item := range list.Items {
		if item.Name != name {
			continue
		}
		for _, matcher := range item.Spec.SourceMatchers {
			if matcher.Value == value {
				return
			}
		}
	}
	require.Failf(t, "missing matcher", "list has no rule %s with source matcher %s", name, value)
}

func requireNoMatcherValue(t *testing.T, list *model.InhibitionRuleList, value string) {
	t.Helper()
	for _, item := range list.Items {
		for _, matcher := range append(item.Spec.SourceMatchers, item.Spec.TargetMatchers...) {
			require.NotEqualf(t, value, matcher.Value, "rule %s leaked matcher %s", item.Name, value)
		}
		for _, equal := range item.Spec.Equal {
			require.NotEqualf(t, value, equal, "rule %s leaked equal label %s", item.Name, value)
		}
	}
}
