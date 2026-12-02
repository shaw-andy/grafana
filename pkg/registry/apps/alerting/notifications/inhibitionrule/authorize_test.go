package inhibitionrule

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	ngac "github.com/grafana/grafana/pkg/services/ngalert/accesscontrol"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/user"
)

const inhibitionCreateOrgID = int64(1)

func inhibitionUser(perms ...accesscontrol.Permission) *user.SignedInUser {
	return &user.SignedInUser{
		OrgID:   inhibitionCreateOrgID,
		OrgRole: org.RoleNone,
		Permissions: map[int64]map[string][]string{
			inhibitionCreateOrgID: accesscontrol.GroupScopesByAction(perms),
		},
	}
}

func decisionForCreate(t *testing.T, usr identity.Requester, name string) authorizer.Decision {
	t.Helper()
	ctx := identity.WithRequester(context.Background(), usr)
	decision, _, err := Authorize(ctx, ngac.NewInhibitionRuleAccess(acimpl.ProvideAccessControlTest()), authorizer.AttributesRecord{
		Verb:            "create",
		Resource:        ResourceInfo.GroupResource().Resource,
		Name:            name,
		ResourceRequest: true,
	})
	require.NoError(t, err)
	return decision
}

func TestAuthorizeCreate_SingleInhibitionRuleWrite(t *testing.T) {
	grantedRule := "allowed-rule"
	newRule := "hide-this-alert"
	singleScope := models.ScopeInhibitionRulesProvider.GetResourceScopeUID(grantedRule)

	t.Run("write on one existing rule does not allow creating a different rule", func(t *testing.T) {
		usr := inhibitionUser(accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite,
			Scope:  singleScope,
		})
		require.Equal(t, authorizer.DecisionDeny, decisionForCreate(t, usr, newRule))
	})

	t.Run("write on one existing rule does not allow creating that same uid as a new rule", func(t *testing.T) {
		usr := inhibitionUser(accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite,
			Scope:  singleScope,
		})
		// Authorizing the granted uid and then creating a rule must still be
		// refused: write on one rule is not permission to add rules.
		require.Equal(t, authorizer.DecisionDeny, decisionForCreate(t, usr, grantedRule))
	})

	t.Run("wildcard inhibition write allows create", func(t *testing.T) {
		usr := inhibitionUser(accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite,
			Scope:  models.ScopeInhibitionRulesAll,
		})
		require.Equal(t, authorizer.DecisionAllow, decisionForCreate(t, usr, newRule))
	})

	t.Run("legacy notifications write allows create", func(t *testing.T) {
		usr := inhibitionUser(accesscontrol.Permission{Action: accesscontrol.ActionAlertingNotificationsWrite})
		require.Equal(t, authorizer.DecisionAllow, decisionForCreate(t, usr, newRule))
	})

	t.Run("update of a different rule stays denied", func(t *testing.T) {
		usr := inhibitionUser(accesscontrol.Permission{
			Action: accesscontrol.ActionAlertingNotificationsInhibitionRulesWrite,
			Scope:  singleScope,
		})
		ctx := identity.WithRequester(context.Background(), usr)
		decision, _, err := Authorize(ctx, ngac.NewInhibitionRuleAccess(acimpl.ProvideAccessControlTest()), authorizer.AttributesRecord{
			Verb:            "update",
			Resource:        ResourceInfo.GroupResource().Resource,
			Name:            newRule,
			ResourceRequest: true,
		})
		require.NoError(t, err)
		require.Equal(t, authorizer.DecisionDeny, decision)
	})
}
