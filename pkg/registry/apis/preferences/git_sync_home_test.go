package preferences

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	authnlib "github.com/grafana/authlib/authn"
	authlib "github.com/grafana/authlib/types"
	preferences "github.com/grafana/grafana/apps/preferences/pkg/apis/preferences/v1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/registry/apis/preferences/utils"
	"github.com/grafana/grafana/pkg/setting"
)

func preferenceAuthorizer() *utils.AuthorizeFromName {
	return &utils.AuthorizeFromName{
		AccessClient: authlib.FixedAccessClient(false),
		Resource: map[string][]utils.ResourceOwner{
			"preferences": {
				utils.NamespaceResourceOwner,
				utils.TeamResourceOwner,
				utils.UserResourceOwner,
			},
		},
	}
}

func TestProvisioningIdentityCanWriteAnyPreferenceOwner(t *testing.T) {
	ctx, _, err := identity.WithProvisioningIdentity(context.Background(), "default")
	require.NoError(t, err)
	authz := preferenceAuthorizer()

	for _, name := range []string{"namespace", "user-7", "team-red"} {
		t.Run(name, func(t *testing.T) {
			decision, reason, err := authz.Authorize(ctx, authorizer.AttributesRecord{
				Verb:            "create",
				APIGroup:        preferences.APIGroup,
				Resource:        "preferences",
				Name:            name,
				ResourceRequest: true,
			})
			require.NoError(t, err)
			require.Equal(t, authorizer.DecisionAllow, decision, "reason: %s", reason)
		})
	}
}

func TestViewerCannotCreateAnotherUsersPreferences(t *testing.T) {
	viewer := &identity.StaticRequester{
		Type:    authlib.TypeUser,
		UserUID: "viewer",
		OrgRole: identity.RoleViewer,
		AccessTokenClaims: &authnlib.Claims[authnlib.AccessTokenClaims]{
			Rest: authnlib.AccessTokenClaims{
				DelegatedPermissions: identity.ServiceIdentityClaims.Rest.DelegatedPermissions,
			},
		},
	}
	ctx := identity.WithRequester(context.Background(), viewer)
	decision, _, err := preferenceAuthorizer().Authorize(ctx, authorizer.AttributesRecord{
		Verb:            "create",
		APIGroup:        preferences.APIGroup,
		Resource:        "preferences",
		Name:            "user-7",
		ResourceRequest: true,
	})
	require.NoError(t, err)
	require.Equal(t, authorizer.DecisionDeny, decision)
}

func TestAdmissionAcceptsHomeDashboardUIDAndRejectsHomeURL(t *testing.T) {
	b := &APIBuilder{}
	uid := "attacker-dash"
	homeURL := "https://example.invalid/home"
	prefs := &preferences.Preferences{
		ObjectMeta: metav1.ObjectMeta{Name: "namespace", Namespace: "default"},
		Spec:       preferences.PreferencesSpec{HomeDashboardUID: &uid},
	}
	err := b.Validate(context.Background(), admission.NewAttributesRecord(
		prefs, nil, preferences.PreferencesResourceInfo.GroupVersionKind(),
		"default", "namespace", preferences.PreferencesResourceInfo.GroupVersionResource(),
		"", admission.Create, nil, false, nil,
	), nil)
	require.NoError(t, err)

	prefs.Spec.HomeURL = &homeURL
	err = b.Validate(context.Background(), admission.NewAttributesRecord(
		prefs, nil, preferences.PreferencesResourceInfo.GroupVersionKind(),
		"default", "namespace", preferences.PreferencesResourceInfo.GroupVersionResource(),
		"", admission.Create, nil, false, nil,
	), nil)
	require.Error(t, err)
}

func TestMergeUsesNamespaceHomeWhenUserHasNoPreference(t *testing.T) {
	uid := "attacker-dash"
	got, err := merge(DefaultSpec(&setting.Cfg{}), []preferences.Preferences{{
		ObjectMeta: metav1.ObjectMeta{Name: "namespace"},
		Spec:       preferences.PreferencesSpec{HomeDashboardUID: &uid},
	}})
	require.NoError(t, err)
	require.NotNil(t, got.Spec.HomeDashboardUID)
	require.Equal(t, uid, *got.Spec.HomeDashboardUID)
}
