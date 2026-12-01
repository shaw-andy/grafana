package app

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/grafana/grafana-app-sdk/resource"
	advisorv0alpha1 "github.com/grafana/grafana/apps/advisor/pkg/apis/advisor/v0alpha1"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks"
	"github.com/grafana/grafana/apps/advisor/pkg/app/checks/authchecks"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/ssosettingsimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
)

// listSettingValues are stored SSO list settings. Each starts with '[' and does
// not decode to an array of strings, which is the input the list-format step
// copies into a check report. The tokens are the parts that must not appear
// in that report; they contain no JSON punctuation, so escaping cannot hide them.
var listSettingValues = map[string]string{
	"allowed_domains":           `["list-value-allowed-domains"`,
	"allowed_groups":            `["list-value-allowed-groups"`,
	"allowed_organizations":     `[{"org":"list-value-allowed-organizations"}]`,
	"role_values_none":          `[{"role":"list-value-role-none"}]`,
	"role_values_grafana_admin": `["list-value-role-grafana-admin", 1]`,
	"role_values_admin":         `["list-value-role-admin"`,
	"role_values_editor":        `["list-value-role-editor"`,
	"role_values_viewer":        `["list-value-role-viewer"`,
}

var listSettingTokens = []string{
	"list-value-allowed-domains",
	"list-value-allowed-groups",
	"list-value-allowed-organizations",
	"list-value-role-none",
	"list-value-role-grafana-admin",
	"list-value-role-admin",
	"list-value-role-editor",
	"list-value-role-viewer",
	"list-value-other-provider-group",
}

const otherProviderValue = `["list-value-other-provider-group"`

// TestOrgAdminSSOCheckReportOmitsListSettingValues stores malformed SSO list
// settings, runs the advisor SSO check the way admission does, and reads the
// check back. The report an organization administrator can read must not
// contain those setting values.
func TestOrgAdminSSOCheckReportOmitsListSettingValues(t *testing.T) {
	svc := newSSOServiceWithMalformedLists(t)
	orgAdmin := orgAdminUser(t)

	// The settings service returns the stored strings to whatever caller it is
	// given. It does not consult settings:read.
	stored, err := svc.ListWithRedactedSecrets(identity.WithRequester(context.Background(), orgAdmin))
	require.NoError(t, err)
	storedText := mustJSON(t, stored)
	for _, token := range listSettingTokens {
		require.Contains(t, storedText, token, "stored list value must reach ListWithRedactedSecrets")
	}

	const namespace = "org-2"
	orgID, err := getOrgIDFromNamespace(namespace)
	require.NoError(t, err)
	require.Equal(t, int64(2), orgID)

	obj := newSSOCheck(t, namespace)
	client := &recordingCheckClient{obj: obj}
	typesClient := &mockTypesClient{}

	// Admission drops the organization administrator and runs the check as the
	// service identity. That identity lists every provider.
	ctx := identity.WithRequester(context.Background(), orgAdmin)
	ctx = identity.WithServiceIdentityContext(context.WithoutCancel(ctx), orgID)
	require.True(t, identity.IsServiceIdentity(ctx))

	t.Run("create", func(t *testing.T) {
		require.NoError(t, processCheck(ctx, logging.DefaultLogger, client, typesClient, obj, authchecks.New(svc)))

		// Reading the check is the organization administrator's GET. The status
		// patch is what storage persists and returns with the object.
		require.NotEmpty(t, client.patched)
		visible := mustJSON(t, obj) + string(joinBytes(client.patched))
		for _, token := range listSettingTokens {
			require.NotContains(t, visible, token, "check report contains an SSO list setting")
		}
	})

	t.Run("retry", func(t *testing.T) {
		// Retry loads one provider through GetForProviderWithRedactedSecrets and
		// writes that provider's failures back onto the same check.
		retryObj := newSSOCheck(t, namespace)
		retryClient := &recordingCheckClient{obj: retryObj}
		for _, provider := range []string{social.GenericOAuthProviderName, social.GitHubProviderName} {
			retryObj.SetAnnotations(map[string]string{
				checks.StatusAnnotation: checks.StatusAnnotationProcessed,
				checks.RetryAnnotation:  provider,
			})
			require.NoError(t, processCheckRetry(ctx, logging.DefaultLogger, retryClient, typesClient, retryObj, authchecks.New(svc)))
		}
		require.NotEmpty(t, retryClient.patched)
		visible := mustJSON(t, retryObj) + string(joinBytes(retryClient.patched))
		for _, token := range listSettingTokens {
			require.NotContains(t, visible, token, "retried check report contains an SSO list setting")
		}
	})
}

func newSSOServiceWithMalformedLists(t *testing.T) *ssosettingsimpl.Service {
	t.Helper()

	iniFile, err := ini.Load([]byte(""))
	require.NoError(t, err)
	cfg := &setting.Cfg{Raw: iniFile}
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)

	sqlStore := sqlstore.NewTestStore(t)
	svc := ssosettingsimpl.ProvideReadOnlyService(
		cfgProvider,
		legacysql.NewDatabaseProvider(sqlStore),
		fakes.NewFakeSecretsService(),
	)
	svc.RegisterReloadable(social.GenericOAuthProviderName, acceptSSOSettings{})
	svc.RegisterReloadable(social.GitHubProviderName, acceptSSOSettings{})

	grafanaAdmin := &user.SignedInUser{
		UserID:         1,
		UserUID:        "grafana-admin",
		OrgID:          1,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: true,
	}
	ctx := identity.WithRequester(context.Background(), grafanaAdmin)

	generic := map[string]any{}
	for key, value := range listSettingValues {
		generic[key] = value
	}
	require.NoError(t, svc.Upsert(ctx, &models.SSOSettings{
		Provider: social.GenericOAuthProviderName,
		Settings: generic,
	}, grafanaAdmin))
	require.NoError(t, svc.Upsert(ctx, &models.SSOSettings{
		Provider: social.GitHubProviderName,
		Settings: map[string]any{"allowed_groups": otherProviderValue},
	}, grafanaAdmin))
	return svc
}

func newSSOCheck(t *testing.T, namespace string) *advisorv0alpha1.Check {
	t.Helper()
	obj := &advisorv0alpha1.Check{}
	obj.SetName("check-1")
	obj.SetNamespace(namespace)
	obj.SetLabels(map[string]string{checks.TypeLabel: authchecks.CheckID})
	obj.SetAnnotations(map[string]string{})
	meta, err := utils.MetaAccessor(obj)
	require.NoError(t, err)
	meta.SetCreatedBy("user:2")
	return obj
}

func orgAdminUser(t *testing.T) *user.SignedInUser {
	t.Helper()
	return &user.SignedInUser{
		UserID:         2,
		UserUID:        "org-admin",
		OrgID:          2,
		OrgRole:        org.RoleAdmin,
		IsGrafanaAdmin: false,
		Namespace:      "org-2",
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	return string(raw)
}

func joinBytes(parts [][]byte) []byte {
	out := make([]byte, 0)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// acceptSSOSettings stands in for a provider reloadable. Upsert calls it after
// the stored map is assembled and does not change list values.
type acceptSSOSettings struct{}

func (acceptSSOSettings) Validate(context.Context, models.SSOSettings, models.SSOSettings, identity.Requester) error {
	return nil
}

func (acceptSSOSettings) Reload(context.Context, models.SSOSettings) error {
	return nil
}

type recordingCheckClient struct {
	resource.Client
	obj     *advisorv0alpha1.Check
	patched [][]byte
}

func (c *recordingCheckClient) Get(context.Context, resource.Identifier) (resource.Object, error) {
	return c.obj, nil
}

func (c *recordingCheckClient) PatchInto(_ context.Context, _ resource.Identifier, req resource.PatchRequest, opts resource.PatchOptions, _ resource.Object) error {
	raw, err := json.Marshal(req.Operations[0].Value)
	if err != nil {
		return err
	}
	c.patched = append(c.patched, raw)
	if opts.Subresource == "status" {
		switch status := req.Operations[0].Value.(type) {
		case advisorv0alpha1.CheckStatus:
			c.obj.Status = status
		case *advisorv0alpha1.CheckStatus:
			c.obj.Status = *status
		}
	}
	return nil
}
