package api

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/login/social"
	"github.com/grafana/grafana/pkg/registry/apps/advisor"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/ssosettings/models"
	"github.com/grafana/grafana/pkg/services/ssosettings/ssosettingstests"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// TestOrgAdminSSOSettingsAPIHidesListValues is the settings API half of the
// advisor disclosure. An organization administrator, who can read advisor
// checks, must not receive SSO list values from the settings API.
func TestOrgAdminSSOSettingsAPIHidesListValues(t *testing.T) {
	const marker = "list-value-allowed-groups"
	service := ssosettingstests.NewFakeService()
	service.ExpectedSSOSettings = []*models.SSOSettings{{
		Provider: social.GenericOAuthProviderName,
		Settings: map[string]any{"allowed_groups": marker},
		Source:   models.DB,
	}}
	service.ExpectedSSOSetting = service.ExpectedSSOSettings[0]

	server := setupTests(t, service)
	orgAdmin := &user.SignedInUser{
		UserID:  2,
		OrgID:   2,
		OrgRole: org.RoleAdmin,
		UserUID: "org-admin",
		Permissions: map[int64]map[string][]string{
			2: accesscontrol.GroupScopesByActionContext(context.Background(), orgAdminFixedPermissions()),
		},
	}

	listReq := server.NewRequest(http.MethodGet, "/api/v1/sso-settings", nil)
	webtest.RequestWithSignedInUser(listReq, orgAdmin)
	listRes, err := server.SendJSON(listReq)
	require.NoError(t, err)
	listBody := readBody(t, listRes)
	require.NotContains(t, listBody, marker, "settings list returned an SSO list value to an organization administrator")

	oneReq := server.NewRequest(http.MethodGet, "/api/v1/sso-settings/"+social.GenericOAuthProviderName, nil)
	webtest.RequestWithSignedInUser(oneReq, orgAdmin)
	oneRes, err := server.SendJSON(oneReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, oneRes.StatusCode)
	require.NotContains(t, readBody(t, oneRes), marker)

	writeReq := server.NewRequest(http.MethodPut, "/api/v1/sso-settings/"+social.GenericOAuthProviderName, nil)
	webtest.RequestWithSignedInUser(writeReq, orgAdmin)
	writeRes, err := server.SendJSON(writeReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, writeRes.StatusCode)
}

func orgAdminFixedPermissions() []accesscontrol.Permission {
	regs := append(accesscontrol.FixedRoleRegistrations(), advisor.FixedRoleRegistrations()...)
	perms := make([]accesscontrol.Permission, 0)
	for _, reg := range regs {
		for builtIn := range accesscontrol.BuiltInRolesWithParents(reg.Grants) {
			if builtIn != string(org.RoleAdmin) {
				continue
			}
			perms = append(perms, reg.Role.Permissions...)
		}
	}
	return perms
}

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return string(body)
}
