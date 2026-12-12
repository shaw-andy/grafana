package api

import (
	"strings"
	"testing"
	"text/template"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/datasources/guardian"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginaccesscontrol"
)

func TestViewerCanReachTestDataStream(t *testing.T) {
	// OSS licensing reports every enterprise feature, including datasource
	// permission enforcement, as disabled. That grants the datasources reader
	// role to Viewer.
	regs := append(
		FixedRoleRegistrations(false, false),
		pluginaccesscontrol.FixedRoleRegistrations(false)...,
	)
	viewer := permissionsForRole(regs, string(org.RoleViewer))

	pluginScope := expandScope(t, pluginaccesscontrol.ScopeProvider.GetResourceScope(accesscontrol.Parameter(":pluginId")), map[string]string{
		":pluginId": "grafana-testdata-datasource",
	})
	require.Equal(t, "plugins:id:grafana-testdata-datasource", pluginScope)
	require.True(t, accesscontrol.EvalPermission(pluginaccesscontrol.ActionAppAccess, pluginScope).Evaluate(viewer),
		"viewer permissions: %#v", viewer[pluginaccesscontrol.ActionAppAccess])

	require.True(t, accesscontrol.EvalPermission(datasources.ActionQuery).Evaluate(viewer),
		"viewer is missing %s", datasources.ActionQuery)
	require.True(t, accesscontrol.EvalPermission(datasources.ActionQuery, "datasources:uid:testdata").Evaluate(viewer))

	none := permissionsForRole(regs, string(org.RoleNone))
	require.False(t, accesscontrol.EvalPermission(pluginaccesscontrol.ActionAppAccess, pluginScope).Evaluate(none))
	require.False(t, accesscontrol.EvalPermission(datasources.ActionQuery).Evaluate(none))

	canQuery, err := guardian.ProvideGuardian().New(1, nil).CanQuery(1)
	require.NoError(t, err)
	require.True(t, canQuery, "OSS datasource guardian allows every signed-in caller's query")
}

func permissionsForRole(regs []accesscontrol.RoleRegistration, role string) map[string][]string {
	perms := map[string][]string{}
	for _, reg := range regs {
		for builtIn := range accesscontrol.BuiltInRolesWithParents(reg.Grants) {
			if builtIn != role {
				continue
			}
			for _, permission := range reg.Role.Permissions {
				perms[permission.Action] = append(perms[permission.Action], permission.Scope)
			}
		}
	}
	return perms
}

func expandScope(t *testing.T, scope string, urlParams map[string]string) string {
	t.Helper()
	tmpl, err := template.New("scope").Parse(scope)
	require.NoError(t, err)
	var buf strings.Builder
	require.NoError(t, tmpl.Execute(&buf, map[string]any{"URLParams": urlParams}))
	return buf.String()
}
