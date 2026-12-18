package service

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/pluginsintegration/pluginstore"
)

// typeChangesPluginDashboardsTarget reports whether joining typ into
// api/plugins/<typ>/dashboards can retarget the request. Slashes, backslashes,
// question marks, and hashes change the path or query. A type that is only ".."
// is a parent-directory segment even with no extra slash.
func typeChangesPluginDashboardsTarget(typ string) bool {
	if typ == "." || typ == ".." {
		return true
	}
	return strings.ContainsAny(typ, "/\\?#")
}

func TestAddDataSource_PathShapedTypeIsNotPersisted(t *testing.T) {
	for _, typ := range []string{"../../logout?", `..\..\logout?`} {
		t.Run(typ, func(t *testing.T) {
			dsService := initDSService(t)
			dsService.pluginStore = &pluginstore.FakePluginStore{}

			_, addErr := dsService.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
				OrgID:  42,
				Name:   "path-shaped",
				Type:   typ,
				Access: datasources.DS_ACCESS_PROXY,
			})

			stored, err := dsService.GetDataSources(context.Background(), &datasources.GetDataSourcesQuery{OrgID: 42})
			require.NoError(t, err)
			for _, row := range stored {
				require.Falsef(t, typeChangesPluginDashboardsTarget(row.Type),
					"stored datasource type %q can retarget api/plugins/<type>/dashboards (add error: %v)", row.Type, addErr)
			}
		})
	}
}

func TestAddDataSource_UnknownPluginTypeWithoutPathCharactersIsStored(t *testing.T) {
	dsService := initDSService(t)
	dsService.pluginStore = &pluginstore.FakePluginStore{}

	const pluginType = "not-installed-datasource"
	created, err := dsService.AddDataSource(context.Background(), &datasources.AddDataSourceCommand{
		OrgID:  42,
		Name:   "ordinary-unknown",
		Type:   pluginType,
		Access: datasources.DS_ACCESS_PROXY,
	})
	require.NoError(t, err)
	require.Equal(t, pluginType, created.Type)

	stored, err := dsService.GetDataSources(context.Background(), &datasources.GetDataSourcesQuery{OrgID: 42})
	require.NoError(t, err)
	require.Len(t, stored, 1)
	require.Equal(t, pluginType, stored[0].Type)
	require.False(t, typeChangesPluginDashboardsTarget(stored[0].Type))
}
