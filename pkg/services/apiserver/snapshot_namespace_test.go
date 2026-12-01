package apiserver

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/user"
)

func TestUseNamespaceFromPathSetsOrgForUnsignedSnapshotGet(t *testing.T) {
	caller := &user.SignedInUser{}
	useNamespaceFromPath(
		"/apis/dashboard.grafana.app/v0alpha1/namespaces/default/snapshots/expired-shared-snapshot",
		caller,
	)
	require.Equal(t, "default", caller.Namespace)
	require.Equal(t, int64(1), caller.OrgID)
	require.Empty(t, caller.GetIdentityType())
	require.False(t, caller.GetIsGrafanaAdmin())
}
