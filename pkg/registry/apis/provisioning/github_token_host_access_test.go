package provisioning

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/org"
)

func TestGitHubInstallationTokenRepositoryWriterGrantedToOrgAdmin(t *testing.T) {
	var writer *struct {
		actions []string
		grants  []string
	}
	for _, reg := range FixedRoleRegistrations() {
		if reg.Role.Name != "fixed:provisioning.repositories:writer" {
			continue
		}
		actions := make([]string, 0, len(reg.Role.Permissions))
		for _, permission := range reg.Role.Permissions {
			actions = append(actions, permission.Action)
		}
		writer = &struct {
			actions []string
			grants  []string
		}{actions: actions, grants: reg.Grants}
	}

	require.NotNil(t, writer)
	require.Contains(t, writer.grants, string(org.RoleAdmin))
	require.Contains(t, writer.actions, ActionProvisioningRepositoriesWrite)
}
