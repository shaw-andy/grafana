package setting

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// maxMaterializedGitEntries matches the cap enforced by the git repository
// tests in apps/provisioning/pkg/repository/git/tree_bounds_test.go. The
// shipped resource quota has to be a positive limit inside that cap. Zero
// means unlimited and is applied only after a sync has already loaded the
// git tree.
func TestProvisioningResourceQuotaDefaultsToAFiniteCap(t *testing.T) {
	skipStaticRootValidation = true

	cfg := NewCfg()
	err := cfg.Load(CommandLineArgs{HomePath: "../../", Config: "../../conf/defaults.ini"})
	require.NoError(t, err)

	require.True(t, cfg.ProvisioningEnabled)
	require.Greater(t, cfg.ProvisioningMaxResourcesPerRepository, int64(0))
	require.LessOrEqual(t, cfg.ProvisioningMaxResourcesPerRepository, int64(1000))
}
