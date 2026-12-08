package setting

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// maxShippedRuleVersionRecordLimit is the most alert-rule versions one rule may
// retain under the configuration Grafana ships. Zero means cleanup is skipped,
// so the shipped value has to be a positive cap.
const maxShippedRuleVersionRecordLimit = 20

func TestShippedUnifiedAlertingVersionRetentionIsBounded(t *testing.T) {
	cfg := NewCfg()
	require.NoError(t, cfg.Load(CommandLineArgs{HomePath: "../../", Config: "../../conf/defaults.ini"}))

	require.NotNil(t, cfg.UnifiedAlerting.Enabled)
	require.True(t, *cfg.UnifiedAlerting.Enabled)
	require.GreaterOrEqual(t, cfg.UnifiedAlerting.RuleVersionRecordLimit, 1)
	require.LessOrEqual(t, cfg.UnifiedAlerting.RuleVersionRecordLimit, maxShippedRuleVersionRecordLimit)
}
