package search

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	model "github.com/grafana/grafana/apps/alerting/rules/pkg/apis/alerting/v0alpha1"
	"github.com/grafana/grafana/pkg/registry/apps/alerting/rules/alertrule"
)

// Cross-kind alert rule search copies a text leaf into the index query. Per-kind
// search already rejects asterisks; this path does not, and it shares the index.
const (
	maxWildcardPatternRunes = 64
	maxWildcardStars        = 4
)

func TestBuildSearchRequest_RefusesUncappedWildcardText(t *testing.T) {
	patterns := map[string]string{
		"too many asterisks": strings.Repeat("a*", maxWildcardStars+1),
		"pattern too long":   "h" + strings.Repeat("*", maxWildcardStars+maxWildcardPatternRunes),
	}
	for name, pattern := range patterns {
		t.Run(name, func(t *testing.T) {
			where := textLeaf(pattern)
			req, _, err := buildSearchRequest(model.CreateSearchRulesRequestBody{
				Where: &where,
			}, "default", alertrule.ResourceInfo.GroupResource(), nil)
			if err != nil {
				require.Nil(t, req)
				return
			}
			require.NotNil(t, req)
			require.Truef(t, len(req.Query) <= maxWildcardPatternRunes && strings.Count(req.Query, "*") <= maxWildcardStars,
				"alert rule search forwarded unbounded wildcard %q", req.Query)
		})
	}
}
