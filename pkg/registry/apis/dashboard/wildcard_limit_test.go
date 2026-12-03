package dashboard

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/dashboards/dashboardaccess"
	"github.com/grafana/grafana/pkg/services/user"
)

// Query parameters on the dashboard search route are copied into the same
// index query the per-kind search API builds. A pattern past these bounds is
// the uncapped wildcard that route must not forward.
const (
	maxWildcardPatternRunes = 64
	maxWildcardStars        = 4
)

func TestConvertHttpSearchRequest_RefusesUncappedWildcardQuery(t *testing.T) {
	user := &user.SignedInUser{Namespace: "default", OrgID: 1}
	patterns := map[string]string{
		"too many asterisks": strings.Repeat("a*", maxWildcardStars+1),
		"pattern too long":   "h" + strings.Repeat("*", maxWildcardStars+maxWildcardPatternRunes),
	}
	for name, pattern := range patterns {
		t.Run(name, func(t *testing.T) {
			params := url.Values{}
			params.Set("query", pattern)
			params.Set("type", "dashboard")
			req, err := convertHttpSearchRequestToResourceSearchRequest(params, user, func(dashboardaccess.PermissionType) ([]string, error) {
				return nil, nil
			})
			if err != nil {
				require.Nil(t, req)
				return
			}
			require.NotNil(t, req)
			require.Truef(t, len(req.Query) <= maxWildcardPatternRunes && strings.Count(req.Query, "*") <= maxWildcardStars,
				"dashboard search forwarded unbounded wildcard %q", req.Query)
		})
	}
}
