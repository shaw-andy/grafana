package service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/apiserver/client"
	"github.com/grafana/grafana/pkg/services/dashboards"
	dashboardclient "github.com/grafana/grafana/pkg/services/dashboards/service/client"
	"github.com/grafana/grafana/pkg/services/search/model"
)

// FindPersistedDashboardsQuery.Title is wrapped as "*<title>*" and sent to the
// index. The value that reaches the index has to stay inside the same bounds
// as every other wildcard caller.
const (
	maxWildcardPatternRunes = 64
	maxWildcardStars        = 4
)

type namespaceOnlyClient struct {
	dashboardclient.K8sHandlerWithFallback
}

func (namespaceOnlyClient) GetNamespace(int64) string { return "default" }

func TestBuildDashboardSearchRequest_RefusesUncappedWildcardTitle(t *testing.T) {
	dr := &DashboardServiceImpl{k8sclient: namespaceOnlyClient{}}
	// The leading and trailing asterisks this builder adds are part of the
	// pattern the index sees, so the title itself is already over the star cap.
	title := strings.Repeat("a*", maxWildcardStars+1)
	req, err := dr.buildDashboardSearchRequest(&dashboards.FindPersistedDashboardsQuery{
		Title: title,
		Type:  model.TypeDashboard,
		Limit: 10,
		Page:  1,
	})
	if err != nil {
		require.Nil(t, req)
		return
	}
	require.NotNil(t, req)
	require.Truef(t, len(req.Query) <= maxWildcardPatternRunes && strings.Count(req.Query, "*") <= maxWildcardStars,
		"dashboard search request forwarded unbounded wildcard %q", req.Query)
}

// Keep the embedded client method set referenced so a future signature change
// fails this file instead of compiling a stub that no longer matches.
var _ client.K8sHandler = namespaceOnlyClient{}
