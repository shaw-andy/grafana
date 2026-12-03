package search_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// Same bounds the search translators enforce. Wildcard construction inside the
// index has to apply them too, because dashboard search, folder search, and
// alerting search build a ResourceSearchRequest without those translators.
const (
	maxWildcardPatternRunes = 64
	maxWildcardStars        = 4
)

// leadingStarsMatchHello is a wildcard for the indexed title "hello". It is
// longer than maxWildcardPatternRunes and contains more than maxWildcardStars
// asterisks, so a bounded index must not run it as a wildcard.
func leadingStarsMatchHello() string {
	return "h" + strings.Repeat("*", maxWildcardStars+maxWildcardPatternRunes)
}

func TestBleveSearch_RefusesUncappedTextWildcard(t *testing.T) {
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	index := newTestDashboardsIndex(t, threshold, 2, noop)
	indexDocumentsWithTitles(t, index, key, map[string]string{"hello-dash": "hello"})

	pattern := leadingStarsMatchHello()
	res, err := index.Search(context.Background(), nil, newTestQuery(pattern), nil, nil)
	if err != nil || (res != nil && res.Error != nil) {
		return
	}
	require.NotNil(t, res)
	require.Equalf(t, int64(0), res.TotalHits,
		"pattern %q matched %d documents as an uncapped wildcard", pattern, res.TotalHits)
}

func TestBleveSearch_RefusesUncappedTitleFilterWildcard(t *testing.T) {
	key := resource.NamespacedResource{
		Namespace: "default",
		Group:     "dashboard.grafana.app",
		Resource:  "dashboards",
	}
	index := newTestDashboardsIndex(t, threshold, 2, noop)
	indexDocumentsWithTitles(t, index, key, map[string]string{"hello-dash": "hello"})

	pattern := leadingStarsMatchHello()
	req := newTestQuery("")
	req.Options.Fields = []*resourcepb.Requirement{{
		Key:      resource.SEARCH_FIELD_TITLE,
		Operator: "=",
		Values:   []string{pattern},
	}}
	res, err := index.Search(context.Background(), nil, req, nil, nil)
	if err != nil || (res != nil && res.Error != nil) {
		return
	}
	require.NotNil(t, res)
	require.Equalf(t, int64(0), res.TotalHits,
		"title filter %q matched %d documents as an uncapped wildcard", pattern, res.TotalHits)
}
