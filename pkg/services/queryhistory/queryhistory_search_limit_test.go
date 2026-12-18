package queryhistory

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// TestIntegrationQueryHistorySearchPageIsBounded guards the query-history search
// endpoint. A signed-in editor, and a viewer who has the datasources explore
// permission, can store query documents and then choose the search page size.
// The page they receive must stay within the page the service already returns
// when limit is omitted, and each returned row must still be the stored query
// document. Rejecting an out-of-range limit or page is also acceptable.
// Missing, zero, and negative limits keep that same default page.
func TestIntegrationQueryHistorySearchPageIsBounded(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "editor search keeps a bounded page when limit is attacker controlled", false, false,
		func(t *testing.T, sc scenarioContext) {
			assertSearchPageIsBounded(t, sc)
		})

	testScenario(t, "viewer with datasources explore permission is held to the same page bound", true, true,
		func(t *testing.T, sc scenarioContext) {
			assertSearchPageIsBounded(t, sc)
		})

	testScenario(t, "viewer without datasources explore permission is rejected before search", true, false,
		func(t *testing.T, sc scenarioContext) {
			status, _, body := searchQueryHistory(t, sc, url.Values{"limit": {"1000000000"}})
			require.Equal(t, http.StatusUnauthorized, status)
			require.NotContains(t, string(body), "qh-row-")
			require.NotContains(t, string(body), searchLimitLargeMarker)
		})
}

func assertSearchPageIsBounded(t *testing.T, sc scenarioContext) {
	t.Helper()

	stored := seedQueryHistory(t, sc)

	status, one, _ := searchQueryHistory(t, sc, url.Values{
		"limit":        {"1"},
		"searchString": {searchLimitLargeMarker},
	})
	require.Equal(t, http.StatusOK, status)
	require.Len(t, one.Result.QueryHistory, 1)
	require.Equal(t, 1, one.Result.TotalCount)
	assertFullQueryDocument(t, one.Result.QueryHistory[0], searchLimitLargeMarker, searchLimitLargeBytes)

	status, def, _ := searchQueryHistory(t, sc, url.Values{})
	require.Equal(t, http.StatusOK, status)
	defaultLen := len(def.Result.QueryHistory)
	require.Positive(t, defaultLen)
	require.Less(t, defaultLen, stored, "omitted limit loaded every saved query")
	require.Equal(t, stored, def.Result.TotalCount)
	assertQueryDocumentsPresent(t, def.Result.QueryHistory)

	// A normal later page still returns a single document.
	t.Run("page 2 limit 1", func(t *testing.T) {
		status, second, _ := searchQueryHistory(t, sc, url.Values{"limit": {"1"}, "page": {"2"}})
		require.Equal(t, http.StatusOK, status)
		require.Len(t, second.Result.QueryHistory, 1)
		assertQueryDocumentsPresent(t, second.Result.QueryHistory)
	})

	// A caller-supplied limit must not widen that page to the whole history.
	// 1000000000 is the reported request. A limit equal to the stored history
	// catches a check that only special-cases one large number. Zero and
	// negative limits keep the omitted-limit page.
	for _, limit := range []string{"1000000000", strconv.Itoa(stored), "0", "-5"} {
		t.Run("limit "+limit, func(t *testing.T) {
			status, page, body := searchQueryHistory(t, sc, url.Values{"limit": {limit}})
			if status == http.StatusOK {
				got := len(page.Result.QueryHistory)
				require.LessOrEqualf(t, got, defaultLen,
					"limit=%s returned %d query documents (default page %d, stored %d); body bytes %d",
					limit, got, defaultLen, stored, len(body))
				require.Less(t, got, stored)
				require.Equal(t, stored, page.Result.TotalCount)
				assertQueryDocumentsPresent(t, page.Result.QueryHistory)
				return
			}
			require.GreaterOrEqualf(t, status, 400, "limit=%s status %d body %s", limit, status, body)
			require.Lessf(t, status, 500, "limit=%s status %d body %s", limit, status, body)
			require.NotContains(t, string(body), searchLimitLargeMarker)
		})
	}

	// Page math uses the caller limit. An extreme page must not dump the history
	// or fail the request, including when the product of page and limit overflows.
	t.Run("extreme page", func(t *testing.T) {
		status, far, body := searchQueryHistory(t, sc, url.Values{
			"limit": {"1000000000"},
			"page":  {"9223372036854775807"},
		})
		if status == http.StatusOK {
			require.LessOrEqual(t, len(far.Result.QueryHistory), defaultLen)
			require.Less(t, len(far.Result.QueryHistory), stored)
			return
		}
		require.GreaterOrEqualf(t, status, 400, "extreme page status %d body %s", status, body)
		require.Lessf(t, status, 500, "extreme page status %d body %s", status, body)
		require.NotContains(t, string(body), searchLimitLargeMarker)
	})
}

const (
	searchLimitSmallRows   = 120
	searchLimitLargeBytes  = 70_000
	searchLimitLargeMarker = "QHSEARCHDOCMARKER"
)

func seedQueryHistory(t *testing.T, sc scenarioContext) int {
	t.Helper()

	for i := 0; i < searchLimitSmallRows; i++ {
		insertQueryHistory(t, sc, fmt.Sprintf("qh-row-%d", i))
	}
	insertQueryHistory(t, sc, searchLimitLargeMarker+strings.Repeat("a", searchLimitLargeBytes))
	return searchLimitSmallRows + 1
}

func insertQueryHistory(t *testing.T, sc scenarioContext, expr string) {
	t.Helper()

	cmd := CreateQueryInQueryHistoryCommand{
		DatasourceUID: testDsUID1,
		Queries: simplejson.NewFromAny([]any{
			map[string]any{"expr": expr},
		}),
	}
	sc.reqContext.Req.Body = mockRequestBody(cmd)
	resp := sc.service.createHandler(sc.reqContext)
	require.Equalf(t, http.StatusOK, resp.Status(), "create query history: %s", resp.Body())
}

func searchQueryHistory(t *testing.T, sc scenarioContext, query url.Values) (int, QueryHistorySearchResponse, []byte) {
	t.Helper()

	sc.reqContext.Req.Method = http.MethodGet
	sc.reqContext.Req.Form = query
	sc.reqContext.Req.URL = &url.URL{Path: "/api/query-history", RawQuery: query.Encode()}

	handler := sc.service.permissionsMiddleware(sc.service.searchHandler, "Failed to get query history")
	resp := handler(sc.reqContext)
	body := resp.Body()

	var parsed QueryHistorySearchResponse
	if resp.Status() == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &parsed))
	}
	return resp.Status(), parsed, body
}

func assertQueryDocumentsPresent(t *testing.T, items []QueryHistoryDTO) {
	t.Helper()

	for _, item := range items {
		encoded, err := item.Queries.Encode()
		require.NoError(t, err)
		require.NotEmpty(t, encoded)
		require.Contains(t, string(encoded), "expr")
	}
}

func assertFullQueryDocument(t *testing.T, item QueryHistoryDTO, marker string, minBytes int) {
	t.Helper()

	encoded, err := item.Queries.Encode()
	require.NoError(t, err)
	require.Contains(t, string(encoded), marker)
	require.GreaterOrEqual(t, len(encoded), minBytes)
}
