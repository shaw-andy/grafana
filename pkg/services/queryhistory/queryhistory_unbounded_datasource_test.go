package queryhistory

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// oversizedSmall and oversizedLarge are both far past a mixed explore document.
// They are not a product limit. A fixed cap at or below the smaller size, or a
// rejection of both requests, keeps the larger request from storing more detail
// rows than the smaller one. Persisting one row per submitted id does not.
const (
	oversizedSmall = 500
	oversizedLarge = 1000
)

func TestIntegrationQueryHistoryOversizedDatasourceList(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	cases := []struct {
		desc     string
		isViewer bool
		explore  bool
	}{
		{desc: "editor", isViewer: false, explore: false},
		{desc: "viewer with datasources explore", isViewer: true, explore: true},
	}
	for _, tc := range cases {
		testScenario(t, tc.desc, tc.isViewer, tc.explore, func(t *testing.T, sc scenarioContext) {
			before := countQueryHistoryDetails(t, sc.sqlStore)
			resp := postQueryHistoryDatasources(t, sc, []string{"prom", "loki"})
			require.Equal(t, 200, resp.Status())
			require.Equal(t, before+2, countQueryHistoryDetails(t, sc.sqlStore))

			smallAdded := addedDetails(t, sc, distinctDatasourceUIDs(oversizedSmall, "s"))
			largeAdded := addedDetails(t, sc, distinctDatasourceUIDs(oversizedLarge, "l"))
			require.LessOrEqual(t, largeAdded, smallAdded,
				"a larger datasource list must not persist more query_history_details rows than a smaller oversized list")
		})
	}

	testScenario(t, "viewer without datasources explore", true, false, func(t *testing.T, sc scenarioContext) {
		beforeDetails := countQueryHistoryDetails(t, sc.sqlStore)
		beforeParents := countQueryHistory(t, sc.sqlStore)
		resp := postQueryHistoryDatasources(t, sc, distinctDatasourceUIDs(oversizedSmall, "v"))
		require.Equal(t, 401, resp.Status())
		require.Equal(t, beforeDetails, countQueryHistoryDetails(t, sc.sqlStore))
		require.Equal(t, beforeParents, countQueryHistory(t, sc.sqlStore))
	})
}

func TestIntegrationQueryHistoryRowLimitDeletesDetails(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "row limit cleanup does not leave detail rows behind", false, false, func(t *testing.T, sc scenarioContext) {
		for i := 0; i < 3; i++ {
			resp := postQueryHistoryDatasources(t, sc, distinctDatasourceUIDs(10, fmt.Sprintf("p%d", i)))
			require.Equal(t, 200, resp.Status())
		}
		require.Equal(t, int64(30), countQueryHistoryDetails(t, sc.sqlStore))

		deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), 0, false)
		require.NoError(t, err)
		require.Equal(t, 3, deleted)
		require.Zero(t, countOrphanQueryHistoryDetails(t, sc.sqlStore))
		require.Zero(t, countQueryHistoryDetails(t, sc.sqlStore))
	})
}

func TestIntegrationQueryHistoryDatasourceScanFinishes(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "create returns without a quadratic scan of every datasource id", false, false, func(t *testing.T, sc scenarioContext) {
		// Large enough that scanning every id against the ids already collected
		// takes several seconds, while a single pass or an early rejection does not.
		const submitted = 100000
		body := queryHistoryCreateBody(distinctDatasourceUIDs(submitted, "q"))
		before := countQueryHistoryDetails(t, sc.sqlStore)
		started := time.Now()
		resp := postQueryHistoryBody(t, sc, body)
		elapsed := time.Since(started)
		added := countQueryHistoryDetails(t, sc.sqlStore) - before

		if resp.Status() == 200 && added >= int64(submitted) {
			t.Errorf("successful create persisted %d query_history_details rows for %d datasource ids", added, submitted)
		} else if resp.Status() != 200 && added > 0 {
			t.Errorf("rejected create left %d query_history_details rows behind", added)
		}
		if elapsed >= 5*time.Second {
			t.Errorf("create handled %d datasource ids in %s (status %d, detail rows %d)", submitted, elapsed, resp.Status(), added)
		}
	})
}

func addedDetails(t *testing.T, sc scenarioContext, uids []string) int64 {
	t.Helper()
	before := countQueryHistoryDetails(t, sc.sqlStore)
	postQueryHistoryDatasources(t, sc, uids)
	return countQueryHistoryDetails(t, sc.sqlStore) - before
}

func postQueryHistoryDatasources(t *testing.T, sc scenarioContext, datasourceUIDs []string) response.Response {
	t.Helper()
	return postQueryHistoryBody(t, sc, queryHistoryCreateBody(datasourceUIDs))
}

func postQueryHistoryBody(t *testing.T, sc scenarioContext, body io.ReadCloser) response.Response {
	t.Helper()
	sc.reqContext.Req.Body = body
	sc.reqContext.Req.Header.Set("Content-Type", "application/json")
	handler := sc.service.permissionsMiddleware(sc.service.createHandler, "Failed to create query history")
	return handler(sc.reqContext)
}

func queryHistoryCreateBody(datasourceUIDs []string) io.ReadCloser {
	queries := make([]any, len(datasourceUIDs))
	for i, uid := range datasourceUIDs {
		queries[i] = map[string]any{
			"datasource": map[string]any{"uid": uid},
			"refId":      fmt.Sprintf("A%d", i),
		}
	}
	command := CreateQueryInQueryHistoryCommand{
		DatasourceUID: "mixed",
		Queries:       simplejson.NewFromAny(queries),
	}
	return mockRequestBody(command)
}

func distinctDatasourceUIDs(n int, prefix string) []string {
	uids := make([]string, n)
	for i := range uids {
		// Short enough for the datasource_uid column (varchar 40) on engines that enforce length.
		uids[i] = fmt.Sprintf("%s%06d", prefix, i)
	}
	return uids
}

func countQueryHistoryDetails(t *testing.T, store db.DB) int64 {
	t.Helper()
	return countTable(t, store, "query_history_details")
}

func countQueryHistory(t *testing.T, store db.DB) int64 {
	t.Helper()
	return countTable(t, store, "query_history")
}

func countTable(t *testing.T, store db.DB, table string) int64 {
	t.Helper()
	var n int64
	err := store.WithDbSession(context.Background(), func(session *db.Session) error {
		var err error
		n, err = session.Table(table).Count()
		return err
	})
	require.NoError(t, err)
	return n
}

func countOrphanQueryHistoryDetails(t *testing.T, store db.DB) int64 {
	t.Helper()
	var details []struct {
		QueryHistoryItemUID string `xorm:"query_history_item_uid"`
	}
	var parents []struct {
		UID string `xorm:"uid"`
	}
	err := store.WithDbSession(context.Background(), func(session *db.Session) error {
		if err := session.SQL("SELECT query_history_item_uid FROM query_history_details").Find(&details); err != nil {
			return err
		}
		return session.SQL("SELECT uid FROM query_history").Find(&parents)
	})
	require.NoError(t, err)

	alive := make(map[string]struct{}, len(parents))
	for _, parent := range parents {
		alive[parent.UID] = struct{}{}
	}
	var orphans int64
	for _, detail := range details {
		if _, ok := alive[detail.QueryHistoryItemUID]; !ok {
			orphans++
		}
	}
	return orphans
}
