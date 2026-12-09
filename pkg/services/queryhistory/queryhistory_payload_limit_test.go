package queryhistory

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// maxQueryHistoryFieldBytes is the largest queries document or comment that
// query history may persist. A few hundred kilobytes covers a real Explore
// query. Anything larger must be rejected before it is written, and a starred
// row already over this size must be removed by retention. Starring must not
// keep an oversized row: the 14-day delete and the row-count delete both skip
// starred query_history rows, and the star-table cap deletes star records only.
const maxQueryHistoryFieldBytes = 256 * 1024

func TestIntegrationQueryHistoryRejectsOversizedQueries(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// Editor, without datasources:explore. The handler allows every role other than Viewer.
	testScenario(t, "editor cannot persist a queries document over the size limit", false, false,
		func(t *testing.T, sc scenarioContext) {
			cmd := CreateQueryInQueryHistoryCommand{
				DatasourceUID: testDsUID1,
				Queries:       oversizedQueries(maxQueryHistoryFieldBytes),
			}
			sc.reqContext.Req.Body = mockRequestBody(cmd)
			handler := sc.service.permissionsMiddleware(sc.service.createHandler, "Failed to create query history")

			resp := handler(sc.reqContext)

			require.Contains(t, []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge}, resp.Status())
			require.Zero(t, countQueryHistoryRows(t, sc.sqlStore))
		})
}

func TestIntegrationQueryHistoryAcceptsSmallQueries(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "editor can persist a small queries document", false, false,
		func(t *testing.T, sc scenarioContext) {
			cmd := CreateQueryInQueryHistoryCommand{
				DatasourceUID: testDsUID1,
				Queries: simplejson.NewFromAny([]any{
					map[string]any{"expr": "up"},
				}),
			}
			sc.reqContext.Req.Body = mockRequestBody(cmd)
			handler := sc.service.permissionsMiddleware(sc.service.createHandler, "Failed to create query history")

			resp := handler(sc.reqContext)

			require.Equal(t, http.StatusOK, resp.Status())
			require.Equal(t, int64(1), countQueryHistoryRows(t, sc.sqlStore))
		})
}

func TestIntegrationQueryHistoryRejectsOversizedComment(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenarioWithQueryInQueryHistory(t, "editor cannot persist a comment over the size limit",
		func(t *testing.T, sc scenarioContext) {
			sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": sc.initialResult.Result.UID})
			sc.reqContext.Req.Body = mockRequestBody(PatchQueryCommentInQueryHistoryCommand{
				Comment: strings.Repeat("c", maxQueryHistoryFieldBytes+1),
			})
			handler := sc.service.permissionsMiddleware(sc.service.patchCommentHandler, "Failed to update comment of query in query history")

			resp := handler(sc.reqContext)

			row, ok := loadQueryHistory(t, sc.sqlStore, sc.initialResult.Result.UID)
			require.True(t, ok)
			require.Contains(t, []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge}, resp.Status())
			require.Empty(t, row.Comment)
		})
}

func TestIntegrationQueryHistoryAcceptsSmallComment(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenarioWithQueryInQueryHistory(t, "editor can persist a short comment",
		func(t *testing.T, sc scenarioContext) {
			sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": sc.initialResult.Result.UID})
			sc.reqContext.Req.Body = mockRequestBody(PatchQueryCommentInQueryHistoryCommand{Comment: "kept"})
			handler := sc.service.permissionsMiddleware(sc.service.patchCommentHandler, "Failed to update comment of query in query history")

			resp := handler(sc.reqContext)

			require.Equal(t, http.StatusOK, resp.Status())
			row, ok := loadQueryHistory(t, sc.sqlStore, sc.initialResult.Result.UID)
			require.True(t, ok)
			require.Equal(t, "kept", row.Comment)
		})
}

func TestIntegrationStarredOversizedQueryHistoryRemovedByCleanup(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "retention deletes starred query_history rows over the size limit and keeps a small starred row", false, false,
		func(t *testing.T, sc scenarioContext) {
			small := CreateQueryInQueryHistoryCommand{
				DatasourceUID: testDsUID1,
				Queries:       simplejson.NewFromAny([]any{map[string]any{"expr": "up"}}),
			}
			sc.reqContext.Req.Body = mockRequestBody(small)
			create := sc.service.permissionsMiddleware(sc.service.createHandler, "Failed to create query history")
			created := validateAndUnMarshalResponse(t, create(sc.reqContext))

			oversizedQueriesUID := insertQueryHistory(t, sc.sqlStore, oversizedQueries(maxQueryHistoryFieldBytes), "")
			oversizedCommentUID := insertQueryHistory(t, sc.sqlStore, simplejson.NewFromAny([]any{map[string]any{"expr": "up"}}), strings.Repeat("c", maxQueryHistoryFieldBytes+1))

			starViaHandler(t, sc, created.Result.UID)
			starViaHandler(t, sc, oversizedQueriesUID)
			starViaHandler(t, sc, oversizedCommentUID)

			storedQueries, _ := loadQueryHistory(t, sc.sqlStore, oversizedQueriesUID)
			queriesBlob, err := storedQueries.Queries.Encode()
			require.NoError(t, err)
			require.Greater(t, len(queriesBlob), maxQueryHistoryFieldBytes)
			storedComment, _ := loadQueryHistory(t, sc.sqlStore, oversizedCommentUID)
			require.Greater(t, len(storedComment.Comment), maxQueryHistoryFieldBytes)

			// Same calls and limits as CleanUpService.deleteStaleQueryHistory.
			// The oversized rows are newer than 14 days and the tables are far under
			// the 200000 / 150000 caps, which is the window the star exemption leaves open.
			runScheduledQueryHistoryRetention(t, sc.service)

			_, queriesStillStored := loadQueryHistory(t, sc.sqlStore, oversizedQueriesUID)
			_, commentStillStored := loadQueryHistory(t, sc.sqlStore, oversizedCommentUID)
			require.False(t, queriesStillStored, "starred oversized queries document must not survive retention")
			require.False(t, commentStillStored, "starred oversized comment must not survive retention")

			smallRow, smallStillStored := loadQueryHistory(t, sc.sqlStore, created.Result.UID)
			require.True(t, smallStillStored, "a small starred query must stay within the 14-day horizon")
			require.NotEmpty(t, smallRow.UID)
		})
}

func oversizedQueries(minBytes int) *simplejson.Json {
	return simplejson.NewFromAny(map[string]any{
		"expr": strings.Repeat("a", minBytes),
	})
}

func insertQueryHistory(t *testing.T, store db.DB, queries *simplejson.Json, comment string) string {
	t.Helper()

	row := QueryHistory{
		OrgID:         testOrgID,
		UID:           util.GenerateShortUID(),
		DatasourceUID: testDsUID1,
		CreatedBy:     testUserID,
		CreatedAt:     time.Now().Unix(),
		Comment:       comment,
		Queries:       queries,
	}
	err := store.WithDbSession(context.Background(), func(session *db.Session) error {
		_, err := session.Insert(&row)
		return err
	})
	require.NoError(t, err)
	return row.UID
}

func starViaHandler(t *testing.T, sc scenarioContext, uid string) {
	t.Helper()

	sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": uid})
	handler := sc.service.permissionsMiddleware(sc.service.starHandler, "Failed to star query history")
	resp := handler(sc.reqContext)
	require.Equal(t, http.StatusOK, resp.Status())
}

func runScheduledQueryHistoryRetention(t *testing.T, service *QueryHistoryService) {
	t.Helper()

	ctx := context.Background()
	olderThan := time.Now().Add(-14 * 24 * time.Hour).Unix()
	_, err := service.DeleteStaleQueriesInQueryHistory(ctx, olderThan)
	require.NoError(t, err)
	_, err = service.EnforceRowLimitInQueryHistory(ctx, 200000, false)
	require.NoError(t, err)
	_, err = service.EnforceRowLimitInQueryHistory(ctx, 150000, true)
	require.NoError(t, err)
}

func countQueryHistoryRows(t *testing.T, store db.DB) int64 {
	t.Helper()

	var count int64
	err := store.WithDbSession(context.Background(), func(session *db.Session) error {
		var err error
		count, err = session.Table("query_history").Count(QueryHistory{})
		return err
	})
	require.NoError(t, err)
	return count
}

func loadQueryHistory(t *testing.T, store db.DB, uid string) (QueryHistory, bool) {
	t.Helper()

	var row QueryHistory
	var ok bool
	err := store.WithDbSession(context.Background(), func(session *db.Session) error {
		var err error
		ok, err = session.Where("uid = ?", uid).Get(&row)
		return err
	})
	require.NoError(t, err)
	return row, ok
}
