package queryhistory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/middleware"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web"
)

// Query-history caps are applied by cleanup to the whole database. These tests
// require the cap to be per creator (query rows) and per user (stars): a signed-in
// user who only inserts their own rows must not cause another creator's saved
// queries, comments, or stars to be deleted, including a creator in another org.

const (
	otherOrgID       = int64(2)
	otherOrgUserID   = int64(2)
	sameOrgOtherUser = int64(3)
)

func TestIntegrationEditorQueryHistoryRowLimitIsPerCreator(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "creators at the cap keep their rows when the table is over the cap", false, false,
		func(t *testing.T, sc scenarioContext) {
			limit := 1
			prepareSignedInQueryHistoryRequest(sc)

			sc.service.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", false)
			sc.service.now = func() time.Time { return time.Unix(1_700_000_100, 0) }
			sameOrgUID := insertHistory(t, sc, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment", false)
			sc.service.now = func() time.Time { return time.Unix(1_700_000_200, 0) }
			attackerUID := createThroughQueryHistoryAPI(t, sc, "attacker-search")

			// The attacker is not allowed to delete the other org's row directly.
			sc.ctx.Req = web.SetURLParams(sc.ctx.Req, map[string]string{":uid": otherOrgUID})
			deleteResp := sc.service.permissionsMiddleware(sc.service.deleteHandler, "Failed to delete query history")(sc.reqContext)
			require.NotEqual(t, http.StatusOK, deleteResp.Status())

			deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, false)
			require.NoError(t, err)
			require.Equal(t, 0, deleted)

			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
			requireHistory(t, sc, sameOrgUID, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment")
			requireHistory(t, sc, attackerUID, testUserID, testOrgID, "attacker-search", "")
		})

	testScenario(t, "only the creator over the cap loses oldest unstarred rows", false, false,
		func(t *testing.T, sc scenarioContext) {
			limit := 2
			prepareSignedInQueryHistoryRequest(sc)
			base := time.Unix(1_700_000_000, 0)

			sc.service.now = func() time.Time { return base }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", false)
			sc.service.now = func() time.Time { return base.Add(time.Second) }
			sameOrgUID := insertHistory(t, sc, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment", false)

			attackerExprs := []string{"attacker-oldest", "attacker-middle", "attacker-newest-but-one", "attacker-newest"}
			attackerUIDs := make([]string, 0, len(attackerExprs))
			for i, expr := range attackerExprs {
				sc.service.now = func() time.Time { return base.Add(time.Duration(i+2) * time.Second) }
				attackerUIDs = append(attackerUIDs, createThroughQueryHistoryAPI(t, sc, expr))
			}

			deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, false)
			require.NoError(t, err)
			require.Equal(t, len(attackerExprs)-limit, deleted)

			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
			requireHistory(t, sc, sameOrgUID, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment")
			requireAbsent(t, sc, attackerUIDs[0])
			requireAbsent(t, sc, attackerUIDs[1])
			requireHistory(t, sc, attackerUIDs[2], testUserID, testOrgID, "attacker-newest-but-one", "")
			requireHistory(t, sc, attackerUIDs[3], testUserID, testOrgID, "attacker-newest", "")

			// A later cleanup run must not start deleting other creators once the over-cap user is back at the cap.
			deleted, err = sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, false)
			require.NoError(t, err)
			require.Equal(t, 0, deleted)
			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
			requireHistory(t, sc, sameOrgUID, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment")
		})

	testScenario(t, "starred rows of one user do not cause another user's unstarred rows to be deleted", false, false,
		func(t *testing.T, sc scenarioContext) {
			limit := 1
			prepareSignedInQueryHistoryRequest(sc)
			base := time.Unix(1_700_000_000, 0)

			sc.service.now = func() time.Time { return base }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", false)

			for i, expr := range []string{"attacker-starred-1", "attacker-starred-2", "attacker-starred-3"} {
				sc.service.now = func() time.Time { return base.Add(time.Duration(i+1) * time.Second) }
				uid := createThroughQueryHistoryAPI(t, sc, expr)
				_, err := sc.service.StarQueryInQueryHistory(context.Background(), sc.reqContext.SignedInUser, uid)
				require.NoError(t, err)
			}

			deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, false)
			require.NoError(t, err)
			require.Equal(t, 0, deleted)
			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
		})
}

func TestIntegrationViewerWithExploreQueryHistoryRowLimitIsPerCreator(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "a viewer with datasources explore cannot push other orgs over the cap", true, true,
		func(t *testing.T, sc scenarioContext) {
			limit := 1
			prepareSignedInQueryHistoryRequest(sc)

			sc.service.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", false)
			sc.service.now = func() time.Time { return time.Unix(1_700_000_100, 0) }
			attackerUID := createThroughQueryHistoryAPI(t, sc, "viewer-search")

			deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, false)
			require.NoError(t, err)
			require.Equal(t, 0, deleted)
			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
			requireHistory(t, sc, attackerUID, testUserID, testOrgID, "viewer-search", "")
		})
}

func TestIntegrationQueryHistoryStarLimitIsPerUser(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	testScenario(t, "users at the star cap keep their stars when the star table is over the cap", false, false,
		func(t *testing.T, sc scenarioContext) {
			limit := 1
			prepareSignedInQueryHistoryRequest(sc)
			base := time.Unix(1_700_000_000, 0)

			sc.service.now = func() time.Time { return base }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", true)
			sc.service.now = func() time.Time { return base.Add(time.Second) }
			sameOrgUID := insertHistory(t, sc, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment", true)
			sc.service.now = func() time.Time { return base.Add(2 * time.Second) }
			attackerUID := createThroughQueryHistoryAPI(t, sc, "attacker-search")
			_, err := sc.service.StarQueryInQueryHistory(context.Background(), sc.reqContext.SignedInUser, attackerUID)
			require.NoError(t, err)

			deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, true)
			require.NoError(t, err)
			require.Equal(t, 0, deleted)
			requireStar(t, sc, otherOrgUserID, otherOrgUID, true)
			requireStar(t, sc, sameOrgOtherUser, sameOrgUID, true)
			requireStar(t, sc, testUserID, attackerUID, true)
			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
		})

	testScenario(t, "only the user over the star cap loses their oldest stars", false, false,
		func(t *testing.T, sc scenarioContext) {
			limit := 1
			prepareSignedInQueryHistoryRequest(sc)
			base := time.Unix(1_700_000_000, 0)

			sc.service.now = func() time.Time { return base }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", true)
			sc.service.now = func() time.Time { return base.Add(time.Second) }
			sameOrgUID := insertHistory(t, sc, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment", true)

			attackerExprs := []string{"attacker-star-oldest", "attacker-star-middle", "attacker-star-newest"}
			attackerUIDs := make([]string, 0, len(attackerExprs))
			for i, expr := range attackerExprs {
				sc.service.now = func() time.Time { return base.Add(time.Duration(i+2) * time.Second) }
				uid := createThroughQueryHistoryAPI(t, sc, expr)
				_, err := sc.service.StarQueryInQueryHistory(context.Background(), sc.reqContext.SignedInUser, uid)
				require.NoError(t, err)
				attackerUIDs = append(attackerUIDs, uid)
			}

			deleted, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), limit, true)
			require.NoError(t, err)
			require.Equal(t, len(attackerExprs)-limit, deleted)

			requireStar(t, sc, otherOrgUserID, otherOrgUID, true)
			requireStar(t, sc, sameOrgOtherUser, sameOrgUID, true)
			requireStar(t, sc, testUserID, attackerUIDs[0], false)
			requireStar(t, sc, testUserID, attackerUIDs[1], false)
			requireStar(t, sc, testUserID, attackerUIDs[2], true)
			// Losing a star must not delete the underlying query of another user, or of the same user.
			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
			requireHistory(t, sc, attackerUIDs[0], testUserID, testOrgID, "attacker-star-oldest", "")
		})
}

func TestIntegrationQueryHistoryCleanupCyclesDoNotDeleteOtherOrgs(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// deleteStaleQueryHistory enforces the query cap and then the star cap.
	// A later run sees queries whose stars were removed. Both passes must stay
	// inside the creator who is over that cap.
	testScenario(t, "two cleanup cycles keep other organizations intact", false, false,
		func(t *testing.T, sc scenarioContext) {
			queryLimit := 2
			starLimit := 1
			prepareSignedInQueryHistoryRequest(sc)
			base := time.Unix(1_700_000_000, 0)

			sc.service.now = func() time.Time { return base }
			otherOrgUID := insertHistory(t, sc, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment", true)
			sc.service.now = func() time.Time { return base.Add(time.Second) }
			sameOrgUID := insertHistory(t, sc, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment", true)

			attackerStarred := make([]string, 0, 2)
			for i, expr := range []string{"attacker-starred-older", "attacker-starred-newer"} {
				sc.service.now = func() time.Time { return base.Add(time.Duration(i+2) * time.Second) }
				uid := createThroughQueryHistoryAPI(t, sc, expr)
				_, err := sc.service.StarQueryInQueryHistory(context.Background(), sc.reqContext.SignedInUser, uid)
				require.NoError(t, err)
				attackerStarred = append(attackerStarred, uid)
			}
			attackerUnstarred := make([]string, 0, 3)
			for i, expr := range []string{"attacker-unstarred-1", "attacker-unstarred-2", "attacker-unstarred-3"} {
				sc.service.now = func() time.Time { return base.Add(time.Duration(i+4) * time.Second) }
				attackerUnstarred = append(attackerUnstarred, createThroughQueryHistoryAPI(t, sc, expr))
			}

			for cycle := 0; cycle < 2; cycle++ {
				_, err := sc.service.EnforceRowLimitInQueryHistory(context.Background(), queryLimit, false)
				require.NoError(t, err)
				_, err = sc.service.EnforceRowLimitInQueryHistory(context.Background(), starLimit, true)
				require.NoError(t, err)
			}

			requireHistory(t, sc, otherOrgUID, otherOrgUserID, otherOrgID, "other-org-search", "other-org-comment")
			requireHistory(t, sc, sameOrgUID, sameOrgOtherUser, testOrgID, "same-org-search", "same-org-comment")
			requireStar(t, sc, otherOrgUserID, otherOrgUID, true)
			requireStar(t, sc, sameOrgOtherUser, sameOrgUID, true)

			for _, uid := range attackerUnstarred {
				requireAbsent(t, sc, uid)
			}
			requireStar(t, sc, testUserID, attackerStarred[0], false)
			requireStar(t, sc, testUserID, attackerStarred[1], true)
			requireHistory(t, sc, attackerStarred[0], testUserID, testOrgID, "attacker-starred-older", "")
			requireHistory(t, sc, attackerStarred[1], testUserID, testOrgID, "attacker-starred-newer", "")
		})
}

func prepareSignedInQueryHistoryRequest(sc scenarioContext) {
	sc.reqContext.IsSignedIn = true
	sc.reqContext.AllowAnonymous = false
	sc.ctx.Req.Method = http.MethodPost
	sc.ctx.Req.URL = &url.URL{Path: "/api/query-history"}
	sc.ctx.Resp = web.NewResponseWriter(http.MethodPost, httptest.NewRecorder())
}

func createThroughQueryHistoryAPI(t *testing.T, sc scenarioContext, expr string) string {
	t.Helper()

	// POST /api/query-history registers this middleware before the handler.
	middleware.ReqSignedIn.(func(*contextmodel.ReqContext))(sc.reqContext)
	require.False(t, sc.reqContext.Resp.Written())

	sc.reqContext.Req.Body = mockRequestBody(CreateQueryInQueryHistoryCommand{
		DatasourceUID: testDsUID1,
		Queries: simplejson.NewFromAny([]any{
			map[string]any{"expr": expr},
		}),
	})
	resp := sc.service.permissionsMiddleware(sc.service.createHandler, "Failed to create query history")(sc.reqContext)
	return validateAndUnMarshalResponse(t, resp).Result.UID
}

func insertHistory(t *testing.T, sc scenarioContext, userID, orgID int64, expr, comment string, starred bool) string {
	t.Helper()

	owner := &user.SignedInUser{UserID: userID, OrgID: orgID}
	dto, err := sc.service.CreateQueryInQueryHistory(context.Background(), owner, CreateQueryInQueryHistoryCommand{
		DatasourceUID: testDsUID1,
		Queries: simplejson.NewFromAny([]any{
			map[string]any{"expr": expr},
		}),
	})
	require.NoError(t, err)
	if comment != "" {
		_, err = sc.service.PatchQueryCommentInQueryHistory(context.Background(), owner, dto.UID, PatchQueryCommentInQueryHistoryCommand{Comment: comment})
		require.NoError(t, err)
	}
	if starred {
		_, err = sc.service.StarQueryInQueryHistory(context.Background(), owner, dto.UID)
		require.NoError(t, err)
	}
	return dto.UID
}

func requireHistory(t *testing.T, sc scenarioContext, uid string, userID, orgID int64, expr, comment string) {
	t.Helper()

	row, found := historyByUID(t, sc.sqlStore, uid)
	require.True(t, found, "query history row %s was deleted", uid)
	require.Equal(t, userID, row.CreatedBy)
	require.Equal(t, orgID, row.OrgID)
	require.Equal(t, comment, row.Comment)
	require.Equal(t, expr, queryExpr(t, row.Queries))
}

func requireAbsent(t *testing.T, sc scenarioContext, uid string) {
	t.Helper()

	_, found := historyByUID(t, sc.sqlStore, uid)
	require.False(t, found, "query history row %s still exists", uid)
}

func requireStar(t *testing.T, sc scenarioContext, userID int64, queryUID string, want bool) {
	t.Helper()

	var found bool
	err := sc.sqlStore.WithDbSession(context.Background(), func(session *db.Session) error {
		exists, err := session.Table("query_history_star").Where("user_id = ? AND query_uid = ?", userID, queryUID).Exist()
		found = exists
		return err
	})
	require.NoError(t, err)
	require.Equal(t, want, found)
}

func historyByUID(t *testing.T, store db.DB, uid string) (QueryHistory, bool) {
	t.Helper()

	var row QueryHistory
	var found bool
	err := store.WithDbSession(context.Background(), func(session *db.Session) error {
		ok, err := session.Where("uid = ?", uid).Get(&row)
		found = ok
		return err
	})
	require.NoError(t, err)
	return row, found
}

func queryExpr(t *testing.T, queries *simplejson.Json) string {
	t.Helper()

	require.NotNil(t, queries)
	items := queries.MustArray()
	require.NotEmpty(t, items)
	return simplejson.NewFromAny(items[0]).Get("expr").MustString()
}
