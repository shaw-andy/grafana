package resourcepermission

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/registry/apis/iam/common"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// maxResourcePermissionContinueOffset is the largest row offset a caller-supplied
// continue token may apply. The page query orders every managed-permission scope
// and applies this offset before per-item permission filtering, so an unbounded
// offset is work a signed-in caller can force on the database.
const maxResourcePermissionContinueOffset int64 = 1_000_000

// TestIntegration_ResourcePermissionListPageBounds is the spec for the uncapped
// resource-permission list. It fails while a caller can choose the SQL LIMIT or
// an arbitrary continue offset, and it passes once those values are bounded
// before the page query runs.
func TestIntegration_ResourcePermissionListPageBounds(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	backend := setupBackend(t)
	sqlHelper, err := backend.dbProvider(context.Background())
	require.NoError(t, err)

	// One past the largest page ListIterator may materialize (page size + the
	// extra row used to detect a next page). An uncapped limit returns all of them.
	scopes := int(common.MaxListLimit) + 2
	seedManagedDashboardScopes(t, sqlHelper.DB, scopes)

	t.Run("limit above the IAM maximum page size does not load every scope", func(t *testing.T) {
		for _, limit := range []int64{common.MaxListLimit + 1, 100_000, math.MaxInt64} {
			t.Run(fmt.Sprintf("limit=%d", limit), func(t *testing.T) {
				require.NotPanics(t, func() {
					count, err := countListed(t, backend, limit, "")
					if err != nil {
						require.Truef(t, apierrors.IsBadRequest(err),
							"limit must be capped or rejected before SQL runs, got %v", err)
						return
					}
					require.LessOrEqualf(t, count, int(common.MaxListLimit)+1,
						"list of %d scopes with limit %d returned %d rows; the page query must not use an uncapped limit",
						scopes, limit, count)
				})
			})
		}
	})

	t.Run("continue offset above the fixed bound is rejected before the page query", func(t *testing.T) {
		for _, offset := range []int64{maxResourcePermissionContinueOffset + 1, math.MaxInt64} {
			t.Run(fmt.Sprintf("offset=%d", offset), func(t *testing.T) {
				token := "start:" + strconv.FormatInt(offset, 10)
				require.NotPanics(t, func() {
					count, err := countListed(t, backend, 1, token)
					require.Errorf(t, err,
						"continue token %q must be rejected before SQL; list returned %d rows", token, count)
					require.Truef(t, apierrors.IsBadRequest(err),
						"continue token %q must be rejected as a bad request before SQL, got count=%d err=%v",
						token, count, err)
					require.Zero(t, count)
				})
			})
		}
	})

	t.Run("negative continue offset is rejected before the page query", func(t *testing.T) {
		for _, token := range []string{"start:-1", "start:-9223372036854775808"} {
			t.Run(token, func(t *testing.T) {
				require.NotPanics(t, func() {
					count, err := countListed(t, backend, 1, token)
					require.Errorf(t, err,
						"continue token %q must be rejected before SQL; list returned %d rows", token, count)
					require.Truef(t, apierrors.IsBadRequest(err),
						"continue token %q must be rejected as a bad request before SQL, got count=%d err=%v",
						token, count, err)
					require.Zero(t, count)
				})
			})
		}
	})

	t.Run("a continue token issued by the list still reads the next page", func(t *testing.T) {
		var issued string
		_, err := backend.ListIterator(context.Background(), listRequest(1, ""), func(it resource.ListIterator) error {
			if it.Next() {
				issued = it.ContinueToken()
			}
			for it.Next() {
			}
			return it.Error()
		})
		require.NoError(t, err)
		require.NotEmpty(t, issued)

		count, err := countListed(t, backend, 1, issued)
		require.NoError(t, err)
		require.Greater(t, count, 0, "replaying the token returned by the list must return the next page")
	})
}

func countListed(t *testing.T, backend *ResourcePermSqlBackend, limit int64, continueToken string) (int, error) {
	t.Helper()
	count := 0
	_, err := backend.ListIterator(context.Background(), listRequest(limit, continueToken), func(it resource.ListIterator) error {
		for it.Next() {
			if it.Error() != nil {
				return it.Error()
			}
			if len(it.Value()) == 0 {
				t.Fatal("listed resource permission had an empty value")
			}
			count++
		}
		return it.Error()
	})
	return count, err
}

func listRequest(limit int64, continueToken string) *resourcepb.ListRequest {
	return &resourcepb.ListRequest{
		Options: &resourcepb.ListOptions{
			Key: &resourcepb.ResourceKey{
				Group:     "iam.grafana.app",
				Resource:  "resourcepermissions",
				Namespace: "default",
			},
		},
		Limit:         limit,
		NextPageToken: continueToken,
	}
}

// seedManagedDashboardScopes inserts one managed role and one distinct
// dashboards:uid scope per row. The page query groups by scope, so the row
// count is the number of list items an uncapped limit would load.
func seedManagedDashboardScopes(t *testing.T, store db.DB, scopes int) {
	t.Helper()
	sess := store.GetSqlxSession()
	ctx := context.Background()

	_, err := sess.Exec(ctx,
		`INSERT INTO role (id, version, org_id, uid, name, display_name, description, group_name, hidden, created, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		1, 0, 1, "managed_users_1_permissions_org1", "managed:users:1:permissions", "", "", "", false, "2025-09-02", "2025-09-02",
	)
	require.NoError(t, err)

	_, err = sess.Exec(ctx,
		`INSERT INTO `+store.GetDialect().Quote("user")+` (id, org_id, uid, login, email, is_admin, is_service_account, created, updated, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		1, 1, "viewer-1", "viewer-1", "viewer-1@example.com", false, false, "2025-09-02 00:00:00", "2025-09-02 00:00:00", 0,
	)
	require.NoError(t, err)

	_, err = sess.Exec(ctx,
		`INSERT INTO user_role (org_id, user_id, role_id, created) VALUES (?, ?, ?, ?)`,
		1, 1, 1, "2025-09-02 00:00:00",
	)
	require.NoError(t, err)

	const batch = 100
	for start := 0; start < scopes; start += batch {
		end := start + batch
		if end > scopes {
			end = scopes
		}
		var query strings.Builder
		query.WriteString(`INSERT INTO permission (role_id, action, scope, created, updated) VALUES `)
		args := make([]any, 0, (end-start)*5)
		for i := start; i < end; i++ {
			if i > start {
				query.WriteString(",")
			}
			query.WriteString("(?, ?, ?, ?, ?)")
			args = append(args,
				1,
				"dashboards:view",
				fmt.Sprintf("dashboards:uid:d%04d", i),
				"2025-09-02",
				"2025-09-02",
			)
		}
		_, err = sess.Exec(ctx, query.String(), args...)
		require.NoError(t, err)
	}
}
