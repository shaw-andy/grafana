package orgimpl

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/xorm/core"
)

// maxForwardedUserSearchText matches the bound enforced on the user search
// handlers. The SQL LIKE pattern is "%" plus that text plus "%".
const maxForwardedUserSearchText = 512

type dbTypeStub struct {
	db.DB
	typ core.DbType
}

func (s dbTypeStub) GetDBType() core.DbType { return s.typ }

func TestLongOrgUserSearchLikePatternIsBounded(t *testing.T) {
	needle := strings.Repeat("d", 4096)
	helper := &legacysql.LegacyDatabaseHelper{
		DB: dbTypeStub{typ: "sqlite"},
		Table: func(name string) string {
			return name
		},
	}

	built := newSearchOrgUsersQuery(helper, &org.SearchOrgUsersQuery{
		OrgID: 1,
		Query: needle,
		Limit: 1,
		Page:  1,
	}, true, nil, nil, nil)

	if built.QueryPattern == "" {
		return
	}
	require.True(t, strings.HasPrefix(built.QueryPattern, "%"))
	require.True(t, strings.HasSuffix(built.QueryPattern, "%"))
	inner := strings.TrimSuffix(strings.TrimPrefix(built.QueryPattern, "%"), "%")
	require.NotEmpty(t, inner, "an empty LIKE pattern is not how a long query is rejected")
	require.LessOrEqualf(t, len(inner), maxForwardedUserSearchText,
		"SQL LIKE pattern is %d characters", len(built.QueryPattern))
	require.Truef(t, strings.HasPrefix(needle, inner),
		"LIKE text %q is not a prefix of the caller query", inner[:min(40, len(inner))])
}
