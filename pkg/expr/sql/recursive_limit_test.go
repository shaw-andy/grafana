//go:build !arm

package sql

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/stretchr/testify/require"
)

// recursiveStringByteBudget is the largest intermediate string a SQL expression
// may retain. The default cell and timeout limits do not count bytes held in a
// recursive working table or allocated by one string function call.
const recursiveStringByteBudget = 1 << 20

// Queries below stay under the default output-cell limit (one number per step,
// or a single length) and finish well inside the default timeout. Each one
// still asks the engine to materialize a string larger than recursiveStringByteBudget.
// They must be rejected by the allowlist or stopped while executing. A successful
// result means the byte budget was not enforced.
func TestQueryFramesBoundsRecursiveStringGrowth(t *testing.T) {
	// 22 steps: anchor length 1, each step doubles, last length is 2^21.
	concatRecursive := `
WITH RECURSIVE cte AS (
  SELECT 'a' AS s, 1 AS n
  UNION ALL
  SELECT CONCAT(s, s), n + 1 FROM cte WHERE n < 22
)
SELECT LENGTH(s) AS n FROM cte`
	repeatRecursive := `
WITH RECURSIVE cte AS (
  SELECT 'a' AS s, 1 AS n
  UNION ALL
  SELECT REPEAT(s, 2), n + 1 FROM cte WHERE n < 22
)
SELECT LENGTH(s) AS n FROM cte`
	// Same growth, nested under an outer select so a top-level-only check is not enough.
	nestedConcatRecursive := `
SELECT n FROM (
  WITH RECURSIVE cte AS (
    SELECT 'a' AS s, 1 AS n
    UNION ALL
    SELECT CONCAT(s, s), n + 1 FROM cte WHERE n < 22
  )
  SELECT LENGTH(s) AS n FROM cte
) t`
	// One call, one output cell. strings.Repeat still allocates the full value
	// before LENGTH can shrink the result.
	repeatOnce := fmt.Sprintf("SELECT LENGTH(REPEAT('a', %d)) AS n", recursiveStringByteBudget+1)

	tests := []struct {
		name  string
		query string
	}{
		{name: "recursive concat doubling returns only lengths", query: concatRecursive},
		{name: "recursive repeat doubling returns only lengths", query: repeatRecursive},
		{name: "nested recursive concat doubling returns only lengths", query: nestedConcatRecursive},
		{name: "repeat result larger than the byte budget", query: repeatOnce},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := DB{}
			frame, err := db.QueryFrames(
				context.Background(),
				&testTracer{},
				"A",
				tt.query,
				nil,
				WithMaxOutputCells(setting.DefaultSQLExpressionOutputCellLimit),
				WithTimeout(setting.DefaultSQLExpressionTimeout),
			)
			if err == nil {
				t.Fatalf("query produced a result under the default output-cell limit (%d) and timeout (%s); frame: %s",
					setting.DefaultSQLExpressionOutputCellLimit,
					setting.DefaultSQLExpressionTimeout,
					summarizeFrame(frame),
				)
			}
		})
	}
}

// A query that does not grow a large string still has to run. This keeps a
// parser outage from looking like the resource limit was added.
func TestQueryFramesStillRunsBoundedExpression(t *testing.T) {
	db := DB{}
	frame, err := db.QueryFrames(
		context.Background(),
		&testTracer{},
		"A",
		"SELECT LENGTH(CONCAT('a', 'b')) AS n",
		nil,
		WithMaxOutputCells(setting.DefaultSQLExpressionOutputCellLimit),
		WithTimeout(setting.DefaultSQLExpressionTimeout),
	)
	require.NoError(t, err)
	require.Equal(t, 1, frame.Rows())
	require.EqualValues(t, 2, frame.Fields[0].At(0))
}

func summarizeFrame(frame *data.Frame) string {
	if frame == nil {
		return "<nil>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "rows=%d", frame.Rows())
	for _, field := range frame.Fields {
		b.WriteString(" ")
		b.WriteString(field.Name)
		b.WriteString("=[")
		for i := 0; i < field.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%v", field.At(i))
		}
		b.WriteByte(']')
	}
	return b.String()
}
