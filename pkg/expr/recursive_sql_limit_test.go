//go:build !arm

package expr

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/stretchr/testify/require"
)

// TestTransformDataBoundsRecursiveSQLStringGrowth runs the expression pipeline used
// by POST /api/ds/query (QueryMetricsV2 -> handleExpressions -> TransformData).
// SQL expressions are enabled by default. The queries double a one-character
// string on every recursive step, or allocate one large REPEAT result, and
// return only the length so the output stays under the cell cap.
func TestTransformDataBoundsRecursiveSQLStringGrowth(t *testing.T) {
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
	nestedConcatRecursive := `
SELECT n FROM (
  WITH RECURSIVE cte AS (
    SELECT 'a' AS s, 1 AS n
    UNION ALL
    SELECT CONCAT(s, s), n + 1 FROM cte WHERE n < 22
  )
  SELECT LENGTH(s) AS n FROM cte
) t`
	repeatOnce := fmt.Sprintf("SELECT LENGTH(REPEAT('a', %d)) AS n", (1<<20)+1)

	tests := []struct {
		name       string
		expression string
	}{
		{name: "recursive concat doubling returns only lengths", expression: concatRecursive},
		{name: "recursive repeat doubling returns only lengths", expression: repeatRecursive},
		{name: "nested recursive concat doubling returns only lengths", expression: nestedConcatRecursive},
		{name: "repeat result larger than one mebibyte", expression: repeatOnce},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, req := newSQLExpressionRequest(t, tt.expression)
			resp, err := s.TransformData(context.Background(), time.Now(), req)
			if err != nil {
				require.NotContains(t, err.Error(), "expressions are disabled")
				return
			}
			require.Contains(t, resp.Responses, "A")
			got := resp.Responses["A"]
			if got.Error == nil {
				t.Fatalf("SQL expression completed under default cell limits (input %d, output %d) and timeout %s; frame: %s",
					s.cfg.SQLExpressionCellLimit,
					s.cfg.SQLExpressionOutputCellLimit,
					s.cfg.SQLExpressionTimeout,
					summarizeExprFrame(got),
				)
			}
		})
	}
}

func newSQLExpressionRequest(t *testing.T, expression string) (*Service, *Request) {
	t.Helper()
	escaped, err := json.Marshal(expression)
	require.NoError(t, err)

	s, req := newMockQueryService(map[string]backend.DataResponse{}, []Query{
		{
			RefID:      "A",
			DataSource: dataSourceModel(),
			JSON: json.RawMessage(fmt.Sprintf(
				`{ "datasource": { "uid": "__expr__", "type": "__expr__"}, "type": "sql", "expression": %s }`,
				escaped,
			)),
			TimeRange: AbsoluteTimeRange{From: time.Time{}, To: time.Time{}},
		},
	})
	s.cfg.ExpressionsEnabled = true
	s.cfg.SQLExpressionCellLimit = setting.DefaultSQLExpressionCellLimit
	s.cfg.SQLExpressionOutputCellLimit = setting.DefaultSQLExpressionOutputCellLimit
	s.cfg.SQLExpressionTimeout = setting.DefaultSQLExpressionTimeout
	s.cfg.SQLExpressionQueryLengthLimit = setting.DefaultSQLExpressionQueryLengthLimit
	s.features = featuremgmt.WithFeatures(featuremgmt.FlagSqlExpressions)
	req.User = &user.SignedInUser{UserID: 1, OrgID: 1}
	return s, req
}

func summarizeExprFrame(resp backend.DataResponse) string {
	if len(resp.Frames) == 0 {
		return "<no frames>"
	}
	var b strings.Builder
	for _, frame := range resp.Frames {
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
	}
	return b.String()
}
