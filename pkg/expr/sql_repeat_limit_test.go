//go:build !arm

package expr

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/datasources"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
)

// attackRepeatBytes is large enough that materializing it is the same missing
// bound as REPEAT(..., 2147483647): the count is caller-chosen, fits in int32,
// and is far above the default SQL expression output cell limit. It is small
// enough that the test process can observe the allocation.
const attackRepeatBytes = 8_000_000

// TestSQLExpressionRepeatCannotExhaustMemory is the spec for the uncapped
// REPEAT denial of service in SQL expressions. It fails while a caller can
// make the expression engine allocate a string proportional to a count they
// choose. It passes when that allocation is refused or capped before the
// string is built. The bound is half the requested size, so a fix may reject
// the query or cap the result without matching a particular error string or
// a particular small limit.
func TestSQLExpressionRepeatCannotExhaustMemory(t *testing.T) {
	s := newSQLExpressionService(t)
	baseline := allocationDuring(func() {
		rsp := executeSQLExpression(t, s, "SELECT REPEAT('ab', 3)", nil)
		require.Empty(t, responseError(rsp))
		require.Equal(t, "ababab", responseString(t, rsp))
	})

	attacks := []struct {
		name       string
		expression string
		input      map[string]backend.DataResponse
	}{
		{
			name:       "literal count",
			expression: fmt.Sprintf("SELECT REPEAT('a', %d)", attackRepeatBytes),
		},
		{
			name:       "count expression",
			expression: fmt.Sprintf("SELECT REPEAT('a', %d + %d)", attackRepeatBytes/2, attackRepeatBytes/2),
		},
		{
			name:       "nested repeat",
			expression: "SELECT REPEAT(REPEAT('a', 2000), 4000)",
		},
		{
			name:       "longer seed",
			expression: "SELECT REPEAT('abcdefghij', 800000)",
		},
		{
			name:       "power count",
			expression: "SELECT REPEAT('a', POW(2, 23))",
		},
		{
			name:       "count from an input column",
			expression: "SELECT REPEAT('a', n) FROM A",
			input: map[string]backend.DataResponse{
				"A": {Frames: data.Frames{data.NewFrame("", data.NewField("n", nil, []int64{attackRepeatBytes}))}},
			},
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			var rsp *backend.QueryDataResponse
			used := allocationDuring(func() {
				rsp = executeSQLExpression(t, s, tc.expression, tc.input)
			})
			assertRepeatStayedBounded(t, tc.expression, rsp, used, baseline)
		})
	}
}

// TestSQLExpressionOtherStringBuildersCannotExhaustMemory covers string
// builders that take a caller-chosen length and share REPEAT's allocation
// shape. LPAD, RPAD, and SPACE are not on the SQL expression allowlist; the
// cases still fail if a length that large is evaluated anyway.
func TestSQLExpressionOtherStringBuildersCannotExhaustMemory(t *testing.T) {
	s := newSQLExpressionService(t)
	baseline := allocationDuring(func() {
		_ = executeSQLExpression(t, s, "SELECT 'ok'", nil)
	})

	attacks := []string{
		fmt.Sprintf("SELECT LPAD('a', %d, 'b')", attackRepeatBytes),
		fmt.Sprintf("SELECT RPAD('a', %d, 'b')", attackRepeatBytes),
		fmt.Sprintf("SELECT SPACE(%d)", attackRepeatBytes),
	}
	for _, expression := range attacks {
		t.Run(expression, func(t *testing.T) {
			var rsp *backend.QueryDataResponse
			used := allocationDuring(func() {
				rsp = executeSQLExpression(t, s, expression, nil)
			})
			assertRepeatStayedBounded(t, expression, rsp, used, baseline)
		})
	}
}

func assertRepeatStayedBounded(t *testing.T, expression string, rsp *backend.QueryDataResponse, used, baseline uint64) {
	t.Helper()
	retained := responseStringBytes(rsp)
	extra := int64(used) - int64(baseline)
	if retained > attackRepeatBytes/2 || extra > attackRepeatBytes/2 {
		t.Fatalf("SQL expression %q materialized an uncapped string: retained %d bytes, allocated %d bytes above the baseline query (response error: %v)", expression, retained, extra, responseError(rsp))
	}
}

func newSQLExpressionService(t *testing.T) *Service {
	t.Helper()
	s, _ := newMockQueryService(nil, nil)
	s.features = featuremgmt.WithFeatures(featuremgmt.FlagSqlExpressions)
	s.converter.Features = s.features
	// Match readExpressionsSettings when [expressions] is unset.
	s.cfg.ExpressionsEnabled = true
	s.cfg.SQLExpressionCellLimit = setting.DefaultSQLExpressionCellLimit
	s.cfg.SQLExpressionOutputCellLimit = setting.DefaultSQLExpressionOutputCellLimit
	s.cfg.SQLExpressionTimeout = setting.DefaultSQLExpressionTimeout
	s.cfg.SQLExpressionQueryLengthLimit = setting.DefaultSQLExpressionQueryLengthLimit
	return s
}

func executeSQLExpression(t *testing.T, s *Service, expression string, inputs map[string]backend.DataResponse) *backend.QueryDataResponse {
	t.Helper()
	queries := make([]Query, 0, len(inputs)+1)
	for refID := range inputs {
		queries = append(queries, Query{
			RefID: refID,
			DataSource: &datasources.DataSource{
				OrgID: 1,
				UID:   "test",
				Type:  "test",
			},
			JSON:      json.RawMessage(`{ "datasource": { "uid": "test" } }`),
			TimeRange: AbsoluteTimeRange{From: time.Unix(0, 0), To: time.Unix(1, 0)},
		})
	}
	encoded, err := json.Marshal(expression)
	require.NoError(t, err)
	queries = append(queries, Query{
		RefID:      "B",
		DataSource: dataSourceModel(),
		JSON:       json.RawMessage(fmt.Sprintf(`{ "datasource": { "uid": "__expr__", "type": "__expr__"}, "type": "sql", "expression": %s }`, encoded)),
		TimeRange:  AbsoluteTimeRange{From: time.Unix(0, 0), To: time.Unix(1, 0)},
	})

	if inputs != nil {
		s.dataService = &mockEndpoint{Responses: inputs}
	}
	req := &Request{Queries: queries, User: &user.SignedInUser{}}
	pipeline, err := s.BuildPipeline(t.Context(), req)
	require.NoError(t, err)
	rsp, err := s.ExecutePipeline(context.Background(), time.Now(), pipeline)
	require.NoError(t, err)
	require.NotNil(t, rsp)
	return rsp
}

func allocationDuring(fn func()) uint64 {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func responseError(rsp *backend.QueryDataResponse) error {
	if rsp == nil {
		return nil
	}
	return rsp.Responses["B"].Error
}

func responseString(t *testing.T, rsp *backend.QueryDataResponse) string {
	t.Helper()
	resp := rsp.Responses["B"]
	require.NoError(t, resp.Error)
	require.NotEmpty(t, resp.Frames)
	require.GreaterOrEqual(t, resp.Frames[0].Rows(), 1)
	require.NotEmpty(t, resp.Frames[0].Fields)
	switch v := resp.Frames[0].Fields[0].At(0).(type) {
	case string:
		return v
	case *string:
		require.NotNil(t, v)
		return *v
	default:
		t.Fatalf("expected a string cell, got %T", v)
		return ""
	}
}

func responseStringBytes(rsp *backend.QueryDataResponse) int {
	if rsp == nil {
		return 0
	}
	total := 0
	for _, resp := range rsp.Responses {
		for _, frame := range resp.Frames {
			if frame == nil {
				continue
			}
			for _, field := range frame.Fields {
				for i := 0; i < field.Len(); i++ {
					total += stringByteLen(field.At(i))
				}
			}
		}
	}
	return total
}

func stringByteLen(v any) int {
	switch s := v.(type) {
	case string:
		return len(s)
	case *string:
		if s == nil {
			return 0
		}
		return len(*s)
	case []byte:
		return len(s)
	default:
		return 0
	}
}
