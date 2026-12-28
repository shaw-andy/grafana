package mathexp

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/data"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/expr/mathexp/parse"
	"github.com/grafana/grafana/pkg/infra/tracing"
)

// Common Test Constructor Utils and Types
type tp struct {
	t time.Time
	f *float64
}

func makeSeries(name string, labels data.Labels, points ...tp) Series {
	newSeries := NewSeries(name, labels, len(points))
	for idx, p := range points {
		newSeries.SetPoint(idx, p.t, p.f)
	}
	return newSeries
}

func makeNumber(name string, labels data.Labels, f *float64) Number {
	newNumber := NewNumber(name, labels)
	newNumber.SetValue(f)
	return newNumber
}

func unixTimePointer(sec, nsec int64) *time.Time {
	t := time.Unix(sec, nsec)
	return &t
}

func resultValuesNoErr(v ...Value) Results {
	return Results{
		Values: v,
		Error:  nil,
	}
}

var aSeries = Vars{
	"A": resultValuesNoErr(
		makeSeries("temp", nil, tp{
			time.Unix(5, 0), new(2.),
		}, tp{
			time.Unix(10, 0), new(1.),
		}),
	),
}

var aSeriesbNumber = Vars{
	"A": resultValuesNoErr(
		makeSeries("temp", nil, tp{
			time.Unix(5, 0), new(2.),
		}, tp{
			time.Unix(10, 0), new(1.),
		}),
	),
	"B": resultValuesNoErr(
		makeNumber("volt", data.Labels{"id": "1"}, new(7.)),
	),
}

var twoSeriesSets = Vars{
	"A": resultValuesNoErr(
		makeSeries("temp", data.Labels{"sensor": "a", "turbine": "1"}, tp{
			time.Unix(5, 0), new(6.),
		}, tp{
			time.Unix(10, 0), new(8.),
		}),
		makeSeries("temp", data.Labels{"sensor": "b", "turbine": "1"}, tp{
			time.Unix(5, 0), new(10.),
		}, tp{
			time.Unix(10, 0), new(16.),
		}),
	),
	"B": resultValuesNoErr(
		makeSeries("efficiency", data.Labels{"turbine": "1"}, tp{
			time.Unix(5, 0), new(.5),
		}, tp{
			time.Unix(10, 0), new(.2),
		}),
	),
}

// NaN is just to make the calls a little cleaner, the one
// call is not for any sort of equality side effect in tests.
// note: cmp.Equal must be used to test Equality for NaNs.
var NaN = new(math.NaN())

func TestExprDepthLimit(t *testing.T) {
	nested := func(open, inner, closing string, levels int) string {
		return strings.Repeat(open, levels) + inner + strings.Repeat(closing, levels)
	}
	chain := func(op string, operators int) string {
		return strings.Repeat("1"+op, operators) + "1"
	}

	tooDeep := map[string]string{
		"addition chain":       chain("+", parse.MaxDepth+1),
		"subtraction chain":    chain("-", parse.MaxDepth+1),
		"multiplication chain": chain("*", parse.MaxDepth+1),
		"division chain":       chain("/", parse.MaxDepth+1),
		"modulo chain":         chain("%", parse.MaxDepth+1),
		"power chain":          chain("**", parse.MaxDepth+1),
		"comparison chain":     chain("<", parse.MaxDepth+1),
		"and chain":            chain("&&", parse.MaxDepth+1),
		"or chain":             chain("||", parse.MaxDepth+1),
		"variable chain":       strings.Repeat("$A+", parse.MaxDepth+1) + "$A",
		"mixed precedence":     strings.Repeat("1*1+", parse.MaxDepth) + "1",
		"parentheses":          nested("(", "1", ")", parse.MaxDepth+1),
		"right nested":         nested("1+(", "1", ")", parse.MaxDepth+1),
		"negation":             strings.Repeat("- ", parse.MaxDepth+1) + "1",
		"not":                  strings.Repeat("! ", parse.MaxDepth+1) + "1",
		"function calls":       nested("abs(", "1", ")", parse.MaxDepth+1),
	}
	for name, expr := range tooDeep {
		t.Run(name+" deeper than the limit is rejected", func(t *testing.T) {
			_, err := New(expr)
			require.ErrorContains(t, err, "nests deeper than")
		})
	}

	withinLimit := map[string]string{
		"addition chain": chain("+", parse.MaxDepth),
		"variable chain": strings.Repeat("$A+", parse.MaxDepth-1) + "$A",
		"parentheses":    nested("(", "1", ")", parse.MaxDepth),
		"negation":       strings.Repeat("- ", parse.MaxDepth) + "$A",
		"function calls": nested("abs(", "$A", ")", parse.MaxDepth),
	}
	for name, expr := range withinLimit {
		t.Run(name+" at the limit is evaluated", func(t *testing.T) {
			e, err := New(expr)
			require.NoError(t, err)
			_, err = e.Execute("", aSeries, tracing.InitializeTracerForTest())
			require.NoError(t, err)
		})
	}
}
