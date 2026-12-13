//go:build !arm

package sql

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	mysql "github.com/dolthub/go-mysql-server/sql"
	"github.com/dolthub/go-mysql-server/sql/expression"
	"github.com/dolthub/go-mysql-server/sql/expression/function"
	"github.com/dolthub/go-mysql-server/sql/types"
)

// MaxStringFunctionResultBytes bounds the size of a single value produced by a
// string-building SQL function. go-mysql-server allocates the full result of
// functions like REPEAT before Grafana sees it, and the count or size of the
// inputs is caller controlled, so the bound has to be enforced before the
// built-in function runs.
const MaxStringFunctionResultBytes int64 = 1 << 20

var ErrStringResultTooLarge = errors.New("string function result is too large")

type sizeBoundKind int

const (
	// sumOfInputs: the result size is roughly proportional to the sum of the
	// argument sizes (CONCAT, JSON builders, QUOTE).
	sumOfInputs sizeBoundKind = iota
	repeatBound
	replaceBound
	regexpReplaceBound
)

var boundedStringFunctions = map[string]sizeBoundKind{
	"repeat":              repeatBound,
	"replace":             replaceBound,
	"regexp_replace":      regexpReplaceBound,
	"concat":              sumOfInputs,
	"quote":               sumOfInputs,
	"json_array":          sumOfInputs,
	"json_object":         sumOfInputs,
	"json_merge":          sumOfInputs,
	"json_merge_patch":    sumOfInputs,
	"json_merge_preserve": sumOfInputs,
	"json_set":            sumOfInputs,
	"json_insert":         sumOfInputs,
	"json_replace":        sumOfInputs,
	"json_array_append":   sumOfInputs,
	"json_array_insert":   sumOfInputs,
	"json_pretty":         sumOfInputs,
}

// budgetedAggregates collect every row's value into a single result, so the
// row count (which joins can multiply) sets the result size.
var budgetedAggregates = map[string]struct{}{
	"json_arrayagg":  {},
	"json_objectagg": {},
}

var builtInStringFunctions = func() map[string]mysql.Function {
	m := make(map[string]mysql.Function, len(boundedStringFunctions)+len(budgetedAggregates))
	for _, fn := range function.BuiltIns {
		name := strings.ToLower(fn.FunctionName())
		_, bounded := boundedStringFunctions[name]
		_, aggregate := budgetedAggregates[name]
		if bounded || aggregate {
			m[name] = fn
		}
	}
	return m
}()

// MaxAggregatedBytes bounds the total size of the values one query may collect
// into JSON aggregates.
const MaxAggregatedBytes int64 = 64 << 20

type aggregateBudget struct {
	used atomic.Int64
}

func (a *aggregateBudget) charge(n int64) bool {
	return a.used.Add(n) <= MaxAggregatedBytes
}

func budgetedAggregate(name string, budget *aggregateBudget) (mysql.Function, bool) {
	builtIn, ok := builtInStringFunctions[name]
	if !ok || budget == nil {
		return nil, false
	}
	return mysql.FunctionN{
		Name: name,
		Fn: func(args ...mysql.Expression) (mysql.Expression, error) {
			wrapped := make([]mysql.Expression, len(args))
			for i, arg := range args {
				wrapped[i] = &budgetedExpr{Expression: arg, name: name, budget: budget}
			}
			return builtIn.NewInstance(wrapped)
		},
	}, true
}

// budgetedExpr charges the size of every value it produces to a query-wide budget.
type budgetedExpr struct {
	mysql.Expression
	name   string
	budget *aggregateBudget
}

func (b *budgetedExpr) Children() []mysql.Expression {
	return []mysql.Expression{b.Expression}
}

func (b *budgetedExpr) WithChildren(children ...mysql.Expression) (mysql.Expression, error) {
	if len(children) != 1 {
		return nil, mysql.ErrInvalidChildrenNumber.New(b, len(children), 1)
	}
	return &budgetedExpr{Expression: children[0], name: b.name, budget: b.budget}, nil
}

func (b *budgetedExpr) CollationCoercibility(ctx *mysql.Context) (mysql.CollationID, byte) {
	if cc, ok := b.Expression.(mysql.CollationCoercible); ok {
		return cc.CollationCoercibility(ctx)
	}
	return mysql.Collation_binary, 5
}

func (b *budgetedExpr) Eval(ctx *mysql.Context, row mysql.Row) (interface{}, error) {
	v, err := b.Expression.Eval(ctx, row)
	if err != nil {
		return nil, err
	}
	size, err := valueSize(ctx, v)
	if err != nil {
		return nil, err
	}
	if !b.budget.charge(size) {
		return nil, fmt.Errorf("%w: %s collected more than %d bytes", ErrStringResultTooLarge, strings.ToUpper(b.name), MaxAggregatedBytes)
	}
	return v, nil
}

// boundedStringFunction returns a replacement for a built-in string-building
// function that refuses to produce a value larger than MaxStringFunctionResultBytes.
// Aggregates that collect values into one result instead charge every
// collected value to budget, which is shared by the whole query.
func boundedStringFunction(name string, budget *aggregateBudget) (mysql.Function, bool) {
	name = strings.ToLower(name)
	if _, ok := budgetedAggregates[name]; ok {
		return budgetedAggregate(name, budget)
	}
	kind, ok := boundedStringFunctions[name]
	if !ok {
		return nil, false
	}
	builtIn, ok := builtInStringFunctions[name]
	if !ok {
		return nil, false
	}
	return mysql.FunctionN{
		Name: name,
		Fn: func(args ...mysql.Expression) (mysql.Expression, error) {
			inner, err := builtIn.NewInstance(args)
			if err != nil {
				return nil, err
			}
			return &boundedStringExpr{inner: inner, name: name, kind: kind}, nil
		},
	}, true
}

type boundedStringExpr struct {
	inner mysql.Expression
	name  string
	kind  sizeBoundKind
}

var _ mysql.FunctionExpression = (*boundedStringExpr)(nil)
var _ mysql.CollationCoercible = (*boundedStringExpr)(nil)

func (b *boundedStringExpr) Resolved() bool               { return b.inner.Resolved() }
func (b *boundedStringExpr) String() string               { return b.inner.String() }
func (b *boundedStringExpr) Type() mysql.Type             { return b.inner.Type() }
func (b *boundedStringExpr) IsNullable() bool             { return b.inner.IsNullable() }
func (b *boundedStringExpr) Children() []mysql.Expression { return b.inner.Children() }
func (b *boundedStringExpr) FunctionName() string         { return b.name }

func (b *boundedStringExpr) Description() string {
	if fe, ok := b.inner.(mysql.FunctionExpression); ok {
		return fe.Description()
	}
	return b.name
}

func (b *boundedStringExpr) CollationCoercibility(ctx *mysql.Context) (mysql.CollationID, byte) {
	if cc, ok := b.inner.(mysql.CollationCoercible); ok {
		return cc.CollationCoercibility(ctx)
	}
	return mysql.Collation_binary, 5
}

func (b *boundedStringExpr) WithChildren(children ...mysql.Expression) (mysql.Expression, error) {
	inner, err := b.inner.WithChildren(children...)
	if err != nil {
		return nil, err
	}
	return &boundedStringExpr{inner: inner, name: b.name, kind: b.kind}, nil
}

func (b *boundedStringExpr) Eval(ctx *mysql.Context, row mysql.Row) (interface{}, error) {
	// Children are evaluated once here, then handed to the built-in as
	// literals, so the size check sees exactly the values the built-in uses.
	children := b.inner.Children()
	values := make([]interface{}, len(children))
	literals := make([]mysql.Expression, len(children))
	var inputBytes int64
	for i, child := range children {
		v, err := child.Eval(ctx, row)
		if err != nil {
			return nil, err
		}
		// Check as we go: an argument list can repeat the same large
		// expression thousands of times.
		size, err := valueSize(ctx, v)
		if err != nil {
			return nil, err
		}
		inputBytes = saturatingAdd(inputBytes, size)
		if b.kind == sumOfInputs && inputBytes > MaxStringFunctionResultBytes {
			return nil, b.tooLarge(inputBytes)
		}
		values[i] = v
		literals[i] = expression.NewLiteral(v, child.Type())
	}

	bound, err := b.resultBound(ctx, values)
	if err != nil {
		return nil, err
	}
	if bound > MaxStringFunctionResultBytes {
		return nil, b.tooLarge(bound)
	}

	inner, err := b.inner.WithChildren(literals...)
	if err != nil {
		return nil, err
	}
	result, err := inner.Eval(ctx, row)
	if err != nil {
		return nil, err
	}
	size, err := valueSize(ctx, result)
	if err != nil {
		return nil, err
	}
	if size > MaxStringFunctionResultBytes {
		return nil, b.tooLarge(size)
	}
	return result, nil
}

func (b *boundedStringExpr) tooLarge(size int64) error {
	return fmt.Errorf("%w: %s would produce at least %d bytes, the limit is %d bytes", ErrStringResultTooLarge, strings.ToUpper(b.name), size, MaxStringFunctionResultBytes)
}

// resultBound returns an upper bound on the size of the function's result,
// computed without building it.
func (b *boundedStringExpr) resultBound(ctx *mysql.Context, values []interface{}) (int64, error) {
	switch b.kind {
	case repeatBound:
		if len(values) != 2 || values[0] == nil || values[1] == nil {
			return 0, nil
		}
		strSize, err := valueSize(ctx, values[0])
		if err != nil {
			return 0, err
		}
		count, _, err := types.Int64.Convert(ctx, values[1])
		if err != nil {
			// Refuse rather than let the built-in coerce an out-of-range count.
			return 0, b.tooLarge(MaxStringFunctionResultBytes + 1)
		}
		n, ok := count.(int64)
		if !ok || n <= 0 {
			return 0, nil
		}
		return saturatingMul(strSize, n), nil

	case replaceBound:
		if len(values) != 3 || values[0] == nil || values[1] == nil || values[2] == nil {
			return 0, nil
		}
		str, err := toString(ctx, values[0])
		if err != nil {
			return 0, err
		}
		from, err := toString(ctx, values[1])
		if err != nil {
			return 0, err
		}
		to, err := toString(ctx, values[2])
		if err != nil {
			return 0, err
		}
		size := int64(len(str))
		if from == "" || len(to) <= len(from) {
			return size, nil
		}
		growth := saturatingMul(int64(strings.Count(str, from)), int64(len(to)-len(from)))
		return saturatingAdd(size, growth), nil

	case regexpReplaceBound:
		if len(values) < 3 {
			return 0, nil
		}
		strSize, err := valueSize(ctx, values[0])
		if err != nil {
			return 0, err
		}
		replSize, err := valueSize(ctx, values[2])
		if err != nil {
			return 0, err
		}
		// Every position (including the end) can match, and every byte of the
		// replacement could be a back-reference expanding to a whole match.
		perMatch := saturatingMul(replSize, 2)
		return saturatingAdd(strSize, saturatingMul(saturatingAdd(strSize, 1), perMatch)), nil

	default:
		var total int64
		for _, v := range values {
			size, err := valueSize(ctx, v)
			if err != nil {
				return 0, err
			}
			total = saturatingAdd(total, size)
		}
		return total, nil
	}
}

func toString(ctx *mysql.Context, v interface{}) (string, error) {
	s, _, err := types.LongText.Convert(ctx, v)
	if err != nil {
		return "", err
	}
	s, err = mysql.UnwrapAny(ctx, s)
	if err != nil {
		return "", err
	}
	str, ok := s.(string)
	if !ok {
		return "", fmt.Errorf("unexpected string type %T", s)
	}
	return str, nil
}

// valueSize approximates the number of bytes a value occupies once rendered.
func valueSize(ctx *mysql.Context, v interface{}) (int64, error) {
	v, err := mysql.UnwrapAny(ctx, v)
	if err != nil {
		return 0, err
	}
	switch t := v.(type) {
	case nil:
		return 0, nil
	case string:
		return int64(len(t)), nil
	case []byte:
		return int64(len(t)), nil
	case mysql.JSONWrapper:
		i, err := t.ToInterface(ctx)
		if err != nil {
			return 0, err
		}
		return jsonSize(i), nil
	default:
		// Numbers, dates and other scalars render to a short string.
		return 128, nil
	}
}

func jsonSize(v interface{}) int64 {
	switch t := v.(type) {
	case string:
		return int64(len(t)) + 2
	case map[string]interface{}:
		total := int64(2)
		for k, e := range t {
			total = saturatingAdd(total, saturatingAdd(int64(len(k))+4, jsonSize(e)))
		}
		return total
	case []interface{}:
		total := int64(2)
		for _, e := range t {
			total = saturatingAdd(total, saturatingAdd(jsonSize(e), 2))
		}
		return total
	default:
		return 32
	}
}

const maxInt64 = int64(^uint64(0) >> 1)

func saturatingAdd(a, b int64) int64 {
	if a > maxInt64-b {
		return maxInt64
	}
	return a + b
}

func saturatingMul(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > maxInt64/b {
		return maxInt64
	}
	return a * b
}
