//go:build !arm

package sql

import (
	"fmt"
	"strings"

	mysql "github.com/dolthub/go-mysql-server/sql"
	"github.com/dolthub/go-mysql-server/sql/expression"
	"github.com/dolthub/go-mysql-server/sql/expression/function"
	"github.com/dolthub/go-mysql-server/sql/types"
)

// MaxValueBytes is the largest string or JSON value a SQL expression function may
// produce. The cell and timeout limits do not count bytes held inside a single value,
// and functions such as REPEAT or a chain of CONCATs over subqueries can grow one
// value exponentially from a short query.
const MaxValueBytes = 1 << 20

var builtinFunctions = function.NewRegistry()

// preCheckedFunctions can allocate far more than their inputs in a single call, so their
// result size is computed from the evaluated arguments before the function runs.
var preCheckedFunctions = map[string]func(ctx *mysql.Context, args []any) (int64, bool){
	"repeat":         repeatResultBytes,
	"replace":        replaceResultBytes,
	"regexp_replace": regexpReplaceResultBytes,
}

// postCheckedFunctions produce at most a small multiple of their inputs per call, so
// checking each result keeps chained calls within MaxValueBytes.
var postCheckedFunctions = map[string]bool{
	"concat": true, "quote": true, "char": true, "elt": true, "format": true,
	"lower": true, "upper": true, "lcase": true, "ucase": true, "reverse": true,
	"from_base64": true, "regexp_substr": true, "substring_index": true,
	"json_array": true, "json_object": true, "json_merge": true, "json_merge_patch": true,
	"json_merge_preserve": true, "json_set": true, "json_insert": true, "json_replace": true,
	"json_remove": true, "json_array_append": true, "json_array_insert": true,
	"json_quote": true, "json_unquote": true, "json_pretty": true, "json_extract": true,
	"json_value": true, "json_keys": true, "json_search": true,
}

// Function implements mysql.FunctionProvider. The catalog consults the database
// provider before the built-in registry, so these wrappers replace the built-ins.
func (p *FramesDBProvider) Function(_ *mysql.Context, name string) (mysql.Function, bool) {
	name = strings.ToLower(name)
	preCheck, pre := preCheckedFunctions[name]
	if !pre && !postCheckedFunctions[name] {
		return nil, false
	}
	builtin, ok := builtinFunctions[name]
	if !ok {
		return nil, false
	}
	return mysql.FunctionN{
		Name: name,
		Fn: func(args ...mysql.Expression) (mysql.Expression, error) {
			inner, err := builtin.NewInstance(args)
			if err != nil {
				return nil, err
			}
			return &boundedValueExpr{Expression: inner, name: name, preCheck: preCheck}, nil
		},
	}, true
}

// boundedValueExpr wraps a built-in function and fails when its result would exceed
// MaxValueBytes. It exposes the wrapped function's children so analyzer rules see
// through it.
type boundedValueExpr struct {
	mysql.Expression
	name     string
	preCheck func(ctx *mysql.Context, args []any) (int64, bool)
}

var _ mysql.FunctionExpression = (*boundedValueExpr)(nil)
var _ mysql.CollationCoercible = (*boundedValueExpr)(nil)
var _ mysql.Disposable = (*boundedValueExpr)(nil)

func (b *boundedValueExpr) FunctionName() string { return b.name }

func (b *boundedValueExpr) Description() string {
	if fe, ok := b.Expression.(mysql.FunctionExpression); ok {
		return fe.Description()
	}
	return b.name
}

func (b *boundedValueExpr) CollationCoercibility(ctx *mysql.Context) (mysql.CollationID, byte) {
	return mysql.GetCoercibility(ctx, b.Expression)
}

func (b *boundedValueExpr) Dispose() {
	if d, ok := b.Expression.(mysql.Disposable); ok {
		d.Dispose()
	}
}

func (b *boundedValueExpr) WithChildren(children ...mysql.Expression) (mysql.Expression, error) {
	inner, err := b.Expression.WithChildren(children...)
	if err != nil {
		return nil, err
	}
	return &boundedValueExpr{Expression: inner, name: b.name, preCheck: b.preCheck}, nil
}

func (b *boundedValueExpr) Eval(ctx *mysql.Context, row mysql.Row) (any, error) {
	if b.preCheck == nil {
		v, err := b.Expression.Eval(ctx, row)
		if err != nil {
			return nil, err
		}
		if err := checkValueSize(ctx, b.name, v); err != nil {
			return nil, err
		}
		return v, nil
	}

	// Each argument is evaluated once and handed to the built-in as a literal, so the
	// size check never re-evaluates nested calls.
	children := b.Expression.Children()
	values := make([]any, len(children))
	literals := make([]mysql.Expression, len(children))
	for i, c := range children {
		v, err := c.Eval(ctx, row)
		if err != nil {
			return nil, err
		}
		values[i] = v
		literals[i] = expression.NewLiteral(v, c.Type())
	}
	if size, ok := b.preCheck(ctx, values); ok && size > MaxValueBytes {
		return nil, valueTooLargeError(b.name)
	}

	call, err := b.Expression.WithChildren(literals...)
	if err != nil {
		return nil, err
	}
	if d, ok := call.(mysql.Disposable); ok {
		defer d.Dispose()
	}
	v, err := call.Eval(ctx, row)
	if err != nil {
		return nil, err
	}
	if err := checkValueSize(ctx, b.name, v); err != nil {
		return nil, err
	}
	return v, nil
}

func valueTooLargeError(name string) error {
	return fmt.Errorf("%s result exceeds the SQL expression limit of %d bytes per value", strings.ToUpper(name), MaxValueBytes)
}

func checkValueSize(ctx *mysql.Context, name string, v any) error {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		if len(t) > MaxValueBytes {
			return valueTooLargeError(name)
		}
	case []byte:
		if len(t) > MaxValueBytes {
			return valueTooLargeError(name)
		}
	case mysql.JSONWrapper:
		doc, err := t.ToInterface(ctx)
		if err != nil {
			return err
		}
		// JSON values may share sub-documents, so their encoded size is counted with
		// an early stop rather than by encoding them.
		budget := int64(MaxValueBytes)
		if !jsonFitsBudget(ctx, doc, &budget) {
			return valueTooLargeError(name)
		}
	}
	return nil
}

func jsonFitsBudget(ctx *mysql.Context, v any, budget *int64) bool {
	switch t := v.(type) {
	case map[string]any:
		*budget -= 2
		for k, e := range t {
			*budget -= int64(len(k)) + 4
			if *budget < 0 || !jsonFitsBudget(ctx, e, budget) {
				return false
			}
		}
	case []any:
		*budget -= 2
		for _, e := range t {
			*budget--
			if *budget < 0 || !jsonFitsBudget(ctx, e, budget) {
				return false
			}
		}
	case string:
		*budget -= int64(len(t)) + 2
	case mysql.JSONWrapper:
		doc, err := t.ToInterface(ctx)
		if err != nil {
			return false
		}
		return jsonFitsBudget(ctx, doc, budget)
	default:
		*budget -= 8
	}
	return *budget >= 0
}

func argString(ctx *mysql.Context, v any) (string, bool) {
	if v == nil {
		return "", false
	}
	s, _, err := types.LongText.Convert(ctx, v)
	if err != nil {
		return "", false
	}
	str, ok := s.(string)
	return str, ok
}

func argInt(ctx *mysql.Context, v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	n, _, err := types.Int64.Convert(ctx, v)
	if err != nil {
		return 0, false
	}
	i, ok := n.(int64)
	return i, ok
}

func repeatResultBytes(ctx *mysql.Context, args []any) (int64, bool) {
	if len(args) != 2 {
		return 0, false
	}
	s, ok := argString(ctx, args[0])
	if !ok {
		return 0, false
	}
	count, ok := argInt(ctx, args[1])
	if !ok || count <= 0 || len(s) == 0 {
		return 0, true
	}
	if count > MaxValueBytes {
		return MaxValueBytes + 1, true
	}
	return int64(len(s)) * count, true
}

func replaceResultBytes(ctx *mysql.Context, args []any) (int64, bool) {
	if len(args) != 3 {
		return 0, false
	}
	s, ok1 := argString(ctx, args[0])
	from, ok2 := argString(ctx, args[1])
	to, ok3 := argString(ctx, args[2])
	if !ok1 || !ok2 || !ok3 {
		return 0, true
	}
	size := int64(len(s))
	if from == "" || len(to) <= len(from) {
		return size, true
	}
	return size + int64(strings.Count(s, from))*int64(len(to)-len(from)), true
}

// regexpReplaceResultBytes uses the worst case of a pattern matching at every
// position, since the match count depends on the regex engine.
func regexpReplaceResultBytes(ctx *mysql.Context, args []any) (int64, bool) {
	if len(args) < 3 {
		return 0, false
	}
	s, ok1 := argString(ctx, args[0])
	repl, ok2 := argString(ctx, args[2])
	if !ok1 || !ok2 {
		return 0, true
	}
	size := int64(len(s))
	if len(repl) > MaxValueBytes {
		return MaxValueBytes + 1, true
	}
	return size + (size+1)*int64(len(repl)), true
}
