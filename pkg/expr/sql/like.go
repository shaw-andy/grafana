//go:build !arm

package sql

import (
	"fmt"
	"unicode/utf8"

	mysql "github.com/dolthub/go-mysql-server/sql"
	"github.com/dolthub/go-mysql-server/sql/analyzer"
	"github.com/dolthub/go-mysql-server/sql/expression"
	"github.com/dolthub/go-mysql-server/sql/plan"
	"github.com/dolthub/go-mysql-server/sql/transform"
	"github.com/dolthub/go-mysql-server/sql/types"
)

// replaceLikeRuleID identifies replaceLike in the analyzer. It is outside the
// range of the engine's built-in rule ids.
const replaceLikeRuleID analyzer.RuleId = -1

// likeCtxCheckInterval is how many rune comparisons the matcher performs
// between checks of the query context.
const likeCtxCheckInterval = 1 << 14

// replaceLike swaps every LIKE expression for boundedLike. The engine's LIKE
// matcher backtracks, so a single comparison can run for minutes, and it never
// observes the query context, so the SQL expression timeout cannot stop it.
//
// Subquery plans are not reachable through expression children, and the
// analyzer can hoist them into the outer plan later, so they are walked
// explicitly.
func replaceLike(_ *mysql.Context, _ *analyzer.Analyzer, n mysql.Node, _ *plan.Scope, _ analyzer.RuleSelector, _ *mysql.QueryFlags) (mysql.Node, transform.TreeIdentity, error) {
	return replaceLikeInNode(n)
}

func replaceLikeInNode(n mysql.Node) (mysql.Node, transform.TreeIdentity, error) {
	return transform.NodeExprsWithOpaque(n, func(e mysql.Expression) (mysql.Expression, transform.TreeIdentity, error) {
		switch e := e.(type) {
		case *expression.Like:
			return &boundedLike{Like: e}, transform.NewTree, nil
		case *plan.Subquery:
			q, same, err := replaceLikeInNode(e.Query)
			if err != nil || same {
				return e, transform.SameTree, err
			}
			return e.WithQuery(q), transform.NewTree, nil
		}
		return e, transform.SameTree, nil
	})
}

// boundedLike evaluates LIKE with the same semantics as expression.Like, but
// without backtracking and while honoring cancellation of the query context.
type boundedLike struct {
	*expression.Like
}

var _ mysql.Expression = (*boundedLike)(nil)
var _ mysql.CollationCoercible = (*boundedLike)(nil)

// WithChildren implements the sql.Expression interface.
func (l *boundedLike) WithChildren(children ...mysql.Expression) (mysql.Expression, error) {
	if len(children) != 2 {
		return nil, mysql.ErrInvalidChildrenNumber.New(l, len(children), 2)
	}
	return &boundedLike{Like: expression.NewLike(children[0], children[1], l.Escape).(*expression.Like)}, nil
}

// Eval implements the sql.Expression interface.
func (l *boundedLike) Eval(ctx *mysql.Context, row mysql.Row) (any, error) {
	left, err := l.LeftChild.Eval(ctx, row)
	if err != nil || left == nil {
		return nil, err
	}
	left, err = mysql.UnwrapAny(ctx, left)
	if err != nil {
		return nil, err
	}
	if _, ok := left.(string); !ok {
		left, _, err = types.ConvertToCollatedString(ctx, left, l.Left().Type())
		if err != nil {
			return nil, err
		}
	}

	right, escape, err := l.evalRight(ctx, row)
	if err != nil || right == nil {
		return nil, err
	}

	collation, _ := l.CollationCoercibility(ctx)
	m, err := newLikeMatcher(collation, *right, escape)
	if err != nil {
		return nil, err
	}
	return m.match(ctx, left.(string))
}

func (l *boundedLike) evalRight(ctx *mysql.Context, row mysql.Row) (*string, rune, error) {
	rightVal, err := l.RightChild.Eval(ctx, row)
	if err != nil || rightVal == nil {
		return nil, 0, err
	}
	rightVal, err = mysql.UnwrapAny(ctx, rightVal)
	if err != nil {
		return nil, 0, err
	}
	if _, ok := rightVal.(string); !ok {
		rightVal, _, err = types.ConvertToCollatedString(ctx, rightVal, l.Right().Type())
		if err != nil {
			return nil, 0, err
		}
	}

	escapeVal := any(`\`)
	if l.Escape != nil {
		escapeVal, err = l.Escape.Eval(ctx, row)
		if err != nil {
			return nil, 0, err
		}
		if escapeVal == nil {
			escapeVal = `\`
		}
		if _, ok := escapeVal.(string); !ok {
			escapeVal, _, err = types.LongText.Convert(ctx, escapeVal)
			if err != nil {
				return nil, 0, err
			}
		}
		if utf8.RuneCountInString(escapeVal.(string)) != 1 {
			return nil, 0, mysql.ErrInvalidArgument.New("ESCAPE")
		}
	}

	rightStr := rightVal.(string)
	return &rightStr, []rune(escapeVal.(string))[0], nil
}

func (l *boundedLike) String() string {
	return fmt.Sprintf("%s LIKE %s", l.LeftChild, l.RightChild)
}

// likeAnyRune marks a pattern position that matches any single rune.
const likeAnyRune int32 = -1

// likeMatcher holds a LIKE pattern split on its % wildcards. Each segment is a
// fixed-length run of sort orders, where likeAnyRune stands for _. Because
// segments have a fixed length, placing every middle segment at its leftmost
// occurrence is always correct, so matching never needs to backtrack.
type likeMatcher struct {
	collation mysql.CollationID
	segments  [][]int32
	// anchored is true when the pattern contains no %, so the single segment
	// must match the whole subject.
	anchored bool
}

func newLikeMatcher(collation mysql.CollationID, pattern string, escape rune) (*likeMatcher, error) {
	// Builds the engine's matcher only to reject patterns exactly as LIKE did.
	if _, err := expression.ConstructLikeMatcher(collation, pattern, escape); err != nil {
		return nil, err
	}

	encoder := collation.CharacterSet().Encoder()
	sorter := collation.Sorter()
	m := &likeMatcher{collation: collation, segments: [][]int32{{}}, anchored: true}
	for i := 0; i < len(pattern); {
		r, advance := encoder.NextRune(pattern[i:])
		i += advance

		last := len(m.segments) - 1
		switch r {
		case '_':
			m.segments[last] = append(m.segments[last], likeAnyRune)
		case '%':
			m.anchored = false
			m.segments = append(m.segments, []int32{})
		case escape:
			r, advance = encoder.NextRune(pattern[i:])
			i += advance
			m.segments[last] = append(m.segments[last], sorter(r))
		default:
			m.segments[last] = append(m.segments[last], sorter(r))
		}
	}
	return m, nil
}

func (m *likeMatcher) match(ctx *mysql.Context, s string) (bool, error) {
	encoder := m.collation.CharacterSet().Encoder()
	sorter := m.collation.Sorter()
	subject := make([]int32, 0, len(s))
	for i := 0; i < len(s); {
		r, advance := encoder.NextRune(s[i:])
		if r == utf8.RuneError {
			return false, nil
		}
		subject = append(subject, sorter(r))
		i += advance
	}

	if m.anchored {
		seg := m.segments[0]
		return len(seg) == len(subject) && segmentMatchesAt(seg, subject, 0), nil
	}

	first, last := m.segments[0], m.segments[len(m.segments)-1]
	if len(first)+len(last) > len(subject) {
		return false, nil
	}
	if !segmentMatchesAt(first, subject, 0) || !segmentMatchesAt(last, subject, len(subject)-len(last)) {
		return false, nil
	}

	pos, end := len(first), len(subject)-len(last)
	steps := 0
	for _, seg := range m.segments[1 : len(m.segments)-1] {
		found := false
		for ; pos+len(seg) <= end; pos++ {
			steps += len(seg)
			if steps >= likeCtxCheckInterval {
				steps = 0
				if err := ctx.Err(); err != nil {
					return false, err
				}
			}
			if segmentMatchesAt(seg, subject, pos) {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
		pos += len(seg)
	}
	return true, nil
}

func segmentMatchesAt(seg, subject []int32, pos int) bool {
	for i, want := range seg {
		if want != likeAnyRune && subject[pos+i] != want {
			return false
		}
	}
	return true
}
