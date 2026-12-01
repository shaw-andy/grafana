package search

import (
	"fmt"
	"strings"

	"github.com/blevesearch/bleve/v2/search/query"

	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
)

// Bleve compiles every wildcard pattern into a complete DFA before it reads the
// index, so the cost depends on the pattern rather than on the data: it grows
// with the pattern's length and its number of '*', and multiplies with each '?'
// that follows a '*'. Within these bounds one compilation takes a few
// milliseconds; past them a few hundred bytes can hold a CPU for seconds.
const (
	maxWildcardPatternBytes     = 64
	maxWildcardStars            = 4
	maxWildcardSingleChars      = 1
	maxWildcardQueriesPerSearch = 10
)

// boundedWildcardPattern collapses runs of '*', which match the same terms as a
// single '*', and reports whether the result is cheap enough to compile.
func boundedWildcardPattern(pattern string) (string, bool) {
	for strings.Contains(pattern, "**") {
		pattern = strings.ReplaceAll(pattern, "**", "*")
	}
	// Title patterns are lowercased before they are compiled, which can lengthen them.
	if len(pattern) > maxWildcardPatternBytes || len(strings.ToLower(pattern)) > maxWildcardPatternBytes {
		return pattern, false
	}
	if strings.Count(pattern, "*") > maxWildcardStars || strings.Count(pattern, "?") > maxWildcardSingleChars {
		return pattern, false
	}
	return pattern, true
}

// wildcardFreeText keeps the words between a pattern's wildcards, for running a
// pattern that is too complex to compile as a free-text query instead.
func wildcardFreeText(pattern string) string {
	return strings.Join(strings.FieldsFunc(pattern, func(r rune) bool {
		return r == '*' || r == '?'
	}), " ")
}

// validateWildcardQueries bounds the wildcard queries one search compiles, both
// each pattern and how many there are, since every one is compiled separately.
func validateWildcardQueries(queries ...query.Query) *resourcepb.ErrorResult {
	var wildcards []*query.WildcardQuery
	for _, q := range queries {
		wildcards = appendWildcardQueries(wildcards, q)
	}
	if len(wildcards) > maxWildcardQueriesPerSearch {
		return resource.NewBadRequestError(fmt.Sprintf("search uses %d wildcard patterns, more than the limit of %d", len(wildcards), maxWildcardQueriesPerSearch))
	}
	for _, w := range wildcards {
		if _, ok := boundedWildcardPattern(w.Wildcard); !ok {
			return resource.NewBadRequestError(fmt.Sprintf(
				"wildcard pattern on field %q is too complex: it may be at most %d bytes with at most %d '*' and %d '?'",
				w.FieldVal, maxWildcardPatternBytes, maxWildcardStars, maxWildcardSingleChars))
		}
	}
	return nil
}

// appendWildcardQueries walks the composite query types the request builders produce.
func appendWildcardQueries(out []*query.WildcardQuery, q query.Query) []*query.WildcardQuery {
	switch q := q.(type) {
	case *query.WildcardQuery:
		out = append(out, q)
	case *query.ConjunctionQuery:
		for _, c := range q.Conjuncts {
			out = appendWildcardQueries(out, c)
		}
	case *query.DisjunctionQuery:
		for _, d := range q.Disjuncts {
			out = appendWildcardQueries(out, d)
		}
	case *query.BooleanQuery:
		out = appendWildcardQueries(out, q.Must)
		out = appendWildcardQueries(out, q.Should)
		out = appendWildcardQueries(out, q.MustNot)
		out = appendWildcardQueries(out, q.Filter)
	}
	return out
}
