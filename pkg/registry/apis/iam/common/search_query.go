package common

import (
	"fmt"
	"strings"
)

// MaxSearchQueryLength is the longest free-text query, in bytes, that a search
// handler forwards to the search index.
const MaxSearchQueryLength = 256

// SanitizeSearchQuery bounds a caller-supplied free-text query and removes the
// wildcard metacharacters '*' and '?' from it. The search index compiles any
// query containing '*' into a wildcard automaton whose cost grows with the number
// of wildcards, and its wildcard syntax has no escape: a backslash is matched as
// a literal character, so "\*" is still a wildcard. Removing the characters is
// the only way to guarantee the caller's text is matched literally. Callers that
// need a wildcard add their own fixed one around the sanitized query.
func SanitizeSearchQuery(query string) (string, error) {
	if len(query) > MaxSearchQueryLength {
		return "", fmt.Errorf("query parameter exceeds maximum length of %d bytes", MaxSearchQueryLength)
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '*' || r == '?' {
			return ' '
		}
		return r
	}, query)), nil
}
