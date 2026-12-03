package resource

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// The index compiles a wildcard into an automaton whose size grows with every
// asterisk and character, and then walks the field's terms with it. These caps
// keep that cost small for any text a caller can send.
const (
	MaxWildcardPatternLength = 64
	MaxWildcardAsterisks     = 4
)

// ValidateWildcardPattern refuses a search text that the index would run as a
// wildcard (any text containing '*') when it exceeds the wildcard limits.
func ValidateWildcardPattern(pattern string) error {
	if !strings.Contains(pattern, "*") {
		return nil
	}
	if n := strings.Count(pattern, "*"); n > MaxWildcardAsterisks {
		return fmt.Errorf("wildcard pattern has %d asterisks, more than the limit of %d", n, MaxWildcardAsterisks)
	}
	if n := utf8.RuneCountInString(pattern); n > MaxWildcardPatternLength {
		return fmt.Errorf("wildcard pattern is %d characters long, more than the limit of %d", n, MaxWildcardPatternLength)
	}
	return nil
}

// ContainsQuery returns the wildcard "*text*", which matches values containing
// text. Text without its own asterisks that is too long to wrap is returned
// unchanged, so it runs as a free-text query instead of a wildcard.
func ContainsQuery(text string) (string, error) {
	pattern := "*" + text + "*"
	err := ValidateWildcardPattern(pattern)
	if err == nil {
		return pattern, nil
	}
	if strings.Contains(text, "*") {
		return "", err
	}
	return text, nil
}
