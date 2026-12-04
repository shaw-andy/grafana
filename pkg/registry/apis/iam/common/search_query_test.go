package common

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSanitizeSearchQuery(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "plain text is unchanged", input: "platform team", expected: "platform team"},
		{name: "empty", input: "", expected: ""},
		{name: "wildcards become separators", input: "west?ops*team", expected: "west ops team"},
		{name: "only wildcards", input: "**??", expected: ""},
		{name: "backslash does not protect a wildcard", input: `\*a\?b`, expected: `\ a\ b`},
		{name: "nested wildcard at the length limit", input: strings.Repeat("*a", MaxSearchQueryLength/2), expected: strings.TrimSpace(strings.Repeat(" a", MaxSearchQueryLength/2))},
		{name: "multibyte text up to the limit is allowed", input: strings.Repeat("é", MaxSearchQueryLength/2), expected: strings.Repeat("é", MaxSearchQueryLength/2)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SanitizeSearchQuery(tt.input)
			require.NoError(t, err)
			require.Equal(t, tt.expected, got)
			require.NotContains(t, got, "*")
			require.NotContains(t, got, "?")
		})
	}

	t.Run("oversized query is rejected", func(t *testing.T) {
		_, err := SanitizeSearchQuery(strings.Repeat("a", MaxSearchQueryLength+1))
		require.Error(t, err)
	})

	t.Run("length is measured in bytes", func(t *testing.T) {
		_, err := SanitizeSearchQuery(strings.Repeat("é", MaxSearchQueryLength/2+1))
		require.Error(t, err)
	})
}
