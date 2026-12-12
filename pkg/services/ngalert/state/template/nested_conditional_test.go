package template

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// nestedConditionalDepth is large enough that text/template's parser overflows
// the goroutine stack while parsing nested if or with blocks. Go's execution
// depth limit does not apply to that parse.
const nestedConditionalDepth = 500_000

func TestExpandAllowsShallowConditionals(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(0, 0)

	for _, kind := range []string{"if", "with"} {
		t.Run(kind, func(t *testing.T) {
			got, err := Expand(ctx, "summary", nestedConditionalTemplate(kind, 2), Data{}, nil, now)
			require.NoError(t, err)
			require.Equal(t, "ok", got)
		})
	}
}

func TestExpandRejectsDeeplyNestedConditionals(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(0, 0)

	for _, kind := range []string{"if", "with"} {
		t.Run(kind, func(t *testing.T) {
			_, err := Expand(ctx, "summary", nestedConditionalTemplate(kind, nestedConditionalDepth), Data{}, nil, now)
			require.Error(t, err)
		})
	}
}

func nestedConditionalTemplate(kind string, depth int) string {
	open := "{{if true}}"
	if kind == "with" {
		open = "{{with true}}"
	}
	var b strings.Builder
	b.Grow(depth*(len(open)+len("{{end}}")) + len("ok"))
	for i := 0; i < depth; i++ {
		b.WriteString(open)
	}
	b.WriteString("ok")
	for i := 0; i < depth; i++ {
		b.WriteString("{{end}}")
	}
	return b.String()
}
