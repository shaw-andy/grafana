//go:build !arm

package sql

import (
	"context"
	"math/rand"
	"strings"
	"testing"

	mysql "github.com/dolthub/go-mysql-server/sql"
	"github.com/dolthub/go-mysql-server/sql/expression"
	"github.com/stretchr/testify/require"
)

func TestLikeMatcherMatchesEngineMatcher(t *testing.T) {
	ctx := mysql.NewEmptyContext()
	rng := rand.New(rand.NewSource(1))
	randomString := func(alphabet []rune, maxLen int) string {
		var sb strings.Builder
		for range rng.Intn(maxLen + 1) {
			sb.WriteRune(alphabet[rng.Intn(len(alphabet))])
		}
		return sb.String()
	}

	collations := []mysql.CollationID{mysql.Collation_Default, mysql.Collation_utf8mb4_0900_ai_ci}
	for _, collation := range collations {
		for _, escape := range []rune{'\\', '!'} {
			for range 5000 {
				pattern := randomString([]rune{'a', 'B', 'b', 'é', '%', '_', escape}, 8)
				subject := randomString([]rune{'a', 'A', 'b', 'B', 'é', 'e', '%', '_', escape}, 10)

				want, wantErr := expression.ConstructLikeMatcher(collation, pattern, escape)
				got, gotErr := newLikeMatcher(collation, pattern, escape)
				if wantErr != nil {
					require.Error(t, gotErr, "pattern %q", pattern)
					continue
				}
				require.NoError(t, gotErr, "pattern %q", pattern)

				matched, err := got.match(ctx, subject)
				require.NoError(t, err)
				require.Equal(t, want.Match(subject), matched,
					"collation %s, pattern %q, escape %q, subject %q", collation, pattern, escape, subject)
			}
		}
	}
}

func TestLikeMatcherStopsWhenContextIsDone(t *testing.T) {
	m, err := newLikeMatcher(mysql.Collation_Default, "%"+strings.Repeat("_", 4000)+"x%", '\\')
	require.NoError(t, err)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = m.match(mysql.NewContext(cancelled), strings.Repeat("a", 300_000))
	require.ErrorIs(t, err, context.Canceled)
}
