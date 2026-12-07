package authimpl

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestIntegrationExternalSessionZeroIDIsNotAQuery(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		victimAccessToken  = "placeholder-victim-access-token"
		victimRefreshToken = "placeholder-victim-refresh-token"
		victimIDToken      = "placeholder-victim-id-token"
	)

	t.Run("get with id 0 does not load or decrypt a stored session", func(t *testing.T) {
		store := setupTest(t)
		victim := &auth.ExternalSession{
			UserID:       41,
			AuthModule:   "oauth_github",
			AccessToken:  victimAccessToken,
			RefreshToken: victimRefreshToken,
			IDToken:      victimIDToken,
			ExpiresAt:    time.Now().Add(time.Hour),
		}
		require.NoError(t, store.Create(context.Background(), victim))
		require.NotZero(t, victim.ID)

		got, err := store.Get(context.Background(), 0)
		require.ErrorIs(t, err, auth.ErrExternalSessionNotFound)
		require.Nil(t, got)

		// A real id still resolves only that row.
		stored, err := store.Get(context.Background(), victim.ID)
		require.NoError(t, err)
		require.Equal(t, victim.UserID, stored.UserID)
		require.Equal(t, victimAccessToken, stored.AccessToken)
	})

	t.Run("list with no filters does not return stored sessions", func(t *testing.T) {
		store := setupTest(t)
		victim := &auth.ExternalSession{
			UserID:      41,
			AuthModule:  "oauth_github",
			AccessToken: victimAccessToken,
		}
		other := &auth.ExternalSession{
			UserID:      42,
			AuthModule:  "oauth_google",
			AccessToken: "placeholder-other-access-token",
		}
		require.NoError(t, store.Create(context.Background(), victim))
		require.NoError(t, store.Create(context.Background(), other))

		got, err := store.List(context.Background(), &auth.ListExternalSessionQuery{})
		require.NoError(t, err)
		require.Empty(t, got)

		scoped, err := store.List(context.Background(), &auth.ListExternalSessionQuery{UserID: victim.UserID})
		require.NoError(t, err)
		require.Len(t, scoped, 1)
		require.Equal(t, victim.UserID, scoped[0].UserID)
		require.Equal(t, victimAccessToken, scoped[0].AccessToken)
	})

	t.Run("delete with id 0 does not remove stored sessions", func(t *testing.T) {
		store := setupTest(t)
		victim := &auth.ExternalSession{
			UserID:      41,
			AuthModule:  "oauth_github",
			AccessToken: victimAccessToken,
		}
		require.NoError(t, store.Create(context.Background(), victim))

		// A zero id is not a row condition. The store may reject the query or
		// report not found, and either way the stored session must remain.
		err := store.Delete(context.Background(), 0)
		if err != nil && !errors.Is(err, auth.ErrExternalSessionNotFound) && !strings.Contains(err.Error(), "needs at least one condition") {
			require.NoError(t, err)
		}

		stored, err := store.Get(context.Background(), victim.ID)
		require.NoError(t, err)
		require.Equal(t, victimAccessToken, stored.AccessToken)
	})
}
