package provisioning

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/serverlock"
)

func TestLocalRepositoryCreateLocker(t *testing.T) {
	t.Run("a second lock on the same namespace waits for unlock", func(t *testing.T) {
		locker := newLocalRepositoryCreateLocker()
		unlock, err := locker.Lock(t.Context(), "ns")
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err = locker.Lock(ctx, "ns")
		require.ErrorIs(t, err, context.DeadlineExceeded)

		unlock()
		unlock2, err := locker.Lock(t.Context(), "ns")
		require.NoError(t, err)
		unlock2()
		require.Empty(t, locker.locks)
	})

	t.Run("different namespaces do not block each other", func(t *testing.T) {
		locker := newLocalRepositoryCreateLocker()
		unlockA, err := locker.Lock(t.Context(), "a")
		require.NoError(t, err)
		defer unlockA()

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		unlockB, err := locker.Lock(ctx, "b")
		require.NoError(t, err)
		unlockB()
	})

	t.Run("unlock is idempotent", func(t *testing.T) {
		locker := newLocalRepositoryCreateLocker()
		unlock, err := locker.Lock(t.Context(), "ns")
		require.NoError(t, err)
		unlock()
		unlock()

		unlock2, err := locker.Lock(t.Context(), "ns")
		require.NoError(t, err)
		unlock2()
		require.Empty(t, locker.locks)
	})
}

type fakeServerLocker struct {
	actions chan string
	err     error
}

func (f *fakeServerLocker) LockExecuteAndReleaseWithRetries(ctx context.Context, actionName string, _ serverlock.LockTimeConfig, fn func(ctx context.Context), _ ...serverlock.RetryOpt) error {
	f.actions <- actionName
	if f.err != nil {
		return f.err
	}
	fn(ctx)
	return nil
}

func TestServerRepositoryCreateLocker(t *testing.T) {
	t.Run("holds the server lock until unlock", func(t *testing.T) {
		sl := &fakeServerLocker{actions: make(chan string, 1)}
		local := newLocalRepositoryCreateLocker()
		locker := newServerRepositoryCreateLocker(local, sl)

		unlock, err := locker.Lock(t.Context(), "stacks-1")
		require.NoError(t, err)
		require.Equal(t, repositoryCreateLockPrefix+"stacks-1", <-sl.actions)

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err = local.Lock(ctx, "stacks-1")
		require.ErrorIs(t, err, context.DeadlineExceeded, "the local lock must be held while the server lock is held")

		unlock()
		unlock2, err := local.Lock(t.Context(), "stacks-1")
		require.NoError(t, err)
		unlock2()
	})

	t.Run("releases the local lock when the server lock fails", func(t *testing.T) {
		lockErr := errors.New("db down")
		sl := &fakeServerLocker{actions: make(chan string, 1), err: lockErr}
		local := newLocalRepositoryCreateLocker()
		locker := newServerRepositoryCreateLocker(local, sl)

		_, err := locker.Lock(t.Context(), "ns")
		require.ErrorIs(t, err, lockErr)

		unlock, err := local.Lock(t.Context(), "ns")
		require.NoError(t, err)
		unlock()
	})
}

func TestRepositoryCreateLockName(t *testing.T) {
	require.Equal(t, repositoryCreateLockPrefix+"default", repositoryCreateLockName("default"))

	long := strings.Repeat("n", serverLockActionMaxLen)
	name := repositoryCreateLockName(long)
	require.LessOrEqual(t, len(name), serverLockActionMaxLen)
	require.NotEqual(t, name, repositoryCreateLockName(long+"x"))
}
