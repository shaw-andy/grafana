package service

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/datasources"
)

type countingRetriever struct {
	mu    sync.Mutex
	calls int
	block chan struct{}
	known map[string]*datasources.DataSource
}

func (r *countingRetriever) GetDataSource(_ context.Context, q *datasources.GetDataSourceQuery) (*datasources.DataSource, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	if r.block != nil {
		<-r.block
	}
	if ds, ok := r.known[fmt.Sprintf("%d/%s", q.OrgID, q.UID)]; ok && q.UID != "" {
		return ds, nil
	}
	return nil, datasources.ErrDataSourceNotFound
}

func (r *countingRetriever) GetDataSourceInNamespace(context.Context, string, string, string) (*datasources.DataSource, error) {
	return nil, datasources.ErrDataSourceNotFound
}

func (r *countingRetriever) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func newTestLegacyLookup(r DataSourceRetriever, now func() time.Time, maxLen int) *cachingLegacyDataSourceLookup {
	return &cachingLegacyDataSourceLookup{
		retriever: r,
		cache:     make(map[string]cachedValue),
		maxLen:    maxLen,
		now:       now,
		log:       log.NewNopLogger(),
	}
}

func orgCtx(orgID int64) context.Context {
	return identity.WithRequester(context.Background(), &identity.StaticRequester{OrgID: orgID})
}

func TestLegacyDataSourceLookup(t *testing.T) {
	t.Run("lookups for different keys do not wait on each other", func(t *testing.T) {
		r := &countingRetriever{block: make(chan struct{})}
		l := newTestLegacyLookup(r, time.Now, 100)

		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "", int64(i+1))
			}()
		}
		require.Eventually(t, func() bool { return r.count() == 2 }, 2*time.Second, 5*time.Millisecond)
		close(r.block)
		wg.Wait()
	})

	t.Run("concurrent lookups for the same key share one read", func(t *testing.T) {
		r := &countingRetriever{block: make(chan struct{})}
		l := newTestLegacyLookup(r, time.Now, 100)

		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "", 7)
			}()
		}
		require.Eventually(t, func() bool { return r.count() == 1 }, 2*time.Second, 5*time.Millisecond)
		time.Sleep(50 * time.Millisecond)
		close(r.block)
		wg.Wait()
		require.Equal(t, 1, r.count())
	})

	t.Run("hits and misses are cached until they expire", func(t *testing.T) {
		now := time.Unix(0, 0)
		r := &countingRetriever{known: map[string]*datasources.DataSource{
			"1/prom": {UID: "prom", Type: "prometheus"},
		}}
		l := newTestLegacyLookup(r, func() time.Time { return now }, 100)

		ref, err := l.GetDataSourceFromDeprecatedFields(orgCtx(1), "prom", 0)
		require.NoError(t, err)
		require.Equal(t, "prometheus", ref.Type)
		_, err = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "missing", 0)
		require.ErrorIs(t, err, datasources.ErrDataSourceNotFound)
		calls := r.count()

		_, _ = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "prom", 0)
		_, err = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "missing", 0)
		require.ErrorIs(t, err, datasources.ErrDataSourceNotFound)
		require.Equal(t, calls, r.count())

		_, err = l.GetDataSourceFromDeprecatedFields(orgCtx(2), "prom", 0)
		require.ErrorIs(t, err, datasources.ErrDataSourceNotFound)
		require.Greater(t, r.count(), calls)

		calls = r.count()
		now = now.Add(legacyLookupMissTTL)
		_, _ = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "missing", 0)
		require.Greater(t, r.count(), calls)

		calls = r.count()
		now = now.Add(legacyLookupHitTTL)
		_, _ = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "prom", 0)
		require.Greater(t, r.count(), calls)
	})

	t.Run("cache size is bounded", func(t *testing.T) {
		r := &countingRetriever{}
		l := newTestLegacyLookup(r, time.Now, 5)
		for i := 0; i < 50; i++ {
			_, _ = l.GetDataSourceFromDeprecatedFields(orgCtx(1), "", int64(i+1))
		}
		require.LessOrEqual(t, len(l.cache), 5)
	})
}
