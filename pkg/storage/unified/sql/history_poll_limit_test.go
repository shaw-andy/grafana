package sql

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/grafana/grafana-app-sdk/logging"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/unified/resource"
	"github.com/grafana/grafana/pkg/storage/unified/resourcepb"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/dbimpl"
	"github.com/grafana/grafana/pkg/storage/unified/sql/db/migrations"
	"github.com/grafana/grafana/pkg/storage/unified/sql/sqltemplate"
	"github.com/grafana/grafana/pkg/util/xorm"
)

// maxHistoryPollPageRows is the most history rows, including each object's
// full body, that one watch poll may copy into memory. It is the watch stream
// buffer, so one poll cannot allocate more event bodies than that buffer holds.
const maxHistoryPollPageRows = defaultWatchBufferSize

// maxHistoryPollPageBytes is the most object-body bytes one watch poll may
// copy into one slice. It matches the API request body limit, so a single
// legal object still fits and a burst of them cannot be loaded together.
const maxHistoryPollPageBytes = 16 << 20

// fixedDBProvider returns an already-migrated database.
type fixedDBProvider struct {
	db db.DB
}

func (p fixedDBProvider) Init(context.Context) (db.DB, error) {
	return p.db, nil
}

// openPollingBackend builds the SQL backend the product uses when high
// availability is on (MySQL or Postgres). SQLite is only the test database;
// IsHA selects the same polling notifier and history poll query.
func openPollingBackend(t *testing.T) (*backend, *pollingNotifier) {
	t.Helper()

	ctx := context.Background()
	cfg := setting.NewCfg()
	path := filepath.Join(t.TempDir(), "resource.db")
	engine, err := xorm.NewEngine("sqlite3", path)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, engine.Close())
	})

	require.NoError(t, migrations.MigrateResourceStore(ctx, engine, cfg))
	engine.SetMaxOpenConns(1)
	engine.SetMaxIdleConns(1)

	sqlDB := dbimpl.NewDB(engine.DB().DB, "sqlite3")
	raw, err := NewBackend(BackendOptions{
		DBProvider:      fixedDBProvider{db: sqlDB},
		IsHA:            true,
		PollingInterval: time.Hour,
		Reg:             prometheus.NewPedanticRegistry(),
		DisablePruner:   true,
	})
	require.NoError(t, err)
	b := raw.(*backend)
	t.Cleanup(func() {
		require.NoError(t, b.Stop(context.Background()))
	})

	notifier, ok := b.notifier.(*pollingNotifier)
	require.True(t, ok, "HA storage must poll resource_history")
	return b, notifier
}

func historyObject(namespace, name string, body []byte) (resource.WriteEvent, error) {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Object",
		"metadata": map[string]any{
			"name":       name,
			"namespace":  namespace,
			"generation": int64(1),
		},
	}}
	meta, err := utils.MetaAccessor(obj)
	if err != nil {
		return resource.WriteEvent{}, err
	}
	return resource.WriteEvent{
		Key: &resourcepb.ResourceKey{
			Namespace: namespace,
			Group:     "",
			Resource:  "",
			Name:      name,
		},
		Object: meta,
		Value:  body,
		GUID:   "",
	}, nil
}

func bodyFor(namespace, name string, size int) []byte {
	prefix := fmt.Sprintf("%s/%s/", namespace, name)
	if size < len(prefix) {
		size = len(prefix)
	}
	out := make([]byte, size)
	copy(out, prefix)
	for i := len(prefix); i < len(out); i++ {
		out[i] = byte('a' + (i % 26))
	}
	return out
}

func requireSameBody(t *testing.T, want, got []byte) {
	t.Helper()
	require.Equal(t, len(want), len(got), "history poll dropped or truncated the stored object body")
	n := 32
	if len(want) < n {
		n = len(want)
	}
	require.Equal(t, want[:n], got[:n])
	require.Equal(t, want[len(want)-n:], got[len(got)-n:])
}

type writtenRow struct {
	rv   int64
	body []byte
}

func writeAdded(t *testing.T, b *backend, group, resourceName, namespace, name string, body []byte) int64 {
	t.Helper()
	event, err := historyObject(namespace, name, body)
	require.NoError(t, err)
	event.Type = resourcepb.WatchEvent_ADDED
	event.Key.Group = group
	event.Key.Resource = resourceName
	event.GUID = fmt.Sprintf("add-%s-%s-%s", group, namespace, name)
	rv, err := b.WriteEvent(context.Background(), event)
	require.NoError(t, err)
	require.Positive(t, rv)
	return rv
}

func writeModified(t *testing.T, b *backend, group, resourceName, namespace, name string, previous int64, body []byte) int64 {
	t.Helper()
	event, err := historyObject(namespace, name, body)
	require.NoError(t, err)
	event.Type = resourcepb.WatchEvent_MODIFIED
	event.Key.Group = group
	event.Key.Resource = resourceName
	event.PreviousRV = previous
	event.GUID = fmt.Sprintf("mod-%s-%s-%s-%d", group, namespace, name, previous)
	rv, err := b.WriteEvent(context.Background(), event)
	require.NoError(t, err)
	require.Greater(t, rv, previous)
	return rv
}

func writeDeleted(t *testing.T, b *backend, group, resourceName, namespace, name string, previous int64, body []byte) int64 {
	t.Helper()
	event, err := historyObject(namespace, name, body)
	require.NoError(t, err)
	event.Type = resourcepb.WatchEvent_DELETED
	event.Key.Group = group
	event.Key.Resource = resourceName
	event.PreviousRV = previous
	event.GUID = fmt.Sprintf("del-%s-%s-%s-%d", group, namespace, name, previous)
	rv, err := b.WriteEvent(context.Background(), event)
	require.NoError(t, err)
	require.Greater(t, rv, previous)
	return rv
}

// readHistoryPollPages walks the notifier's real history poll the way the
// watch loop does: each call is one poll, and the next call starts at the
// resource version of the last row that call actually returned.
func readHistoryPollPages(t *testing.T, poll func(context.Context, string, string, int64) ([]*historyPollResponse, error), group, resourceName string, want []writtenRow) {
	t.Helper()

	ctx := context.Background()
	bodies := make(map[int64][]byte, len(want))
	wantRVs := make([]int64, len(want))
	for i, row := range want {
		bodies[row.rv] = row.body
		wantRVs[i] = row.rv
	}

	var got []int64
	since := int64(0)
	for page := 0; page < len(want)+2; page++ {
		recs, err := poll(ctx, group, resourceName, since)
		require.NoError(t, err)

		bodyBytes := 0
		for _, rec := range recs {
			require.Equal(t, group, rec.Key.Group)
			require.Equal(t, resourceName, rec.Key.Resource)
			require.NotEmpty(t, rec.Key.Namespace)
			require.NotEmpty(t, rec.Key.Name)
			stored, ok := bodies[rec.ResourceVersion]
			require.Truef(t, ok, "poll returned resource version %d that was not written", rec.ResourceVersion)
			requireSameBody(t, stored, rec.Value)
			bodyBytes += len(rec.Value)
		}
		require.LessOrEqualf(t, len(recs), maxHistoryPollPageRows,
			"one history poll loaded %d rows (%d body bytes) for %s/%s; page the poll and keep each page's bodies in a bounded slice",
			len(recs), bodyBytes, group, resourceName)
		require.LessOrEqualf(t, bodyBytes, maxHistoryPollPageBytes,
			"one history poll copied %d body bytes for %s/%s into one slice", bodyBytes, group, resourceName)

		if len(recs) == 0 {
			require.Equal(t, wantRVs, got, "paging skipped or duplicated history rows")
			return
		}

		require.Greater(t, recs[0].ResourceVersion, since)
		for i := 1; i < len(recs); i++ {
			require.Greater(t, recs[i].ResourceVersion, recs[i-1].ResourceVersion)
		}
		for _, rec := range recs {
			got = append(got, rec.ResourceVersion)
		}
		next := recs[len(recs)-1].ResourceVersion
		require.Greater(t, next, since, "cursor must advance only past rows this poll read")
		since = next
	}
	t.Fatalf("history poll did not reach the end of %s/%s; last cursor %d, rows read %d", group, resourceName, since, len(got))
}

func TestHistoryPollPagesBodiesFromCreates(t *testing.T) {
	b, notifier := openPollingBackend(t)

	// Each of these resources is written through the same history insert and
	// read back by the same poll. Playlists are covered by the update/delete test.
	for _, spec := range []struct {
		group    string
		resource string
	}{
		{group: "dashboard.grafana.app", resource: "dashboards"},
		{group: "folder.grafana.app", resource: "folders"},
		{group: "shorturl.grafana.app", resource: "shorturls"},
		{group: "preferences.grafana.app", resource: "preferences"},
	} {
		t.Run(spec.resource, func(t *testing.T) {
			count := maxHistoryPollPageRows + 1
			rows := make([]writtenRow, 0, count)
			for i := 0; i < count; i++ {
				ns := "org-1"
				if i%2 == 1 {
					ns = "org-2"
				}
				name := fmt.Sprintf("obj-%03d", i)
				body := bodyFor(ns, name, 1024)
				rv := writeAdded(t, b, spec.group, spec.resource, ns, name, body)
				rows = append(rows, writtenRow{rv: rv, body: body})
			}

			readHistoryPollPages(t, notifier.historyPoll, spec.group, spec.resource, rows)

			stream := make(chan *resource.WrittenEvent, count+5)
			next, err := notifier.poll(context.Background(), spec.group, spec.resource, 0, stream)
			require.NoError(t, err)
			require.LessOrEqual(t, len(stream), maxHistoryPollPageRows)
			require.Less(t, next, rows[len(rows)-1].rv, "poll cursor jumped to the newest row without reading the rows in between")
			select {
			case event := <-stream:
				require.Equal(t, rows[0].rv, event.ResourceVersion)
				requireSameBody(t, rows[0].body, event.Value)
			case <-time.After(5 * time.Second):
				t.Fatal("poll produced no event")
			}
		})
	}
}

func TestHistoryPollPagesBodiesFromUpdatesAndDeletes(t *testing.T) {
	b, notifier := openPollingBackend(t)

	const (
		group    = "playlist.grafana.app"
		resource = "playlists"
		ns       = "org-1"
		name     = "playlist-a"
	)

	body := bodyFor(ns, name, 512)
	rv := writeAdded(t, b, group, resource, ns, name, body)
	rows := []writtenRow{{rv: rv, body: body}}

	updates := maxHistoryPollPageRows
	for i := 0; i < updates; i++ {
		body = bodyFor(ns, fmt.Sprintf("%s-%03d", name, i), 512)
		rv = writeModified(t, b, group, resource, ns, name, rv, body)
		rows = append(rows, writtenRow{rv: rv, body: body})
	}

	deleted := bodyFor(ns, name+"-deleted", 256)
	rv = writeDeleted(t, b, group, resource, ns, name, rv, deleted)
	rows = append(rows, writtenRow{rv: rv, body: deleted})

	readHistoryPollPages(t, notifier.historyPoll, group, resource, rows)
}

func TestHistoryPollPagesLargeBodies(t *testing.T) {
	b, notifier := openPollingBackend(t)

	const (
		group    = "dashboard.grafana.app"
		resource = "dashboards"
	)
	// Nine bodies of just over 2MiB are together larger than one page, while
	// each body is well under the API limit. A poll that returns every row
	// copies more than maxHistoryPollPageBytes into one slice.
	bodySize := (maxHistoryPollPageBytes / 8) + 1
	count := 9
	rows := make([]writtenRow, 0, count)
	for i := 0; i < count; i++ {
		ns := "org-1"
		if i%2 == 1 {
			ns = "org-2"
		}
		name := fmt.Sprintf("wide-%02d", i)
		body := bodyFor(ns, name, bodySize)
		rv := writeAdded(t, b, group, resource, ns, name, body)
		rows = append(rows, writtenRow{rv: rv, body: body})
	}

	readHistoryPollPages(t, notifier.historyPoll, group, resource, rows)
}

func TestPollingNotifierKeepsCursorWhenHistoryPollFails(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	const (
		group        = "dashboard.grafana.app"
		resourceName = "dashboards"
		initialRV    = int64(10)
		latestRV     = int64(40)
	)

	var mu sync.Mutex
	var sincs []int64
	listCalls := 0
	notifier, err := newPollingNotifier(&pollingNotifierConfig{
		dialect:         sqltemplate.SQLite,
		pollingInterval: 10 * time.Millisecond,
		watchBufferSize: 8,
		log:             &logging.NoOpLogger{},
		bulkLock:        &bulkLock{},
		listLatestRVs: func(context.Context) (groupResourceRV, error) {
			mu.Lock()
			defer mu.Unlock()
			listCalls++
			rv := initialRV
			if listCalls > 1 {
				rv = latestRV
			}
			return groupResourceRV{group: {resourceName: rv}}, nil
		},
		historyPoll: func(_ context.Context, grp string, res string, since int64) ([]*historyPollResponse, error) {
			mu.Lock()
			n := len(sincs)
			sincs = append(sincs, since)
			mu.Unlock()
			require.Equal(t, group, grp)
			require.Equal(t, resourceName, res)
			if n == 0 {
				return nil, errors.New("query failed")
			}
			prev := since
			return []*historyPollResponse{{
				Key: resourcepb.ResourceKey{
					Namespace: "org-1",
					Group:     grp,
					Resource:  res,
					Name:      "dash",
				},
				ResourceVersion: since + 1,
				Value:           []byte("x"),
				Action:          int(resourcepb.WatchEvent_ADDED),
				PreviousRV:      &prev,
			}}, nil
		},
		done: done,
	})
	require.NoError(t, err)

	events, err := notifier.notify(ctx)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sincs) >= 2
	}, 2*time.Second, 5*time.Millisecond)

	mu.Lock()
	first, second := sincs[0], sincs[1]
	mu.Unlock()
	require.Equal(t, initialRV, first)
	require.Equal(t, initialRV, second, "a failed poll must be retried from the same resource version, not the newest row")
	require.NotEqual(t, latestRV, second)

	select {
	case event := <-events:
		require.Equal(t, initialRV+1, event.ResourceVersion)
		require.Equal(t, []byte("x"), event.Value)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the event after the failed poll")
	}

	failed, err := newPollingNotifier(&pollingNotifierConfig{
		dialect:         sqltemplate.SQLite,
		pollingInterval: time.Hour,
		watchBufferSize: 1,
		log:             &logging.NoOpLogger{},
		bulkLock:        &bulkLock{},
		listLatestRVs: func(context.Context) (groupResourceRV, error) {
			return groupResourceRV{group: {resourceName: latestRV}}, nil
		},
		historyPoll: func(context.Context, string, string, int64) ([]*historyPollResponse, error) {
			return nil, errors.New("query failed")
		},
		done: make(chan struct{}),
	})
	require.NoError(t, err)
	next, err := failed.poll(context.Background(), group, resourceName, initialRV, make(chan *resource.WrittenEvent, 1))
	require.Error(t, err)
	require.Equal(t, int64(0), next, "a failed poll must not report a cursor past rows that were read")
}
