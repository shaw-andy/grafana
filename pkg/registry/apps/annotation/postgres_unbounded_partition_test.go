package annotation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	authtypes "github.com/grafana/authlib/types"
	"github.com/grafana/grafana-app-sdk/app"
	"github.com/grafana/grafana-app-sdk/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8srequest "k8s.io/apiserver/pkg/endpoints/request"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/apimachinery/utils"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/setting"
)

// pastBoundWithRetentionDisabled is the oldest annotation time the create
// path may accept when retention cleanup is disabled. It is the same fixed
// window already applied to future times, so a caller cannot select an
// arbitrary historical ISO week.
func pastBoundWithRetentionDisabled(now time.Time) time.Time {
	return now.Add(-maxFutureWindow)
}

// TestIntegrationHistoricalWeeksDoNotCreatePartitions is the spec for the
// unbounded weekly-partition create path. It fails while a caller-supplied
// timestamp outside that window still reaches CREATE TABLE.
func TestIntegrationHistoricalWeeksDoNotCreatePartitions(t *testing.T) {
	loaded := newConfigFromSettings(&setting.Cfg{Raw: ini.Empty()})
	require.Zero(t, loaded.RetentionTTL, "shipped retention must stay disabled for this spec")

	store := newTestPostgresStore(t)
	ctx := editorContext(t, "org-1")
	adapter := newPostgresCreateAdapter(store, allowOrganizationCreate(), loaded.RetentionTTL)

	before := partitionNameSet(ctx, t, store)
	require.Empty(t, before, "migrations must not pre-create weekly partitions")

	// Distinct historical weeks, including the oldest positive timestamp the
	// time check currently treats as valid. None of these weeks overlap the
	// fixed window around now, so a later in-window insert must not create them.
	historical := []time.Time{
		time.UnixMilli(1).UTC(),
		time.Date(1980, 6, 15, 12, 0, 0, 0, time.UTC),
		time.Date(1999, 12, 15, 12, 0, 0, 0, time.UTC),
		time.Date(2010, 3, 1, 12, 0, 0, 0, time.UTC),
	}
	historicalWeeks := map[string]struct{}{}
	for i, ts := range historical {
		name := getPartitionName(ts.UnixMilli())
		_, dup := historicalWeeks[name]
		require.False(t, dup, "fixture weeks must be distinct, got duplicate %s", name)
		historicalWeeks[name] = struct{}{}

		t.Run(fmt.Sprintf("create rejects %s", name), func(t *testing.T) {
			err := createAt(t, adapter, ctx, fmt.Sprintf("hist-%d", i), ts)
			require.Error(t, err)
			assert.True(t, apierrors.IsBadRequest(err), "got %v", err)
			assert.NotContains(t, partitionNameSet(ctx, t, store), name, "rejected create must not leave a partition")
			_, getErr := store.Get(ctx, "org-1", fmt.Sprintf("hist-%d", i))
			assert.ErrorIs(t, getErr, ErrNotFound)
		})
	}

	now := time.Now().UTC()
	justOutside := pastBoundWithRetentionDisabled(now).Add(-time.Second)
	outsideName := getPartitionName(justOutside.UnixMilli())
	require.NotContains(t, historicalWeeks, outsideName)

	t.Run("create rejects a time just outside the fixed past window", func(t *testing.T) {
		beforeOutside := partitionNameSet(ctx, t, store)
		err := createAt(t, adapter, ctx, "just-outside", justOutside)
		require.Error(t, err)
		assert.True(t, apierrors.IsBadRequest(err), "got %v", err)
		assert.Equal(t, beforeOutside, partitionNameSet(ctx, t, store), "rejection must not create or drop a partition")
	})

	t.Run("create still accepts a time inside the fixed window", func(t *testing.T) {
		justInside := pastBoundWithRetentionDisabled(now).Add(time.Hour)
		err := createAt(t, adapter, ctx, "just-inside", justInside)
		require.NoError(t, err)

		err = createAt(t, adapter, ctx, "current", now)
		require.NoError(t, err)

		got := partitionNameSet(ctx, t, store)
		assert.Contains(t, got, getPartitionName(justInside.UnixMilli()))
		assert.Contains(t, got, getPartitionName(now.UnixMilli()))
		for name := range historicalWeeks {
			assert.NotContains(t, got, name)
		}
		// The only partitions a caller may cause are the ISO weeks that
		// intersect the fixed past window and the existing future window.
		for name := range got {
			assert.True(t, partitionWithinFixedWindow(t, name, now), "unexpected partition %s", name)
		}
	})

	t.Run("unauthorized create does not create a partition", func(t *testing.T) {
		deny := &fakeAccessClient{fn: func(authtypes.BatchCheckItem) bool { return false }}
		denied := newPostgresCreateAdapter(store, deny, loaded.RetentionTTL)
		beforeDeny := partitionNameSet(ctx, t, store)
		err := createAt(t, denied, ctx, "denied-current", now)
		require.Error(t, err)
		assert.True(t, apierrors.IsForbidden(err), "got %v", err)
		assert.Equal(t, beforeDeny, partitionNameSet(ctx, t, store))
	})
}

// TestIntegrationGraphiteHistoricalWhenDoesNotCreatePartition covers the
// Graphite create route, which turns a caller-supplied unix second into the
// annotation time and then uses the same create path.
func TestIntegrationGraphiteHistoricalWhenDoesNotCreatePartition(t *testing.T) {
	loaded := newConfigFromSettings(&setting.Cfg{Raw: ini.Empty()})
	require.Zero(t, loaded.RetentionTTL)

	store := newTestPostgresStore(t)
	ns := "org-1"
	ctx := editorContext(t, ns)
	adapter := newPostgresCreateAdapter(store, allowOrganizationCreate(), loaded.RetentionTTL)
	handler := newGraphiteHandler(adapter, testTracer, ProvideMetrics(nil), log.NewNopLogger())

	historical := time.Date(1985, 4, 2, 8, 0, 0, 0, time.UTC)
	week := getPartitionName(historical.UnixMilli())
	body := fmt.Sprintf(`{"what":"deploy","when":%d,"tags":["release"]}`, historical.Unix())

	writer := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	err := handler(ctx, writer, graphiteRequest(ns, body))
	require.Error(t, err)
	assert.True(t, apierrors.IsBadRequest(err), "got %v", err)
	assert.NotContains(t, partitionNameSet(ctx, t, store), week, "graphite when must not create a historical partition")

	// A when inside the fixed window still creates an annotation, so the
	// rejection above is the time bound and not a broken graphite route.
	now := time.Now().UTC().Add(-time.Minute)
	okBody := fmt.Sprintf(`{"what":"deploy","when":%d,"tags":["release"]}`, now.Unix())
	okWriter := &mockResponseWriter{header: make(http.Header), body: &bytes.Buffer{}}
	require.NoError(t, handler(ctx, okWriter, graphiteRequest(ns, okBody)))
	var created annotationV0.Annotation
	require.NoError(t, json.Unmarshal(okWriter.body.Bytes(), &created))
	// Graphite `when` is whole seconds, and the handler scales it to milliseconds.
	assert.Equal(t, now.Unix()*1000, created.Spec.Time)
	assert.Contains(t, partitionNameSet(ctx, t, store), getPartitionName(now.UnixMilli()))
	assert.NotContains(t, partitionNameSet(ctx, t, store), week)
}

// TestIntegrationRetentionWindowStillBoundsPartitions checks the path where
// retention is enabled. A time inside the configured retention may be stored.
// A time older than retention must be rejected without creating its week, which
// is the same side effect the disabled-retention case must not have.
func TestIntegrationRetentionWindowStillBoundsPartitions(t *testing.T) {
	const retention = 90 * 24 * time.Hour
	store := newTestPostgresStore(t)
	ctx := editorContext(t, "org-1")
	adapter := newPostgresCreateAdapter(store, allowOrganizationCreate(), retention)

	now := time.Now().UTC()
	inside := now.Add(-30 * 24 * time.Hour)
	outside := now.Add(-retention - time.Second)

	err := createAt(t, adapter, ctx, "within-retention", inside)
	require.NoError(t, err)
	assert.Contains(t, partitionNameSet(ctx, t, store), getPartitionName(inside.UnixMilli()))

	before := partitionNameSet(ctx, t, store)
	err = createAt(t, adapter, ctx, "past-retention", outside)
	require.Error(t, err)
	assert.True(t, apierrors.IsBadRequest(err), "got %v", err)
	assert.Equal(t, before, partitionNameSet(ctx, t, store), "retention rejection must not leave the old week's partition")
	assert.NotContains(t, partitionNameSet(ctx, t, store), getPartitionName(outside.UnixMilli()))
}

func newPostgresCreateAdapter(store *PostgreSQLStore, ac authtypes.AccessClient, retention time.Duration) *k8sRESTAdapter {
	instrumented := newInstrumentedStore(store, testTracer, ProvideMetrics(nil), log.NewNopLogger())
	adapter := newTestAdapter(instrumented, ac)
	adapter.retentionTTL = retention
	return adapter
}

func allowOrganizationCreate() *fakeAccessClient {
	return &fakeAccessClient{fn: func(item authtypes.BatchCheckItem) bool {
		return item.Verb == utils.VerbCreate &&
			item.Group == "annotation.grafana.app" &&
			item.Resource == "annotations" &&
			item.Name == "organization"
	}}
}

func editorContext(t *testing.T, namespace string) context.Context {
	t.Helper()
	user := &identity.StaticRequester{
		Type:      authtypes.TypeUser,
		UserID:    42,
		UserUID:   "editor-user",
		OrgID:     1,
		Login:     "editor",
		Namespace: namespace,
		OrgRole:   identity.RoleEditor,
	}
	return k8srequest.WithNamespace(identity.WithRequester(t.Context(), user), namespace)
}

func createAt(t *testing.T, adapter *k8sRESTAdapter, ctx context.Context, name string, ts time.Time) error {
	t.Helper()
	namespace := k8srequest.NamespaceValue(ctx)
	_, err := adapter.Create(ctx, &annotationV0.Annotation{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       annotationV0.AnnotationSpec{Text: name, Time: ts.UnixMilli()},
	}, nil, &metav1.CreateOptions{})
	return err
}

func graphiteRequest(namespace, body string) *app.CustomRouteRequest {
	return &app.CustomRouteRequest{
		ResourceIdentifier: resource.FullIdentifier{Namespace: namespace},
		Method:             http.MethodPost,
		Body:               io.NopCloser(strings.NewReader(body)),
	}
}

// partitionWithinFixedWindow reports whether an annotations_YYYYwWW partition
// intersects [now-maxFutureWindow, now+maxFutureWindow]. The check parses the
// partition name back through the same week bounds the store uses, so a fix
// that creates a week and then rejects the row still fails.
func partitionWithinFixedWindow(t *testing.T, name string, now time.Time) bool {
	t.Helper()
	var year, week int
	_, err := fmt.Sscanf(name, "annotations_%dw%02d", &year, &week)
	require.NoError(t, err, "partition name %q", name)

	// Walk each day of the fixed window and accept the partition when any of
	// those days names it. This stays correct across ISO year boundaries.
	start := pastBoundWithRetentionDisabled(now)
	end := now.Add(maxFutureWindow)
	for day := start; !day.After(end); day = day.Add(24 * time.Hour) {
		if getPartitionName(day.UnixMilli()) == name {
			return true
		}
	}
	return getPartitionName(end.UnixMilli()) == name
}
