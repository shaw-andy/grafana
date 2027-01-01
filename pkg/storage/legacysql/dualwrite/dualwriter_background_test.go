package dualwrite

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/registry/rest"

	grafanarest "github.com/grafana/grafana/pkg/apiserver/rest"
	"github.com/grafana/grafana/pkg/setting"
	unifiedmigrations "github.com/grafana/grafana/pkg/storage/unified/migrations/contract"
)

var playlistsGR = schema.GroupResource{Group: "playlist.grafana.app", Resource: "playlists"}

func TestDualWriter_DeleteIsNotOvertakenByInFlightUnifiedCreate(t *testing.T) {
	for _, mode := range []grafanarest.DualWriterMode{grafanarest.Mode1, grafanarest.Mode2, grafanarest.Mode3} {
		for _, collection := range []bool{false, true} {
			t.Run(fmt.Sprintf("mode %d, collection %t", mode, collection), func(t *testing.T) {
				legacy, unified := newMemStore(), newMemStore()
				unified.holdWrites()

				cfg := NewFakeConfig()
				cfg.UnifiedStorage[playlistsGR.String()] = setting.UnifiedStorageConfig{DualWriterMode: mode}
				dw, err := ProvideServiceForTests(cfg).NewStorage(playlistsGR, legacy, unified)
				require.NoError(t, err)

				_, err = dw.Create(context.Background(), newPlaylist("pl"), noopValidate, &metav1.CreateOptions{})
				require.NoError(t, err)
				unified.waitWriteStarted(t)

				if collection {
					_, err = dw.(rest.CollectionDeleter).DeleteCollection(context.Background(), nil, &metav1.DeleteOptions{}, &metainternalversion.ListOptions{})
				} else {
					_, _, err = dw.Delete(context.Background(), "pl", nil, &metav1.DeleteOptions{})
				}
				require.NoError(t, err)

				unified.releaseWrites()
				unified.waitIdle(t)
				require.False(t, unified.contains("pl"))

				cfg.UnifiedStorage[playlistsGR.String()] = setting.UnifiedStorageConfig{DualWriterMode: grafanarest.Mode5}
				_, err = dw.Get(context.Background(), "pl", &metav1.GetOptions{})
				require.True(t, apierrors.IsNotFound(err), "expected not found after cutover, got %v", err)
			})
		}
	}
}

func TestDualWriter_UnifiedCreateIsRemovedWhenDeletedByAnotherInstance(t *testing.T) {
	legacy, unified := newMemStore(), newMemStore()
	unified.holdWrites()
	first := newDualWriteStorage(t, legacy, unified)
	second := newDualWriteStorage(t, legacy, unified)

	_, err := first.Create(context.Background(), newPlaylist("pl"), noopValidate, &metav1.CreateOptions{})
	require.NoError(t, err)
	unified.waitWriteStarted(t)

	_, _, err = second.Delete(context.Background(), "pl", nil, &metav1.DeleteOptions{})
	require.NoError(t, err)

	unified.releaseWrites()
	unified.waitIdle(t)
	require.False(t, unified.contains("pl"))
}

func TestDualWriter_UnifiedForceCreateUpdateIsRemovedWhenDeletedByAnotherInstance(t *testing.T) {
	legacy, unified := newMemStore(), newMemStore()
	legacy.put(newPlaylist("pl"))
	unified.holdWrites()
	first := newDualWriteStorage(t, legacy, unified)
	second := newDualWriteStorage(t, legacy, unified)

	_, _, err := first.Update(context.Background(), "pl", rest.DefaultUpdatedObjectInfo(newPlaylist("pl")), noopValidate, nil, false, &metav1.UpdateOptions{})
	require.NoError(t, err)
	unified.waitWriteStarted(t)

	_, _, err = second.Delete(context.Background(), "pl", nil, &metav1.DeleteOptions{})
	require.NoError(t, err)

	unified.releaseWrites()
	unified.waitIdle(t)
	require.False(t, unified.contains("pl"))
}

func TestDualWriter_UnifiedModeDeleteWaitsForInFlightUnifiedCreate(t *testing.T) {
	legacy, unified := newMemStore(), newMemStore()
	unified.holdWrites()
	reader := &mutableStatusReader{mode: unifiedmigrations.StorageModeDualWrite}
	svc, err := ProvideService(NewFakeConfig(), NewFakeMigrator(), reader, prometheus.NewRegistry())
	require.NoError(t, err)
	dw, err := svc.NewStorage(playlistsGR, legacy, unified)
	require.NoError(t, err)

	_, err = dw.Create(context.Background(), newPlaylist("pl"), noopValidate, &metav1.CreateOptions{})
	require.NoError(t, err)
	unified.waitWriteStarted(t)

	reader.setMode(unifiedmigrations.StorageModeUnified)
	go func() {
		time.Sleep(50 * time.Millisecond)
		unified.releaseWrites()
	}()
	_, _, err = dw.Delete(context.Background(), "pl", nil, &metav1.DeleteOptions{})
	require.NoError(t, err)

	unified.waitIdle(t)
	require.False(t, unified.contains("pl"))
}

func TestUnifiedWriteQueue(t *testing.T) {
	var q unifiedWriteQueue

	waitFirst, doneFirst := q.reserveObject("ns/a")
	waitFirst()
	waitSecond, doneSecond := q.reserveObject("ns/a")
	waitOther, doneOther := q.reserveObject("ns/b")
	waitOther()

	require.False(t, finishesWithin(waitSecond, 20*time.Millisecond), "second write to the same object must wait for the first")
	waitCollection, doneCollection := q.reserveCollection()
	waitAfterCollection, doneAfterCollection := q.reserveObject("ns/c")

	doneFirst()
	require.True(t, finishesWithin(waitSecond, time.Second))
	doneSecond()
	require.False(t, finishesWithin(waitCollection, 20*time.Millisecond), "collection write must wait for every earlier write")
	doneOther()
	require.True(t, finishesWithin(waitCollection, time.Second))
	require.False(t, finishesWithin(waitAfterCollection, 20*time.Millisecond), "later writes must wait for the collection write")
	doneCollection()
	require.True(t, finishesWithin(waitAfterCollection, time.Second))
	doneAfterCollection()
	require.Empty(t, q.pending)
	require.Nil(t, q.barrier)
}

func finishesWithin(wait func(), d time.Duration) bool {
	ch := make(chan struct{})
	go func() {
		wait()
		close(ch)
	}()
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

func noopValidate(context.Context, runtime.Object) error { return nil }

func newDualWriteStorage(t *testing.T, legacy, unified grafanarest.Storage) grafanarest.Storage {
	t.Helper()
	dw, err := newStorage(playlistsGR, grafanarest.Mode1, legacy, unified)
	require.NoError(t, err)
	return dw
}

func newPlaylist(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "playlist.grafana.app/v0alpha1",
		"kind":       "Playlist",
		"metadata":   map[string]any{"name": name, "namespace": "default"},
		"spec":       map[string]any{"title": name},
	}}
}

// memStore is an in-memory grafanarest.Storage. Writes can be held so that a
// background unified write is still in flight while other requests run.
type memStore struct {
	grafanarest.Storage

	mu       sync.Mutex
	objects  map[string]runtime.Object
	inflight int

	hold         chan struct{}
	writeStarted chan struct{}
	startedOnce  sync.Once
}

func newMemStore() *memStore {
	return &memStore{objects: map[string]runtime.Object{}, writeStarted: make(chan struct{})}
}

func (s *memStore) holdWrites() { s.hold = make(chan struct{}) }

func (s *memStore) releaseWrites() { close(s.hold) }

func (s *memStore) waitWriteStarted(t *testing.T) {
	t.Helper()
	select {
	case <-s.writeStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("write did not start")
	}
}

// waitIdle waits until no call has been running for a while, so that follow-up
// background writes queued behind a released one have also finished.
func (s *memStore) waitIdle(t *testing.T) {
	t.Helper()
	var idleSince time.Time
	require.Eventually(t, func() bool {
		s.mu.Lock()
		busy := s.inflight > 0
		s.mu.Unlock()
		if busy {
			idleSince = time.Time{}
			return false
		}
		if idleSince.IsZero() {
			idleSince = time.Now()
		}
		return time.Since(idleSince) >= 100*time.Millisecond
	}, 5*time.Second, 5*time.Millisecond)
}

func (s *memStore) track() func() {
	s.mu.Lock()
	s.inflight++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.inflight--
		s.mu.Unlock()
	}
}

func (s *memStore) waitForRelease(ctx context.Context) error {
	if s.hold == nil {
		return nil
	}
	s.startedOnce.Do(func() { close(s.writeStarted) })
	select {
	case <-s.hold:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *memStore) put(obj *unstructured.Unstructured) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[obj.GetName()] = obj
}

func (s *memStore) contains(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.objects[name]
	return ok
}

func (s *memStore) New() runtime.Object { return &unstructured.Unstructured{} }

func (s *memStore) NewList() runtime.Object { return &unstructured.UnstructuredList{} }

func (s *memStore) Destroy() {}

func (s *memStore) Get(_ context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	defer s.track()()
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[name]
	if !ok {
		return nil, apierrors.NewNotFound(playlistsGR, name)
	}
	return obj, nil
}

func (s *memStore) Create(ctx context.Context, obj runtime.Object, _ rest.ValidateObjectFunc, _ *metav1.CreateOptions) (runtime.Object, error) {
	defer s.track()()
	if err := s.waitForRelease(ctx); err != nil {
		return nil, err
	}
	u := obj.DeepCopyObject().(*unstructured.Unstructured)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.objects[u.GetName()]; ok {
		return nil, apierrors.NewAlreadyExists(playlistsGR, u.GetName())
	}
	s.objects[u.GetName()] = u
	return u, nil
}

// Update creates the object when it is missing, like unified storage does for
// the force-create updates issued by the dual writer.
func (s *memStore) Update(ctx context.Context, name string, objInfo rest.UpdatedObjectInfo, _ rest.ValidateObjectFunc, _ rest.ValidateObjectUpdateFunc, _ bool, _ *metav1.UpdateOptions) (runtime.Object, bool, error) {
	defer s.track()()
	if err := s.waitForRelease(ctx); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.objects[name]
	if !exists {
		old = &unstructured.Unstructured{}
	}
	updated, err := objInfo.UpdatedObject(ctx, old)
	if err != nil {
		return nil, false, err
	}
	s.objects[name] = updated
	return updated, !exists, nil
}

func (s *memStore) Delete(_ context.Context, name string, _ rest.ValidateObjectFunc, _ *metav1.DeleteOptions) (runtime.Object, bool, error) {
	defer s.track()()
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[name]
	if !ok {
		return nil, false, apierrors.NewNotFound(playlistsGR, name)
	}
	delete(s.objects, name)
	return obj, false, nil
}

func (s *memStore) DeleteCollection(_ context.Context, _ rest.ValidateObjectFunc, _ *metav1.DeleteOptions, _ *metainternalversion.ListOptions) (runtime.Object, error) {
	defer s.track()()
	s.mu.Lock()
	defer s.mu.Unlock()
	list := &unstructured.UnstructuredList{}
	for name, obj := range s.objects {
		list.Items = append(list.Items, *obj.(*unstructured.Unstructured))
		delete(s.objects, name)
	}
	return list, nil
}
