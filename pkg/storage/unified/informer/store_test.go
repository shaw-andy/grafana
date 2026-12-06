package informer

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func storeNames(objs []runtime.Object) []string {
	out := make([]string, len(objs))
	for i, o := range objs {
		out[i] = o.(*metav1.PartialObjectMetadata).Name
	}
	return out
}

// objRV is obj tagged with a resource version, for exercising the RV-aware
// reconciliation Replace does against live write-throughs.
func objRV(name string, rv int64) *metav1.PartialObjectMetadata {
	o := obj(name)
	o.ResourceVersion = strconv.FormatInt(rv, 10)
	return o
}

// Replace swaps the whole set and reports the diff — objects that newly appeared
// (added), objects present before and now (updated), and objects that vanished
// (removed) — so the informer can emit adds, updates, and deletes for them.
func TestStore_ReplaceReportsDiff(t *testing.T) {
	s := NewStore()
	ctx := context.Background()

	added, updated, removed := s.Replace([]runtime.Object{obj("a"), obj("b")}, 0)
	assert.ElementsMatch(t, []string{"a", "b"}, storeNames(added), "first replace adds everything")
	assert.Empty(t, updated, "first replace updates nothing")
	assert.Empty(t, removed, "first replace removes nothing")
	assert.ElementsMatch(t, []string{"a", "b"}, storeNames(s.List(ctx)))

	// c is new, b vanished, a is retained.
	added, updated, removed = s.Replace([]runtime.Object{obj("a"), obj("c")}, 0)
	assert.Equal(t, []string{"c"}, storeNames(added), "c newly appeared and must be reported as added")
	assert.Equal(t, []string{"a"}, storeNames(updated), "a was present before and now must be reported as updated")
	assert.Equal(t, []string{"b"}, storeNames(removed), "b vanished and must be reported as removed")
	assert.ElementsMatch(t, []string{"a", "c"}, storeNames(s.List(ctx)))
}

// Update and Delete are the write-throughs that keep the store warm between
// re-lists; List reflects them immediately.
func TestStore_WriteThrough(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	s.Replace([]runtime.Object{obj("a")}, 0)

	s.Update(ctx, obj("b"))
	assert.ElementsMatch(t, []string{"a", "b"}, storeNames(s.List(ctx)))

	s.Delete(ctx, testNamespace, "a")
	assert.Equal(t, []string{"b"}, storeNames(s.List(ctx)))
}

// A reader write-through (an object just read from the API) newer than the LIST
// snapshot is carried forward once rather than reported removed: the read can
// land after the snapshot was taken. A second snapshot that still omits it is
// authoritative and removes it.
func TestStore_ReplaceCarriesForwardReaderWriteNewerThanSnapshotOnce(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	s.Replace([]runtime.Object{objRV("a", 100)}, 100)

	s.Update(ctx, objRV("b", 200))

	added, updated, removed := s.Replace([]runtime.Object{objRV("a", 100)}, 150)
	assert.Empty(t, added)
	assert.Equal(t, []string{"a"}, storeNames(updated))
	assert.Empty(t, removed, "a reader write newer than the snapshot must not be reported removed")
	assert.ElementsMatch(t, []string{"a", "b"}, storeNames(s.List(ctx)), "b is carried forward")

	added, updated, removed = s.Replace([]runtime.Object{objRV("a", 100)}, 160)
	assert.Empty(t, added)
	assert.Equal(t, []string{"a"}, storeNames(updated))
	assert.Equal(t, []string{"b"}, storeNames(removed), "a second snapshot omitting b removes it")
	assert.Equal(t, []string{"a"}, storeNames(s.List(ctx)))
}

// A live add is not written into the snapshot, but a re-list that then lists
// the object reports it as updated rather than re-dispatching it as an add, and
// one that omits it reports nothing.
func TestStore_LiveAddIsBookkeepingOnly(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	s.Replace([]runtime.Object{objRV("a", 100)}, 100)

	s.ObserveLiveAdd(ctx, testNamespace, "b")
	assert.Equal(t, []string{"a"}, storeNames(s.List(ctx)), "a live add must not be counted before the API lists it")

	added, updated, removed := s.Replace([]runtime.Object{objRV("a", 100)}, 150)
	assert.Empty(t, added)
	assert.Equal(t, []string{"a"}, storeNames(updated))
	assert.Empty(t, removed)
	assert.Equal(t, []string{"a"}, storeNames(s.List(ctx)))

	added, updated, _ = s.Replace([]runtime.Object{objRV("a", 100), objRV("b", 200)}, 250)
	assert.Empty(t, added, "b was already delivered live, not a new add")
	assert.ElementsMatch(t, []string{"a", "b"}, storeNames(updated))
	assert.ElementsMatch(t, []string{"a", "b"}, storeNames(s.List(ctx)))
}

// A live delete does not evict the object: the API list decides what is
// counted. When a later list omits the object, the delete is not re-dispatched.
func TestStore_LiveDeleteIsBookkeepingOnly(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	s.Replace([]runtime.Object{objRV("a", 100), objRV("x", 120)}, 120)

	s.ObserveLiveDelete(ctx, testNamespace, "x")
	assert.ElementsMatch(t, []string{"a", "x"}, storeNames(s.List(ctx)), "a live delete must not uncount an object the API still lists")

	added, updated, removed := s.Replace([]runtime.Object{objRV("a", 100), objRV("x", 120)}, 150)
	assert.Empty(t, added)
	assert.ElementsMatch(t, []string{"a", "x"}, storeNames(updated))
	assert.Empty(t, removed)
	assert.ElementsMatch(t, []string{"a", "x"}, storeNames(s.List(ctx)), "x stays while the API lists it")

	added, _, removed = s.Replace([]runtime.Object{objRV("a", 100)}, 250)
	assert.Empty(t, added)
	assert.Empty(t, removed, "the delete was already delivered live")
	assert.Equal(t, []string{"a"}, storeNames(s.List(ctx)))

	added, _, _ = s.Replace([]runtime.Object{objRV("a", 100), objRV("x", 300)}, 300)
	assert.Equal(t, []string{"x"}, storeNames(added), "a re-create is a real add")
}

// Live bookkeeping lasts two re-lists at most, so notifications for names the
// API never lists do not accumulate, and a stale mark cannot hide a later
// removal.
func TestStore_LiveMarksExpireAfterTwoReplaces(t *testing.T) {
	s := NewStore().(*store)
	ctx := context.Background()
	s.Replace([]runtime.Object{objRV("a", 100)}, 100)

	s.ObserveLiveAdd(ctx, testNamespace, "never-listed")
	s.ObserveLiveDelete(ctx, testNamespace, "a")
	s.Replace([]runtime.Object{objRV("a", 100)}, 150)
	assert.Len(t, s.live, 2)
	s.Replace([]runtime.Object{objRV("a", 100)}, 200)
	assert.Empty(t, s.live)

	_, _, removed := s.Replace(nil, 300)
	assert.Equal(t, []string{"a"}, storeNames(removed), "an expired live delete must not suppress a real removal")
}

// A reader's Delete (a NotFound) does not suppress a re-list that legitimately
// lists the object.
func TestStore_ReaderDeleteLeavesNoTombstone(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	s.Replace([]runtime.Object{objRV("a", 100)}, 100)

	s.Delete(ctx, testNamespace, "a")
	assert.Empty(t, storeNames(s.List(ctx)))

	added, _, _ := s.Replace([]runtime.Object{objRV("a", 100)}, 150)
	assert.Equal(t, []string{"a"}, storeNames(added), "a reader delete must not suppress a legitimate re-list")
}

// A non-positive listRV disables RV reconciliation and does a plain wholesale
// swap, as documented: an object the snapshot omits is removed even though its
// cached RV is positive (an older server or unparseable list metadata must not
// pin deleted objects in the cache forever).
func TestStore_ZeroListRVDoesWholesaleSwap(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	s.Replace([]runtime.Object{objRV("a", 100), objRV("b", 200)}, 0)

	s.Update(ctx, objRV("c", 300))
	added, updated, removed := s.Replace([]runtime.Object{objRV("a", 100)}, 0)
	assert.Empty(t, added)
	assert.Equal(t, []string{"a"}, storeNames(updated))
	assert.ElementsMatch(t, []string{"b", "c"}, storeNames(removed), "listRV 0 must remove a vanished object regardless of its RV")
	assert.Equal(t, []string{"a"}, storeNames(s.List(ctx)))
}

func TestStore_ListEmpty(t *testing.T) {
	assert.Empty(t, NewStore().List(context.Background()))
}
