package rendering

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"sync"
)

// retentionQuota bounds the rendered output each identity has on disk. Rendered
// files outlive the request that created them until the cleanup service removes
// them, so the concurrent request limit alone does not bound disk use.
type retentionQuota struct {
	mu       sync.Mutex
	maxBytes int64
	maxFiles int
	owners   map[retentionOwner]*retentionUsage
}

type retentionOwner struct {
	orgID  int64
	userID int64
}

type retentionUsage struct {
	// bytes counts both retained files and data being written by in-flight renders.
	bytes    int64
	inFlight int
	files    map[string]int64
}

// retentionReservation tracks one render's share of its owner's quota. A nil
// reservation is not subject to the quota.
type retentionReservation struct {
	q     *retentionQuota
	owner retentionOwner
	bytes int64
	done  bool
}

func newRetentionQuota(maxBytes int64, maxFiles int) *retentionQuota {
	return &retentionQuota{
		maxBytes: maxBytes,
		maxFiles: maxFiles,
		owners:   make(map[retentionOwner]*retentionUsage),
	}
}

// reserve claims a file slot for owner, failing when the owner has no room left
// for another file.
func (q *retentionQuota) reserve(owner retentionOwner) (*retentionReservation, error) {
	if q == nil {
		return nil, nil
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	u := q.owners[owner]
	if u == nil {
		u = &retentionUsage{files: make(map[string]int64)}
		q.owners[owner] = u
	}

	if !q.hasRoomForFile(u) {
		q.pruneLocked(u)
		if !q.hasRoomForFile(u) {
			return nil, ErrRetentionQuotaExceeded
		}
	}

	u.inFlight++
	return &retentionReservation{q: q, owner: owner}, nil
}

func (q *retentionQuota) hasRoomForFile(u *retentionUsage) bool {
	return len(u.files)+u.inFlight < q.maxFiles && u.bytes < q.maxBytes
}

// pruneLocked forgets files that are no longer on disk, such as ones removed by
// the cleanup service or by the caller that requested the render.
func (q *retentionQuota) pruneLocked(u *retentionUsage) {
	for path, size := range u.files {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			delete(u.files, path)
			u.bytes -= size
		}
	}
}

func (q *retentionQuota) dropIfUnusedLocked(owner retentionOwner, u *retentionUsage) {
	if u.inFlight == 0 && len(u.files) == 0 {
		delete(q.owners, owner)
	}
}

func (r *retentionReservation) grow(n int64) error {
	if r == nil {
		return nil
	}

	q := r.q
	q.mu.Lock()
	defer q.mu.Unlock()

	u := q.owners[r.owner]
	if u.bytes+n > q.maxBytes {
		q.pruneLocked(u)
		if u.bytes+n > q.maxBytes {
			return ErrRetentionQuotaExceeded
		}
	}

	u.bytes += n
	r.bytes += n
	return nil
}

// commit records the written file as retained by the reservation's owner.
func (r *retentionReservation) commit(path string) {
	if r == nil || r.done {
		return
	}

	q := r.q
	q.mu.Lock()
	defer q.mu.Unlock()

	u := q.owners[r.owner]
	u.inFlight--
	u.files[path] = r.bytes
	r.done = true
}

// release returns an uncommitted reservation to the quota. The caller must have
// removed whatever it wrote under the reservation.
func (r *retentionReservation) release() {
	if r == nil || r.done {
		return
	}

	q := r.q
	q.mu.Lock()
	defer q.mu.Unlock()

	u := q.owners[r.owner]
	u.inFlight--
	u.bytes -= r.bytes
	r.done = true
	q.dropIfUnusedLocked(r.owner, u)
}

// quotaWriter charges every write to a reservation before passing it on.
type quotaWriter struct {
	w io.Writer
	r *retentionReservation
}

func (qw *quotaWriter) Write(p []byte) (int, error) {
	if err := qw.r.grow(int64(len(p))); err != nil {
		return 0, err
	}
	return qw.w.Write(p)
}
