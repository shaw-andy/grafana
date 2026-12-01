package annotationsimpl

import (
	"context"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
)

// maxAnnotationPage is the largest page the annotation repository may size
// from a caller-supplied limit. A list must not allocate that limit up front.
const maxAnnotationPage = 100

// attackerLimit is large enough that a pointer slice of this capacity is
// several megabytes, and small enough for the test process to survive it.
const attackerLimit int64 = 2_000_000

// maxListAllocBytes is well above a page of 100 pointers and well below a
// slice sized from attackerLimit.
const maxListAllocBytes uint64 = 4 << 20

// TestRepositoryFindDoesNotAllocateCallerLimit covers the legacy annotation
// repository used by the app-platform SQL adapter and by GET /api/annotations.
// With a dashboard UID set, Find skips the empty-table probe and must not
// allocate a result slice from the caller limit before authorization decides.
func TestRepositoryFindDoesNotAllocateCallerLimit(t *testing.T) {
	t.Run("authorized caller", func(t *testing.T) {
		reader := &limitCapturingReader{}
		authz := &orderRecordingAuthorizer{allow: true}
		repo := NewRepositoryImpl(authz, nil, reader, nil)
		user := &identity.StaticRequester{UserID: 7, OrgID: 1, Login: "viewer"}

		var items []*annotations.ItemDTO
		var err error
		allocated := allocatedDuring(func(baseline uint64) { authz.baseline = baseline }, func() {
			items, err = repo.Find(context.Background(), &annotations.ItemQuery{
				OrgID:        1,
				DashboardUID: "any",
				Limit:        attackerLimit,
				SignedInUser: user,
				Type:         "annotation",
			})
		})

		require.NoError(t, err)
		require.True(t, authz.called, "authorization must run for a dashboard-scoped list")
		require.Equal(t, "any", authz.dashboardUID, "authorization must see the dashboard the query reads")
		require.Equal(t, "any", reader.dashboardUID, "the read must use the dashboard that was authorized")
		require.LessOrEqual(t, cap(items), maxAnnotationPage, "result capacity follows the caller limit")
		require.Less(t, authz.bytesBefore, maxListAllocBytes, "capacity was reserved before authorization")
		require.Less(t, allocated, maxListAllocBytes, "the call reserved the caller limit")
	})

	t.Run("denied caller", func(t *testing.T) {
		reader := &limitCapturingReader{}
		authz := &orderRecordingAuthorizer{allow: false}
		repo := NewRepositoryImpl(authz, nil, reader, nil)
		user := &identity.StaticRequester{UserID: 7, OrgID: 1, Login: "viewer"}

		var err error
		allocated := allocatedDuring(func(baseline uint64) { authz.baseline = baseline }, func() {
			_, err = repo.Find(context.Background(), &annotations.ItemQuery{
				OrgID:        1,
				DashboardUID: "any",
				Limit:        attackerLimit,
				SignedInUser: user,
				Type:         "annotation",
			})
		})

		require.Error(t, err)
		require.True(t, authz.called)
		require.Equal(t, "any", authz.dashboardUID)
		require.Zero(t, reader.calls, "a denied list must not read rows")
		require.Less(t, authz.bytesBefore, maxListAllocBytes, "capacity was reserved before authorization denied the caller")
		require.Less(t, allocated, maxListAllocBytes, "a denied list reserved the caller limit")
	})
}

// orderRecordingAuthorizer stands in for accesscontrol.AuthService at the
// Authorizer call Find makes after it has already copied the query. It records
// how much heap was reserved before that call returns.
type orderRecordingAuthorizer struct {
	allow        bool
	baseline     uint64
	bytesBefore  uint64
	dashboardUID string
	called       bool
}

func (a *orderRecordingAuthorizer) Authorize(_ context.Context, query annotations.ItemQuery) (*accesscontrol.AccessResources, error) {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	if stats.TotalAlloc > a.baseline {
		a.bytesBefore = stats.TotalAlloc - a.baseline
	}
	a.called = true
	a.dashboardUID = query.DashboardUID
	if !a.allow {
		return nil, accesscontrol.ErrReadForbidden.Errorf("denied")
	}
	return &accesscontrol.AccessResources{Dashboards: map[string]int64{}}, nil
}

// limitCapturingReader returns no rows and records the query Find actually issued.
type limitCapturingReader struct {
	limit        int64
	dashboardUID string
	calls        int
}

func (r *limitCapturingReader) Type() string { return "test" }

func (r *limitCapturingReader) Get(_ context.Context, query annotations.ItemQuery, resources *accesscontrol.AccessResources) ([]*annotations.ItemDTO, error) {
	r.calls++
	r.limit = query.Limit
	r.dashboardUID = query.DashboardUID
	if resources == nil {
		return nil, accesscontrol.ErrReadForbidden.Errorf("read without authorization resources")
	}
	return []*annotations.ItemDTO{}, nil
}

func (r *limitCapturingReader) GetTags(context.Context, annotations.TagsQuery) (annotations.FindTagsResult, error) {
	return annotations.FindTagsResult{}, nil
}

// allocatedDuring reports bytes allocated while fn runs. setBaseline receives
// the TotalAlloc sample taken immediately before fn, so a callback inside fn
// can compare against it.
func allocatedDuring(setBaseline func(uint64), fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	setBaseline(before.TotalAlloc)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc > before.TotalAlloc {
		return after.TotalAlloc - before.TotalAlloc
	}
	return 0
}
