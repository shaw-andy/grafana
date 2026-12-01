package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/annotations"
	"github.com/grafana/grafana/pkg/services/annotations/accesscontrol"
	"github.com/grafana/grafana/pkg/services/annotations/annotationsimpl"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/web"
)

// TestLegacyGetAnnotationsDoesNotAllocateCallerLimit covers GET /api/annotations,
// which copies the limit query into the same repository Find path as the
// app-platform collection. A dashboard UID skips the empty-table probe, so the
// caller limit must not be reserved before authorization.
func TestLegacyGetAnnotationsDoesNotAllocateCallerLimit(t *testing.T) {
	t.Run("authorized caller", func(t *testing.T) {
		reader := &legacyLimitReader{}
		authz := &legacyOrderAuthorizer{allow: true}
		hs := &HTTPServer{annotationsRepo: annotationsimpl.NewRepositoryImpl(authz, nil, reader, nil)}

		var resp response.Response
		allocated := legacyAllocatedDuring(func(baseline uint64) { authz.baseline = baseline }, func() {
			resp = hs.GetAnnotations(legacyAnnotationRequest(attackerAnnotationLimit, "any"))
		})

		require.Equal(t, http.StatusOK, resp.Status())
		require.Equal(t, "any", authz.dashboardUID)
		require.Equal(t, "any", reader.dashboardUID)
		require.Less(t, authz.bytesBefore, maxAnnotationAllocBytes, "capacity was reserved before authorization")
		require.Less(t, allocated, maxAnnotationAllocBytes, "GET /api/annotations reserved the caller limit")
	})

	t.Run("denied caller", func(t *testing.T) {
		reader := &legacyLimitReader{}
		authz := &legacyOrderAuthorizer{allow: false}
		hs := &HTTPServer{annotationsRepo: annotationsimpl.NewRepositoryImpl(authz, nil, reader, nil)}

		var resp response.Response
		allocated := legacyAllocatedDuring(func(baseline uint64) { authz.baseline = baseline }, func() {
			resp = hs.GetAnnotations(legacyAnnotationRequest(attackerAnnotationLimit, "any"))
		})

		require.GreaterOrEqual(t, resp.Status(), 400)
		require.Equal(t, "any", authz.dashboardUID)
		require.Zero(t, reader.calls, "a denied list must not read rows")
		require.Less(t, authz.bytesBefore, maxAnnotationAllocBytes, "capacity was reserved before authorization denied the caller")
		require.Less(t, allocated, maxAnnotationAllocBytes, "a denied GET /api/annotations reserved the caller limit")
	})
}

const (
	attackerAnnotationLimit = int64(2_000_000)
	maxAnnotationAllocBytes = uint64(4 << 20)
)

func legacyAnnotationRequest(limit int64, dashboardUID string) *contextmodel.ReqContext {
	req := httptest.NewRequest(http.MethodGet, "/api/annotations?limit="+strconv.FormatInt(limit, 10)+"&dashboardUID="+dashboardUID, nil)
	return &contextmodel.ReqContext{
		Context:      &web.Context{Req: req},
		SignedInUser: &user.SignedInUser{UserID: 7, OrgID: 1, Login: "viewer"},
		IsSignedIn:   true,
		Logger:       log.NewNopLogger(),
	}
}

type legacyOrderAuthorizer struct {
	allow        bool
	baseline     uint64
	bytesBefore  uint64
	dashboardUID string
	called       bool
}

func (a *legacyOrderAuthorizer) Authorize(_ context.Context, query annotations.ItemQuery) (*accesscontrol.AccessResources, error) {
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

type legacyLimitReader struct {
	dashboardUID string
	calls        int
}

func (r *legacyLimitReader) Type() string { return "test" }

func (r *legacyLimitReader) Get(_ context.Context, query annotations.ItemQuery, resources *accesscontrol.AccessResources) ([]*annotations.ItemDTO, error) {
	r.calls++
	r.dashboardUID = query.DashboardUID
	if resources == nil {
		return nil, accesscontrol.ErrReadForbidden.Errorf("read without authorization resources")
	}
	return []*annotations.ItemDTO{}, nil
}

func (r *legacyLimitReader) GetTags(context.Context, annotations.TagsQuery) (annotations.FindTagsResult, error) {
	return annotations.FindTagsResult{}, nil
}

func legacyAllocatedDuring(setBaseline func(uint64), fn func()) uint64 {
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
