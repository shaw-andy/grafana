package testutil

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/search/model"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/user"
)

// ErrDashboardSearchBound is returned once PagingDashboardSearch has served more
// pages than its safety bound, so a search that never stops fails instead of hanging.
var ErrDashboardSearchBound = errors.New("dashboard search page bound exceeded")

func SetupRBACRole(t *testing.T, db db.DB, user *user.SignedInUser) *accesscontrol.Role {
	t.Helper()

	var role *accesscontrol.Role
	err := db.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		role = &accesscontrol.Role{
			OrgID:   user.OrgID,
			UID:     "test_role",
			Name:    "test:role",
			Updated: time.Now(),
			Created: time.Now(),
		}
		_, err := sess.Insert(role)
		if err != nil {
			return err
		}

		_, err = sess.Insert(accesscontrol.UserRole{
			OrgID:   role.OrgID,
			RoleID:  role.ID,
			UserID:  user.UserID,
			Created: time.Now(),
		})
		if err != nil {
			return err
		}
		return nil
	})
	require.NoError(t, err)

	return role
}

func SetupRBACPermission(t *testing.T, db db.DB, role *accesscontrol.Role, user *user.SignedInUser) {
	t.Helper()

	err := db.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		if _, err := sess.Exec("DELETE FROM permission WHERE role_id = ?", role.ID); err != nil {
			return err
		}

		var acPermission []accesscontrol.Permission
		for action, scopes := range user.Permissions[user.OrgID] {
			for _, scope := range scopes {
				p := accesscontrol.Permission{RoleID: role.ID, Action: action, Scope: scope, Created: time.Now(), Updated: time.Now()}
				p.Kind, p.Attribute, p.Identifier = p.SplitScope()
				acPermission = append(acPermission, p)
			}
		}

		if _, err := sess.InsertMulti(&acPermission); err != nil {
			return err
		}

		return nil
	})

	require.NoError(t, err)
}

// NewMockDashboardService returns a FakeDashboardService pre-configured to
// accept SaveDashboard calls and return the dashboard from the DTO with an
// auto-assigned sequential ID.
func NewMockDashboardService(t *testing.T) *dashboards.FakeDashboardService {
	t.Helper()
	var counter atomic.Int64
	svc := dashboards.NewFakeDashboardService(t)
	svc.On("SaveDashboard", mock.Anything, mock.Anything, mock.Anything).
		Return(
			func(_ context.Context, dto *dashboards.SaveDashboardDTO, _ bool) *dashboards.Dashboard {
				dto.Dashboard.ID = counter.Add(1)
				return dto.Dashboard
			},
			func(_ context.Context, _ *dashboards.SaveDashboardDTO, _ bool) error {
				return nil
			},
		)
	return svc
}

// PagingDashboardSearch serves pages of a fixed dashboard catalog and records each search.
// Like the dashboard service, a limit below 1 defaults to 1000 and a UID filter
// is applied before the page window.
type PagingDashboardSearch struct {
	*dashboards.FakeDashboardService

	mu     sync.Mutex
	hits   model.HitList
	calls  int
	limits []int64
	safety int
}

func NewPagingDashboardSearch() *PagingDashboardSearch {
	return &PagingDashboardSearch{FakeDashboardService: &dashboards.FakeDashboardService{}}
}

// SetCatalog replaces the dashboards visible to the caller.
func (p *PagingDashboardSearch) SetCatalog(hits model.HitList) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hits = hits
}

// ResetCounts clears recorded search calls.
func (p *PagingDashboardSearch) ResetCounts() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = 0
	p.limits = nil
}

// SetSafetyBound stops the search after this many pages.
func (p *PagingDashboardSearch) SetSafetyBound(bound int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.safety = bound
}

// Calls is the number of dashboard searches performed since the last reset.
func (p *PagingDashboardSearch) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// Limits are the page sizes requested, after the default of 1000 is applied.
func (p *PagingDashboardSearch) Limits() []int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int64, len(p.limits))
	copy(out, p.limits)
	return out
}

func (p *PagingDashboardSearch) SearchDashboards(_ context.Context, query *dashboards.FindPersistedDashboardsQuery) (model.HitList, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++

	limit := query.Limit
	if limit < 1 {
		limit = 1000
	}
	page := query.Page
	if page < 1 {
		page = 1
	}
	p.limits = append(p.limits, limit)
	if p.safety > 0 && p.calls > p.safety {
		return nil, ErrDashboardSearchBound
	}

	hits := p.hits
	if len(query.DashboardUIDs) > 0 {
		allow := make(map[string]struct{}, len(query.DashboardUIDs))
		for _, uid := range query.DashboardUIDs {
			allow[uid] = struct{}{}
		}
		filtered := make(model.HitList, 0)
		for _, hit := range p.hits {
			if _, ok := allow[hit.UID]; ok {
				filtered = append(filtered, hit)
			}
		}
		hits = filtered
	}

	start := int((page - 1) * limit)
	if start < 0 || start >= len(hits) {
		return model.HitList{}, nil
	}
	end := start + int(limit)
	if end > len(hits) {
		end = len(hits)
	}
	out := make(model.HitList, end-start)
	copy(out, hits[start:end])
	return out, nil
}

// VisibleDashboards builds a catalog of dashboards the caller is allowed to see.
func VisibleDashboards(orgID int64, count int) model.HitList {
	hits := make(model.HitList, count)
	for i := 0; i < count; i++ {
		hits[i] = &model.Hit{
			ID:    int64(i + 1),
			UID:   "visible-" + strconv.Itoa(i),
			OrgID: orgID,
			Type:  model.DashHitDB,
		}
	}
	return hits
}

func CreateDashboard(t *testing.T, svc dashboards.DashboardService, cmd dashboards.SaveDashboardCommand) *dashboards.Dashboard {
	t.Helper()

	dash := cmd.GetDashboardModel()
	dash.SetVersion(1)
	if dash.UID == "" {
		dash.SetUID(dash.Slug)
	}
	dto := &dashboards.SaveDashboardDTO{
		OrgID:     cmd.OrgID,
		Dashboard: dash,
	}
	result, err := svc.SaveDashboard(context.Background(), dto, true)
	require.NoError(t, err)
	require.NotNil(t, result)

	return result
}
