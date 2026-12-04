package service

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/quota"
)

const (
	orgDashboardCountsKey         = "org-dashboard-counts"
	orgDashboardCountsTTL         = 30 * time.Second
	orgDashboardCountsTimeout     = 30 * time.Second
	orgDashboardCountsConcurrency = 10
)

// orgDashboardCountCache holds the per-organization dashboard counts behind the global dashboard quota.
// Unified storage only reports stats per namespace, so the global total needs one call per organization;
// sharing a periodically refreshed result keeps that work off the request path of every quota check.
type orgDashboardCountCache struct {
	refresh singleflight.Group
	mu      sync.RWMutex
	counts  map[int64]int64
	updated time.Time
}

// needsGlobalDashboardCount reports whether the caller uses the global dashboard total.
// The quota service skips a global limit that is negative (unlimited) or zero (always reached),
// so the total is only needed for a positive limit or when the global scope itself is read.
func (dr *DashboardServiceImpl) needsGlobalDashboardCount(scopeParams *quota.ScopeParameters) bool {
	if scopeParams == nil || (scopeParams.OrgID == 0 && scopeParams.UserID == 0) {
		return true
	}
	return dr.cfg != nil && dr.cfg.Quota.Global.Dashboard > 0
}

// countDashboardsInOtherOrgs sums the dashboards of every organization except excludeOrgID.
func (dr *DashboardServiceImpl) countDashboardsInOtherOrgs(ctx context.Context, excludeOrgID int64) (int64, error) {
	counts, err := dr.cachedOrgDashboardCounts(ctx)
	if err != nil {
		return 0, err
	}

	var total int64
	for orgID, count := range counts {
		if orgID != excludeOrgID {
			total += count
		}
	}
	return total, nil
}

func (dr *DashboardServiceImpl) cachedOrgDashboardCounts(ctx context.Context) (map[int64]int64, error) {
	c := &dr.orgDashboardCounts
	c.mu.RLock()
	counts, updated := c.counts, c.updated
	c.mu.RUnlock()

	// The load is detached from the caller so that one request ending does not abort it for the others.
	load := func() (any, error) {
		return dr.loadOrgDashboardCounts(context.WithoutCancel(ctx))
	}

	if counts != nil {
		if time.Since(updated) > orgDashboardCountsTTL {
			c.refresh.DoChan(orgDashboardCountsKey, load)
		}
		return counts, nil
	}

	select {
	case res := <-c.refresh.DoChan(orgDashboardCountsKey, load):
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(map[int64]int64), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// loadOrgDashboardCounts counts the dashboards of every organization. A failing count for one organization
// keeps its previous value instead of failing the load, so it cannot block quota checks for other organizations.
func (dr *DashboardServiceImpl) loadOrgDashboardCounts(ctx context.Context) (map[int64]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, orgDashboardCountsTimeout)
	defer cancel()

	orgs, err := dr.orgService.Search(ctx, &org.SearchOrgsQuery{})
	if err != nil {
		return nil, err
	}

	c := &dr.orgDashboardCounts
	c.mu.RLock()
	previous := c.counts
	c.mu.RUnlock()

	var mu sync.Mutex
	counts := make(map[int64]int64, len(orgs))
	g := errgroup.Group{}
	g.SetLimit(orgDashboardCountsConcurrency)
	for _, o := range orgs {
		g.Go(func() error {
			orgCtx, _ := identity.WithServiceIdentity(ctx, o.ID)
			count, err := dr.CountDashboardsInOrg(orgCtx, o.ID)
			if err != nil {
				if dr.log != nil {
					dr.log.Warn("Failed to count dashboards for global quota", "orgID", o.ID, "error", err)
				}
				prev, ok := previous[o.ID]
				if !ok {
					return nil
				}
				count = prev
			}
			mu.Lock()
			counts[o.ID] = count
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()

	c.mu.Lock()
	c.counts = counts
	c.updated = time.Now()
	c.mu.Unlock()

	return counts, nil
}
