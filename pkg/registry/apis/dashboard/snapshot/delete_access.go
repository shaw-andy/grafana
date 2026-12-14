package snapshot

import (
	"context"
	"errors"
	"strconv"

	claims "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	ac "github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/dashboards"
	"github.com/grafana/grafana/pkg/services/dashboardsnapshots"
)

type deleteKeyAuthorizedCtxKey struct{}

// withDeleteKeyAuthorization marks ctx as authorized by possession of deleteKey, as
// the delete-by-key route is. It only authorizes the snapshot holding that key.
func withDeleteKeyAuthorization(ctx context.Context, deleteKey string) context.Context {
	return context.WithValue(ctx, deleteKeyAuthorizedCtxKey{}, deleteKey)
}

// canDeleteSnapshot allows the snapshot's creator, a caller who can write the linked
// dashboard, or a caller who can write every dashboard. snapshots:delete alone is not
// enough: Editors hold it by default for all snapshots in the org. Without an access
// control service only the creator is allowed.
func canDeleteSnapshot(ctx context.Context, accessControl ac.AccessControl, snap *dashboardsnapshots.DashboardSnapshot) (bool, error) {
	if key, ok := ctx.Value(deleteKeyAuthorizedCtxKey{}).(string); ok && key != "" && key == snap.DeleteKey {
		return true, nil
	}

	requester, err := identity.GetRequester(ctx)
	if err != nil {
		return false, nil
	}
	if snap.UserID != 0 && requester.IsIdentityType(claims.TypeUser, claims.TypeServiceAccount) {
		if id, err := requester.GetInternalID(); err == nil && id == snap.UserID {
			return true, nil
		}
	}

	if accessControl == nil {
		return false, nil
	}

	if snap.Dashboard != nil {
		dashboardID := snap.Dashboard.Get("id").MustInt64()
		dashboardUID := snap.Dashboard.Get("uid").MustString()
		if dashboardID != 0 || dashboardUID != "" {
			scope := dashboards.ScopeDashboardsProvider.GetResourceScopeUID(dashboardUID)
			if dashboardID != 0 {
				scope = dashboards.ScopeDashboardsProvider.GetResourceScope(strconv.FormatInt(dashboardID, 10))
			}
			canEdit, err := accessControl.Evaluate(ctx, requester, ac.EvalPermission(dashboards.ActionDashboardsWrite, scope))
			if err != nil && !errors.Is(err, dashboards.ErrDashboardNotFound) {
				return false, err
			}
			if err == nil && canEdit {
				return true, nil
			}
		}
	}

	return accessControl.Evaluate(ctx, requester, ac.EvalPermission(dashboards.ActionDashboardsWrite, dashboards.ScopeDashboardsAll))
}
