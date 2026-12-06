package resources

import (
	"context"

	"github.com/grafana/grafana/apps/provisioning/pkg/quotas"
)

type quotaTrackerKey struct{}

// WithQuotaTracker returns a context in which ParsedResource.Run accounts for
// the objects it actually creates or removes: it acquires a slot immediately
// before sending a create and fails with a quota exceeded error when none is
// left, and it releases a slot after a delete removes an object managed by the
// repository. Use it for writes whose outcome (update, create or replace)
// cannot be known before they run, so the quota is checked at the create
// itself rather than inferred from the git change type.
func WithQuotaTracker(ctx context.Context, tracker quotas.QuotaTracker) context.Context {
	return context.WithValue(ctx, quotaTrackerKey{}, tracker)
}

func quotaTrackerFromContext(ctx context.Context) quotas.QuotaTracker {
	tracker, _ := ctx.Value(quotaTrackerKey{}).(quotas.QuotaTracker)
	return tracker
}

func releaseQuotaFromContext(ctx context.Context) {
	if tracker := quotaTrackerFromContext(ctx); tracker != nil {
		tracker.Release()
	}
}
