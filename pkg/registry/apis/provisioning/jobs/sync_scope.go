package jobs

import (
	"context"
	"slices"

	"github.com/grafana/grafana/apps/provisioning/pkg/safepath"
)

type syncPathScopeKey struct{}

// WithSyncPathScope limits a sync run with the returned context to the given
// repository paths. Directory paths (ending in "/") include everything below them.
// Jobs that write to the repository on behalf of a user run their follow-up sync
// with this scope, because the sync itself runs as the provisioning identity and
// must not apply changes outside the paths the user was authorized to change.
func WithSyncPathScope(ctx context.Context, paths []string) context.Context {
	return context.WithValue(ctx, syncPathScopeKey{}, slices.Clone(paths))
}

// SyncPathScope returns the paths set with WithSyncPathScope. ok is false when
// the sync is not scoped. A scoped sync with no paths must not change anything.
func SyncPathScope(ctx context.Context) (paths []string, ok bool) {
	paths, ok = ctx.Value(syncPathScopeKey{}).([]string)
	return paths, ok
}

// InSyncPathScope reports whether path is one of the scope paths or lies below
// a directory scope path.
func InSyncPathScope(path string, scope []string) bool {
	for _, s := range scope {
		if path == s || (safepath.IsDir(s) && safepath.InDir(path, s)) {
			return true
		}
	}
	return false
}
