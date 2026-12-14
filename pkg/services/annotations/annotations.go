package annotations

import (
	"context"
	"errors"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/setting"
)

// MaxTagFilters caps how many tag filters a single annotation search may use.
// Each tag becomes its own SQL condition, so an unbounded list lets a caller
// build arbitrarily large queries.
const MaxTagFilters = 100

var (
	ErrTimerangeMissing     = errors.New("missing timerange")
	ErrBaseTagLimitExceeded = errutil.BadRequest("annotations.tag-limit-exceeded", errutil.WithPublicMessage("Tags length exceeds the maximum allowed."))
	ErrTooManyTagFilters    = errutil.BadRequest("annotations.too-many-tag-filters", errutil.WithPublicMessage("Too many tag filters in annotation query."))
)

//go:generate mockery --name Repository --structname FakeAnnotationsRepo --inpackage --filename annotations_repository_mock.go
type Repository interface {
	Save(ctx context.Context, item *Item) error
	SaveMany(ctx context.Context, items []Item) error
	Update(ctx context.Context, item *Item) error
	Find(ctx context.Context, query *ItemQuery) ([]*ItemDTO, error)
	Delete(ctx context.Context, params *DeleteParams) error
	FindTags(ctx context.Context, query *TagsQuery) (FindTagsResult, error)
}

// CleanupSettings groups pruning policies for each annotation category.
type CleanupSettings struct {
	Alerting  setting.AnnotationCleanupSettings
	API       setting.AnnotationCleanupSettings
	Dashboard setting.AnnotationCleanupSettings
}

// Cleaner is responsible for cleaning up old annotations
type Cleaner interface {
	Run(ctx context.Context, settings CleanupSettings) (int64, int64, error)
}
