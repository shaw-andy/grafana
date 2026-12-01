package annotation

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	annotationV0 "github.com/grafana/grafana/apps/annotation/pkg/apis/annotation/v0alpha1"
	"github.com/grafana/grafana/pkg/services/annotations"
)

var (
	// ErrNotFound is returned when the requested annotation does not exist.
	ErrNotFound = errors.New("annotation not found")
	// ErrAlreadyExists is returned when a unique constraint would be violated.
	ErrAlreadyExists = errors.New("annotation already exists")
	// ErrInvalidInput is returned for caller-supplied input the backend cannot accept.
	ErrInvalidInput = errors.New("invalid annotation input")
)

type Store interface {
	Get(ctx context.Context, namespace, name string) (*annotationV0.Annotation, error)
	List(ctx context.Context, namespace string, opts ListOptions) (*AnnotationList, error)
	Create(ctx context.Context, annotation *annotationV0.Annotation) (*annotationV0.Annotation, error)
	Update(ctx context.Context, annotation *annotationV0.Annotation) (*annotationV0.Annotation, error)
	Delete(ctx context.Context, namespace, name string) error
	Close() error
}

type ListOptions struct {
	DashboardUID string
	PanelID      int64
	From         int64
	To           int64
	Limit        int64
	Continue     string
	// CreatedBy filters by the uid of the user who created the annotation
	CreatedBy      string
	Tags           []string
	TagsMatchAny   bool
	Scopes         []string
	ScopesMatchAny bool

	// LegacyID filters by the legacy numeric ID
	LegacyID int64

	// Deleted controls whether soft-deleted annotations (tombstones) are returned.
	Deleted DeletedFilter
}

// DeletedFilter controls whether soft-deleted annotations (tombstones) are
// included in a list.
type DeletedFilter int

const (
	DeletedExclude DeletedFilter = iota // live only (zero value)
	DeletedInclude                      // live and tombstones
	DeletedOnly                         // tombstones only
)

type AnnotationList struct {
	Items    []annotationV0.Annotation
	Continue string
}

type LifecycleManager interface {
	Cleanup(ctx context.Context, before time.Time) (int64, error)
}

type TagProvider interface {
	// ListTags counts tags only on the annotations opts.CanRead accepts, and refuses
	// options without it.
	ListTags(ctx context.Context, namespace string, opts TagListOptions) ([]Tag, error)
}

type TagListOptions struct {
	Prefix   string
	Contains string
	Limit    int
	// CanRead receives the UIDs of the dashboards whose annotations carry a matching tag,
	// with "" standing for organization annotations, and returns the ones the caller may read.
	CanRead annotations.TagReadFilter
}

// dashboardTagCount is the count of one tag on the annotations of one dashboard,
// or of organization annotations when DashboardUID is "".
type dashboardTagCount struct {
	DashboardUID string
	Tag          string
	Count        int64
}

// countReadableTags sums counts over the dashboards canRead accepts, then orders the tags
// by name and applies limit. canRead is asked once, about exactly the dashboards in counts.
func countReadableTags(ctx context.Context, counts []dashboardTagCount, canRead annotations.TagReadFilter, limit int) ([]Tag, error) {
	if canRead == nil {
		return nil, annotations.ErrTagReadFilterRequired
	}

	seen := make(map[string]struct{})
	dashboardUIDs := make([]string, 0)
	for _, c := range counts {
		if _, ok := seen[c.DashboardUID]; !ok {
			seen[c.DashboardUID] = struct{}{}
			dashboardUIDs = append(dashboardUIDs, c.DashboardUID)
		}
	}
	if len(dashboardUIDs) == 0 {
		return []Tag{}, nil
	}

	readable, err := canRead(ctx, dashboardUIDs)
	if err != nil {
		return nil, err
	}

	byName := make(map[string]int64)
	for _, c := range counts {
		if readable[c.DashboardUID] {
			byName[c.Tag] += c.Count
		}
	}

	tags := make([]Tag, 0, len(byName))
	for name, count := range byName {
		tags = append(tags, Tag{Name: name, Count: count})
	}
	slices.SortFunc(tags, func(a, b Tag) int {
		return cmp.Compare(a.Name, b.Name)
	})
	if limit > 0 && len(tags) > limit {
		tags = tags[:limit]
	}
	return tags, nil
}

type Tag struct {
	Name  string
	Count int64
}
