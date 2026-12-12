package annotations

import (
	"context"
	"errors"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/setting"
)

// MaxTextLength and MaxDataLength cap the annotation text and the encoded data
// in bytes. Every stored annotation is returned to each reader whose query
// covers its time range, so these fields must stay small. The values match the
// capacity of the MySQL TEXT columns that hold them.
const (
	MaxTextLength = 65535
	MaxDataLength = 65535
)

var (
	ErrTimerangeMissing      = errors.New("missing timerange")
	ErrBaseTagLimitExceeded  = errutil.BadRequest("annotations.tag-limit-exceeded", errutil.WithPublicMessage("Tags length exceeds the maximum allowed."))
	ErrBaseTextLimitExceeded = errutil.BadRequest("annotations.text-limit-exceeded", errutil.WithPublicMessage("Annotation text exceeds the maximum allowed length."))
	ErrBaseDataLimitExceeded = errutil.BadRequest("annotations.data-limit-exceeded", errutil.WithPublicMessage("Annotation data exceeds the maximum allowed length."))
)

// ValidatePayloadLength rejects annotation text or encoded data longer than
// MaxTextLength or MaxDataLength bytes.
func ValidatePayloadLength(text string, dataLength int) error {
	if len(text) > MaxTextLength {
		return ErrBaseTextLimitExceeded.Errorf("text length (%d) exceeds the maximum allowed (%d)", len(text), MaxTextLength)
	}
	if dataLength > MaxDataLength {
		return ErrBaseDataLimitExceeded.Errorf("data length (%d) exceeds the maximum allowed (%d)", dataLength, MaxDataLength)
	}
	return nil
}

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
