package screenshot

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"time"

	"github.com/grafana/grafana/pkg/models"
)

var (
	DefaultHeight  = 500
	DefaultWidth   = 1000
	DefaultTheme   = models.ThemeDark
	DefaultTimeout = 15 * time.Second
)

// ScreenshotOptions are the options for taking a screenshot.
type ScreenshotOptions struct {
	// OrgID, DashboardUID and PanelID are required.
	OrgID        int64
	DashboardUID string
	PanelID      int64

	// These are optional. From and To must both be set to take effect.
	// Width, Height, Theme and Timeout inherit their defaults from
	// DefaultWidth, DefaultHeight, DefaultTheme and DefaultTimeout.
	From    string
	To      string
	Width   int
	Height  int
	Theme   models.Theme
	Timeout time.Duration
}

// SetDefaults sets default values for missing or invalid options.
func (s ScreenshotOptions) SetDefaults() ScreenshotOptions {
	if s.Width <= 0 {
		s.Width = DefaultWidth
	}
	if s.Height <= 0 {
		s.Height = DefaultHeight
	}
	switch s.Theme {
	case models.ThemeDark, models.ThemeLight:
	default:
		s.Theme = DefaultTheme
	}
	if s.Timeout <= 0 {
		s.Timeout = DefaultTimeout
	}
	return s
}

// Hash is used as a screenshot cache key shared across organizations, so distinct
// options must not collide. Fields are length-prefixed so values cannot shift across
// field boundaries, and the digest must be collision-resistant because DashboardUID
// is user-controlled.
func (s ScreenshotOptions) Hash() []byte {
	h := sha256.New()
	writeField := func(v string) {
		_ = binary.Write(h, binary.BigEndian, uint64(len(v)))
		_, _ = h.Write([]byte(v))
	}
	writeField(strconv.FormatInt(s.OrgID, 10))
	writeField(s.DashboardUID)
	writeField(strconv.FormatInt(s.PanelID, 10))
	writeField(s.From)
	writeField(s.To)
	writeField(strconv.FormatInt(int64(s.Width), 10))
	writeField(strconv.FormatInt(int64(s.Height), 10))
	writeField(string(s.Theme))
	return h.Sum(nil)
}
