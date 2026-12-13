package app

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"
)

// MinPlaylistInterval is the shortest delay the playlist player accepts between dashboards.
const MinPlaylistInterval = time.Second

var playlistIntervalRegex = regexp.MustCompile(`^(\d+)(?:\.\d+)?(ms|[Mwdhmsy])?$`)

// Units match the frontend's interval parser, which also truncates fractional counts.
var playlistIntervalUnits = map[string]time.Duration{
	"y":  365 * 24 * time.Hour,
	"M":  30 * 24 * time.Hour,
	"w":  7 * 24 * time.Hour,
	"d":  24 * time.Hour,
	"h":  time.Hour,
	"m":  time.Minute,
	"s":  time.Second,
	"ms": time.Millisecond,
	"":   time.Second,
}

// ParsePlaylistInterval returns the delay the playlist player would use for interval,
// or an error when that delay is below MinPlaylistInterval or cannot be represented.
func ParsePlaylistInterval(interval string) (time.Duration, error) {
	matches := playlistIntervalRegex.FindStringSubmatch(interval)
	if matches == nil {
		return 0, fmt.Errorf("invalid playlist interval %q: must be a positive duration such as 30s, 5m or 1h", interval)
	}

	count, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid playlist interval %q: %w", interval, err)
	}

	unit := playlistIntervalUnits[matches[2]]
	if count > int64(math.MaxInt64/unit) {
		return 0, fmt.Errorf("invalid playlist interval %q: too large", interval)
	}

	duration := time.Duration(count) * unit
	if duration < MinPlaylistInterval {
		return 0, fmt.Errorf("invalid playlist interval %q: must be at least %s", interval, MinPlaylistInterval)
	}
	return duration, nil
}
