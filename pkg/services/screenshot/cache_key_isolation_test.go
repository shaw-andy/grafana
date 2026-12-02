package screenshot

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

// TestScreenshotOptionsCacheKeyIsolation checks the screenshot cache that keys
// entries with ScreenshotOptions.Hash. Panels that differ by organization,
// dashboard uid, or panel id must not share an entry, including when those
// values concatenate to the same byte string. The same options must still hit.
func TestScreenshotOptionsCacheKeyIsolation(t *testing.T) {
	cases := []struct {
		name     string
		stored   ScreenshotOptions
		lookup   ScreenshotOptions
		defaults bool
	}{
		{
			name:   "organization id and dashboard uid boundary",
			stored: ScreenshotOptions{OrgID: 12, DashboardUID: "ab", PanelID: 1},
			lookup: ScreenshotOptions{OrgID: 1, DashboardUID: "2ab", PanelID: 1},
		},
		{
			name:   "dashboard uid and panel id boundary",
			stored: ScreenshotOptions{OrgID: 1, DashboardUID: "ab", PanelID: 12},
			lookup: ScreenshotOptions{OrgID: 1, DashboardUID: "ab1", PanelID: 2},
		},
		{
			name:     "defaults do not separate concatenated fields",
			stored:   ScreenshotOptions{OrgID: 12, DashboardUID: "ab", PanelID: 1},
			lookup:   ScreenshotOptions{OrgID: 1, DashboardUID: "2ab", PanelID: 1},
			defaults: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := tc.stored
			lookup := tc.lookup
			if tc.defaults {
				stored = stored.SetDefaults()
				lookup = lookup.SetDefaults()
			}
			cache := NewInmemCacheService(time.Minute, prometheus.NewRegistry())
			ctx := context.Background()
			require.NoError(t, cache.Set(ctx, stored, &Screenshot{Path: "stored.png"}))

			got, ok := cache.Get(ctx, lookup)
			require.False(t, ok)
			require.Nil(t, got)

			same, ok := cache.Get(ctx, stored)
			require.True(t, ok)
			require.Equal(t, Screenshot{Path: "stored.png"}, *same)
		})
	}
}
