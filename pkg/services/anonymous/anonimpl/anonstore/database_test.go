package anonstore

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

func TestIntegrationAnonStore_DeleteDevicesOlderThan(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	anonDBStore := ProvideAnonDBStore(store, 0)
	const keepFor = time.Hour * 24 * 61

	anonDevice := &Device{
		DeviceID:  "32mdo31deeqwes",
		ClientIP:  "10.30.30.2",
		UserAgent: "test",
		UpdatedAt: time.Now().Add(-keepFor).Add(-time.Hour),
	}

	err := anonDBStore.CreateOrUpdateDevice(context.Background(), anonDevice)
	require.NoError(t, err)

	anonDevice.DeviceID = "keep"
	anonDevice.UpdatedAt = time.Now().Add(-time.Hour)

	err = anonDBStore.CreateOrUpdateDevice(context.Background(), anonDevice)
	require.NoError(t, err)

	from := time.Now().Add(-2 * keepFor)
	to := time.Now()

	count, err := anonDBStore.CountDevices(context.Background(), from, to)
	require.NoError(t, err)
	require.Equal(t, int64(2), count)

	err = anonDBStore.DeleteDevicesOlderThan(context.Background(), time.Now().Add(-keepFor))
	require.NoError(t, err)

	devices, err := anonDBStore.ListDevices(context.Background(), &from, &to)
	require.NoError(t, err)
	require.Equal(t, 1, len(devices))
	assert.Equal(t, "keep", devices[0].DeviceID)
}

func TestIntegrationBeyondDeviceLimit(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	anonDBStore := ProvideAnonDBStore(store, 1)

	anonDevice := &Device{
		DeviceID:  "32mdo31deeqwes",
		ClientIP:  "10.30.30.2",
		UserAgent: "test",
		UpdatedAt: time.Now().Add(-time.Hour),
	}

	err := anonDBStore.CreateOrUpdateDevice(context.Background(), anonDevice)
	require.NoError(t, err)

	anonDevice.DeviceID = "keep"
	anonDevice.UpdatedAt = time.Now().Add(-time.Hour)

	err = anonDBStore.CreateOrUpdateDevice(context.Background(), anonDevice)
	require.ErrorIs(t, err, ErrDeviceLimitReached)
}

func TestIntegrationAnonStore_DeleteDevice(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	anonDBStore := ProvideAnonDBStore(store, 0)
	const keepFor = time.Hour * 24 * 61

	anonDevice := &Device{
		DeviceID:  "32mdo31deeqwes",
		ClientIP:  "10.30.30.2",
		UserAgent: "test",
		UpdatedAt: time.Now().Add(-keepFor).Add(-time.Hour),
	}

	err := anonDBStore.CreateOrUpdateDevice(context.Background(), anonDevice)
	require.NoError(t, err)

	from := time.Now().Add(-2 * keepFor)
	to := time.Now()

	count, err := anonDBStore.CountDevices(context.Background(), from, to)
	require.NoError(t, err)
	require.Equal(t, int64(1), count)

	err = anonDBStore.DeleteDevice(context.Background(), "32mdo31deeqwes")
	require.NoError(t, err)

	devices, err := anonDBStore.ListDevices(context.Background(), &from, &to)
	require.NoError(t, err)
	require.Equal(t, 0, len(devices))
}

func TestIntegrationAnonStore_ReadsAreCapped(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	anonDBStore := ProvideAnonDBStore(store, 0)
	const total = MaxDevicesPerQuery + 50

	// Offset by a minute so second-precision datetimes still fall inside the default search window.
	newest := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < total; i++ {
		clientIP := "10.0.0.1"
		if i%2 == 0 {
			clientIP = "192.168.0.1"
		}
		err := anonDBStore.CreateOrUpdateDevice(context.Background(), &Device{
			DeviceID:  fmt.Sprintf("device-%d", i),
			ClientIP:  clientIP,
			UserAgent: "test",
			UpdatedAt: newest.Add(-time.Duration(i) * time.Second),
		})
		require.NoError(t, err)
	}

	t.Run("list returns the most recently updated devices up to the cap", func(t *testing.T) {
		devices := listAllDevices(t, anonDBStore)
		require.Len(t, devices, MaxDevicesPerQuery)
		assert.Equal(t, "device-0", devices[0].DeviceID)
	})

	t.Run("search caps the page size and counts every match", func(t *testing.T) {
		for _, limit := range []int{0, -1, total * 10} {
			result := searchOnePage(t, anonDBStore, &SearchDeviceQuery{Page: 1, Limit: limit})
			assert.Len(t, result.Devices, MaxDevicesPerQuery, "limit %d", limit)
			assert.Equal(t, MaxDevicesPerQuery, result.PerPage, "limit %d", limit)
			assert.Equal(t, int64(total), result.TotalCount, "limit %d", limit)
		}
	})

	t.Run("search returns the remaining devices on the next page", func(t *testing.T) {
		result := searchOnePage(t, anonDBStore, &SearchDeviceQuery{Page: 2, Limit: MaxDevicesPerQuery})
		assert.Len(t, result.Devices, total-MaxDevicesPerQuery)
		assert.Equal(t, int64(total), result.TotalCount)
	})

	t.Run("search total only counts devices matching the query", func(t *testing.T) {
		result := searchOnePage(t, anonDBStore, &SearchDeviceQuery{Query: "192.168", Page: 1, Limit: 10})
		assert.Len(t, result.Devices, 10)
		assert.Equal(t, int64(total/2), result.TotalCount)
	})
}

// Device rows are written by unauthenticated clients, so a single page read must not
// allocate in proportion to the size of the table.
func TestIntegrationAnonStore_ReadAllocationDoesNotScaleWithTable(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	const (
		smallTable = 25
		largeTable = 250
		// Large enough that copying every row dominates fixed query overhead.
		userAgentLen = 64 * 1024
		pageSize     = 50
	)

	store := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	anonDBStore := ProvideAnonDBStore(store, 0)

	testCases := []struct {
		name string
		read func(t *testing.T, devices int)
		// The large table holds 10x the rows; a bounded read stays well below that ratio.
		maxGrowth uint64
	}{
		{
			name: "search page",
			read: func(t *testing.T, devices int) {
				result := searchOnePage(t, anonDBStore, &SearchDeviceQuery{Page: 1, Limit: pageSize})
				require.Equal(t, int64(devices), result.TotalCount)
			},
			maxGrowth: 4,
		},
		{
			name: "search page larger than the table",
			read: func(t *testing.T, devices int) {
				result := searchOnePage(t, anonDBStore, &SearchDeviceQuery{Page: 1, Limit: devices * 10})
				require.Equal(t, int64(devices), result.TotalCount)
			},
			maxGrowth: 6,
		},
		{
			name: "list",
			read: func(t *testing.T, _ int) {
				_ = listAllDevices(t, anonDBStore)
			},
			maxGrowth: 6,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			small := measureDeviceRead(t, store, anonDBStore, smallTable, userAgentLen, tc.read)
			large := measureDeviceRead(t, store, anonDBStore, largeTable, userAgentLen, tc.read)
			assert.Less(t, large, small*tc.maxGrowth,
				"read allocated %d bytes for %d devices and %d bytes for %d devices", large, largeTable, small, smallTable)
		})
	}
}

func searchOnePage(t *testing.T, store *AnonDBStore, query *SearchDeviceQuery) *SearchDeviceQueryResult {
	t.Helper()
	result, err := store.SearchDevices(context.Background(), query)
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

func listAllDevices(t *testing.T, store *AnonDBStore) []*Device {
	t.Helper()
	from := time.Now().Add(-anonymousDeviceExpiration)
	to := time.Now().Add(time.Minute)
	devices, err := store.ListDevices(context.Background(), &from, &to)
	require.NoError(t, err)
	return devices
}

func measureDeviceRead(t *testing.T, sqlStore db.DB, store *AnonDBStore, devices, userAgentLen int, read func(t *testing.T, devices int)) uint64 {
	t.Helper()
	require.NoError(t, sqlStore.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.Exec("DELETE FROM anon_device")
		return err
	}))
	userAgent := strings.Repeat("a", userAgentLen)
	now := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < devices; i++ {
		err := store.CreateOrUpdateDevice(context.Background(), &Device{
			DeviceID:  fmt.Sprintf("device-%d", i),
			ClientIP:  "10.0.0.1",
			UserAgent: userAgent,
			UpdatedAt: now,
		})
		require.NoError(t, err)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	read(t, devices)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}
