package anonimpl

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/localcache"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/infra/usagestats"
	"github.com/grafana/grafana/pkg/services/anonymous/anonimpl/anonstore"
	"github.com/grafana/grafana/pkg/services/anonymous/validator"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/sqlstore/migrator"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Column widths from the anon_device migration. Values longer than these
// cannot be stored in device_id or user_agent on Postgres or MySQL.
const (
	maxDeviceIDLen  = 127
	maxUserAgentLen = 255
	forcedTagErrID  = "forced-tag-error"
)

// TestIntegrationAnonymousDeviceTagFailuresDoNotGrantSession is the spec for
// anonymous sign-in while a device limit is configured.
//
// A device id longer than the device_id column, a user agent longer than the
// user_agent column, or any other failure while tagging the device must not
// produce an anonymous identity, and must not be stored. Valid devices at the
// maximum column width still take a slot, and a later valid device is still
// rejected once that limit is full.
func TestIntegrationAnonymousDeviceTagFailuresDoNotGrantSession(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	store := db.InitTestDB(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	installForcedTaggingFailure(t, store)

	t.Run("device id longer than the column does not sign in or take a slot", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 1)
		clearAnonDevices(t, store)

		deviceID := strings.Repeat("d", maxDeviceIDLen+1)
		identity, err := h.signIn(t, deviceID, "browser")
		requireRejected(t, h, identity, err)
		require.Zero(t, h.deviceCount(t))
		require.NotContains(t, h.deviceIDs(t), deviceID)

		// The rejected tag must leave the only slot available for a real device.
		ok, err := h.signIn(t, "counted-device", "browser")
		require.NoError(t, err)
		require.NotNil(t, ok)
		require.Equal(t, int64(1), h.deviceCount(t))
	})

	t.Run("user agent longer than the column does not sign in or take a slot", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 1)
		clearAnonDevices(t, store)

		deviceID := "ua-too-long"
		userAgent := strings.Repeat("u", maxUserAgentLen+1)
		identity, err := h.signIn(t, deviceID, userAgent)
		requireRejected(t, h, identity, err)
		require.Zero(t, h.deviceCount(t))
		require.NotContains(t, h.deviceIDs(t), deviceID)
	})

	t.Run("repeated overlong device ids stay under the limit and never sign in", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 1)
		clearAnonDevices(t, store)

		const attempts = 5
		succeeded := 0
		for i := 0; i < attempts; i++ {
			deviceID := strings.Repeat(string(rune('a'+i)), maxDeviceIDLen+40)
			identity, err := h.signIn(t, deviceID, "browser")
			if err == nil || identity != nil {
				succeeded++
			}
		}
		if succeeded != 0 {
			t.Fatalf("%d of %d overlong device ids signed in; stored devices=%d ids=%v", succeeded, attempts, h.deviceCount(t), h.deviceIDs(t))
		}
		require.Zero(t, h.deviceCount(t))

		first, err := h.signIn(t, "first-real-device", "browser")
		require.NoError(t, err)
		require.NotNil(t, first)
		require.Equal(t, int64(1), h.deviceCount(t))

		second, err := h.signIn(t, "second-real-device", "browser")
		require.Error(t, err)
		require.Nil(t, second)
		require.ErrorIs(t, err, anonstore.ErrDeviceLimitReached)
		require.Equal(t, int64(1), h.deviceCount(t))
	})

	t.Run("overlong tags are still rejected after the device cap is full", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 1)
		clearAnonDevices(t, store)

		first, err := h.signIn(t, "occupies-the-only-slot", "browser")
		require.NoError(t, err)
		require.NotNil(t, first)

		longID, err := h.signIn(t, strings.Repeat("x", maxDeviceIDLen+1), "browser")
		requireRejected(t, h, longID, err)

		longUA, err := h.signIn(t, "new-device-long-ua", strings.Repeat("y", maxUserAgentLen+1))
		requireRejected(t, h, longUA, err)

		require.Equal(t, int64(1), h.deviceCount(t))
		require.Equal(t, []string{"occupies-the-only-slot"}, h.deviceIDs(t))
	})

	t.Run("maximum length device id and user agent still consume a slot", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 1)
		clearAnonDevices(t, store)

		deviceID := strings.Repeat("m", maxDeviceIDLen)
		userAgent := strings.Repeat("n", maxUserAgentLen)
		identity, err := h.signIn(t, deviceID, userAgent)
		require.NoError(t, err)
		require.NotNil(t, identity)
		require.Equal(t, int64(1), h.deviceCount(t))
		require.Equal(t, []string{deviceID}, h.deviceIDs(t))

		extra, err := h.signIn(t, "one-past-the-limit", "browser")
		require.Error(t, err)
		require.Nil(t, extra)
		require.ErrorIs(t, err, anonstore.ErrDeviceLimitReached)
	})

	t.Run("overlong device id is rejected even when no device limit is configured", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 0)
		clearAnonDevices(t, store)

		deviceID := strings.Repeat("z", maxDeviceIDLen+1)
		identity, err := h.signIn(t, deviceID, "browser")
		requireRejected(t, h, identity, err)
		require.Zero(t, h.deviceCount(t))
	})

	t.Run("tagging error other than the device limit does not sign in", func(t *testing.T) {
		h := newDeviceLimitHarness(t, store, 1)
		clearAnonDevices(t, store)

		identity, err := h.signIn(t, forcedTagErrID, "browser")
		requireRejected(t, h, identity, err)
		require.NotErrorIs(t, err, anonstore.ErrDeviceLimitReached)
		require.Zero(t, h.deviceCount(t))

		// A database error for one device must not consume the slot.
		ok, err := h.signIn(t, "after-forced-error", "browser")
		require.NoError(t, err)
		require.NotNil(t, ok)
		require.Equal(t, int64(1), h.deviceCount(t))
	})
}

func requireRejected(t *testing.T, h deviceLimitHarness, identity *authn.Identity, err error) {
	t.Helper()
	if err == nil || identity != nil {
		t.Fatalf("anonymous sign-in succeeded (err=%v identity=%v); stored devices=%d ids=%v", err, identity, h.deviceCount(t), h.deviceIDs(t))
	}
}

type deviceLimitHarness struct {
	anon *AnonDeviceService
	svc  authn.Service
}

func newDeviceLimitHarness(t *testing.T, store *sqlstore.SQLStore, deviceLimit int64) deviceLimitHarness {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.Anonymous.Enabled = true
	cfg.Anonymous.OrgName = "Main Org."
	cfg.Anonymous.OrgRole = "Viewer"
	cfg.Anonymous.DeviceLimit = deviceLimit

	anon := &AnonDeviceService{
		log:        log.NewNopLogger(),
		localCache: localcache.New(29*time.Minute, 15*time.Minute),
		anonStore:  anonstore.ProvideAnonDBStore(store, deviceLimit),
		cfg:        cfg,
		// Same implementation the server wires in: validation is a no-op.
		limitValidator: validator.ProvideAnonUserLimitValidator(),
	}
	client := &Anonymous{
		cfg: cfg,
		log: log.NewNopLogger(),
		orgService: &orgtest.FakeOrgService{ExpectedOrg: &org.Org{
			ID:   1,
			Name: cfg.Anonymous.OrgName,
		}},
		anonDeviceService: anon,
	}

	svc := authnimpl.ProvideService(cfg, tracing.InitializeTracerForTest(), nil, &usagestats.UsageStatsMock{}, nil, nil)
	svc.RegisterClient(client)
	return deviceLimitHarness{anon: anon, svc: svc}
}

// signIn sends the device id and user agent through net/http, then authenticates
// that server request with the anonymous client registered on the auth service.
func (h deviceLimitHarness) signIn(t *testing.T, deviceID, userAgent string) (*authn.Identity, error) {
	t.Helper()

	var captured *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.Clone(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/dashboards/uid/abc", nil)
	require.NoError(t, err)
	req.Header.Set(deviceIDHeader, deviceID)
	req.Header.Set("User-Agent", userAgent)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NotNil(t, captured)
	require.Equal(t, deviceID, captured.Header.Get(deviceIDHeader))
	require.Equal(t, userAgent, captured.UserAgent())

	return h.svc.Authenticate(context.Background(), &authn.Request{HTTPRequest: captured})
}

func (h deviceLimitHarness) deviceCount(t *testing.T) int64 {
	t.Helper()
	to := time.Now().Add(time.Minute)
	from := to.Add(-24 * time.Hour)
	count, err := h.anon.CountDevices(context.Background(), from, to)
	require.NoError(t, err)
	return count
}

func (h deviceLimitHarness) deviceIDs(t *testing.T) []string {
	t.Helper()
	devices, err := h.anon.ListDevices(context.Background(), nil, nil)
	require.NoError(t, err)
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.DeviceID)
	}
	return ids
}

func clearAnonDevices(t *testing.T, store *sqlstore.SQLStore) {
	t.Helper()
	err := store.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		_, err := sess.Exec("DELETE FROM anon_device")
		return err
	})
	require.NoError(t, err)
}

// installForcedTaggingFailure makes the database reject one specific device id.
// The value fits in the column, so this is a tagging failure other than the
// device-limit error and other than a value that is too wide for the column.
func installForcedTaggingFailure(t *testing.T, store *sqlstore.SQLStore) {
	t.Helper()

	var statements []string
	switch store.GetDBType() {
	case migrator.Postgres:
		statements = []string{
			`CREATE OR REPLACE FUNCTION anon_device_force_error() RETURNS trigger AS $$
BEGIN
  IF NEW.device_id = 'forced-tag-error' THEN
    RAISE EXCEPTION 'forced tagging failure';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql`,
			`DROP TRIGGER IF EXISTS anon_device_force_error_insert ON anon_device`,
			`DROP TRIGGER IF EXISTS anon_device_force_error_update ON anon_device`,
			`CREATE TRIGGER anon_device_force_error_insert
BEFORE INSERT ON anon_device
FOR EACH ROW EXECUTE FUNCTION anon_device_force_error()`,
			`CREATE TRIGGER anon_device_force_error_update
BEFORE UPDATE ON anon_device
FOR EACH ROW EXECUTE FUNCTION anon_device_force_error()`,
		}
	case migrator.MySQL:
		statements = []string{
			`DROP TRIGGER IF EXISTS anon_device_force_error_insert`,
			`DROP TRIGGER IF EXISTS anon_device_force_error_update`,
			`CREATE TRIGGER anon_device_force_error_insert
BEFORE INSERT ON anon_device
FOR EACH ROW
BEGIN
  IF NEW.device_id = 'forced-tag-error' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'forced tagging failure';
  END IF;
END`,
			`CREATE TRIGGER anon_device_force_error_update
BEFORE UPDATE ON anon_device
FOR EACH ROW
BEGIN
  IF NEW.device_id = 'forced-tag-error' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'forced tagging failure';
  END IF;
END`,
		}
	case migrator.SQLite:
		statements = []string{
			`DROP TRIGGER IF EXISTS anon_device_force_error_insert`,
			`DROP TRIGGER IF EXISTS anon_device_force_error_update`,
			`CREATE TRIGGER anon_device_force_error_insert
BEFORE INSERT ON anon_device
WHEN NEW.device_id = 'forced-tag-error'
BEGIN
SELECT RAISE(ABORT, 'forced tagging failure');
END`,
			`CREATE TRIGGER anon_device_force_error_update
BEFORE UPDATE ON anon_device
WHEN NEW.device_id = 'forced-tag-error'
BEGIN
SELECT RAISE(ABORT, 'forced tagging failure');
END`,
		}
	default:
		t.Fatalf("unsupported database type %s", store.GetDBType())
	}

	err := store.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		for _, statement := range statements {
			if _, err := sess.Exec(statement); err != nil {
				return err
			}
		}
		return nil
	})
	require.NoError(t, err)
}
