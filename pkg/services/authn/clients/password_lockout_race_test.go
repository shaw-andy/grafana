package clients

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
)

// shippedMaxAttempts is security.brute_force_login_protection_max_attempts.
const shippedMaxAttempts = 5

// overlappingBurst is larger than the configured limit so a lockout that only
// works when attempts do not overlap cannot satisfy the test.
const overlappingBurst = 20

// TestOverlappingFormLoginsStayWithinUsernameAttemptLimit sends many login-form
// attempts for one username at the same time. Password verification for an
// existing user runs before the failure is stored, so every attempt that
// passed the pre-insert count is a real guess. The number of guesses must not
// exceed the configured limit.
func TestOverlappingFormLoginsStayWithinUsernameAttemptLimit(t *testing.T) {
	guesses, compared := overlappingGuesses(t, shippedLockoutConfig(), overlappingBurst, func(i int) *authn.Request {
		return formLoginRequest(t, "lockout-target", fmt.Sprintf("incorrect-%d", i))
	}, authenticateForm)
	require.Positive(t, guesses)
	require.LessOrEqualf(t, guesses, shippedMaxAttempts, "form login compared %d passwords (hash checks %d) before recording failures; limit is %d", guesses, compared, shippedMaxAttempts)
	require.Equal(t, guesses, compared, "attempts that passed the lockout must reach password comparison")
}

// TestOverlappingBasicLoginsStayWithinUsernameAttemptLimit is the same race
// through HTTP basic authentication, which is enabled in the shipped defaults.
func TestOverlappingBasicLoginsStayWithinUsernameAttemptLimit(t *testing.T) {
	guesses, compared := overlappingGuesses(t, shippedLockoutConfig(), overlappingBurst, func(i int) *authn.Request {
		return basicLoginRequest(t, "lockout-target", fmt.Sprintf("incorrect-%d", i))
	}, authenticateBasic)
	require.Positive(t, guesses)
	require.LessOrEqualf(t, guesses, shippedMaxAttempts, "basic auth compared %d passwords (hash checks %d) before recording failures; limit is %d", guesses, compared, shippedMaxAttempts)
	require.Equal(t, guesses, compared, "attempts that passed the lockout must reach password comparison")
}

// TestOverlappingBasicLoginsStayWithinIPAttemptLimit covers the IP counter.
// It uses the same check-then-record sequence as the username counter.
// Username protection is turned off so only the IP counter can reject a guess.
func TestOverlappingBasicLoginsStayWithinIPAttemptLimit(t *testing.T) {
	cfg := shippedLockoutConfig()
	cfg.DisableUsernameLoginProtection = true
	cfg.DisableIPAddressLoginProtection = false

	guesses, compared := overlappingGuesses(t, cfg, overlappingBurst, func(i int) *authn.Request {
		// Distinct usernames, one client address: the IP counter is the limit.
		username := fmt.Sprintf("lockout-target-%d", i)
		return basicLoginRequest(t, username, fmt.Sprintf("incorrect-%d", i))
	}, authenticateBasic)
	require.Positive(t, guesses)
	require.LessOrEqualf(t, guesses, shippedMaxAttempts, "one address compared %d passwords (hash checks %d) before recording failures; limit is %d", guesses, compared, shippedMaxAttempts)
	require.Equal(t, guesses, compared, "attempts that passed the lockout must reach password comparison")
}

// TestSequentialFormLoginsStopAtUsernameAttemptLimit checks the limit when
// attempts do not overlap, so a change that only delays the counter still has
// to enforce it for a single client.
func TestSequentialFormLoginsStopAtUsernameAttemptLimit(t *testing.T) {
	cfg := shippedLockoutConfig()
	gate, password := newPasswordLogin(t, cfg)
	gate.hold.Store(false)

	for i := 0; i < shippedMaxAttempts+1; i++ {
		_, err := authenticateForm(context.Background(), password, formLoginRequest(t, "lockout-target", fmt.Sprintf("incorrect-%d", i)))
		require.Error(t, err)
	}

	require.Equal(t, int32(shippedMaxAttempts), gate.entered.Load())
	require.Equal(t, int32(shippedMaxAttempts), gate.compared.Load())
}

// shippedLockoutConfig matches the security and auth defaults: brute-force
// protection on, five attempts, username protection on, IP protection off.
func shippedLockoutConfig() *setting.Cfg {
	cfg := setting.NewCfg()
	cfg.DisableBruteForceLoginProtection = false
	cfg.BruteForceLoginProtectionMaxAttempts = shippedMaxAttempts
	cfg.DisableUsernameLoginProtection = false
	cfg.DisableIPAddressLoginProtection = true
	return cfg
}

type loginFunc func(ctx context.Context, password *Password, r *authn.Request) (*authn.Identity, error)

func authenticateForm(ctx context.Context, password *Password, r *authn.Request) (*authn.Identity, error) {
	return ProvideForm(password).Authenticate(ctx, r)
}

func authenticateBasic(ctx context.Context, password *Password, r *authn.Request) (*authn.Identity, error) {
	return ProvideBasic(password).Authenticate(ctx, r)
}

// overlappingPasswordClient is the password client Password calls after it
// reads the attempt count and before it inserts the failure. Holding the call
// open keeps that insert from landing, which is the window a second count read
// would still observe.
type overlappingPasswordClient struct {
	inner    authn.PasswordClient
	hold     atomic.Bool
	entered  atomic.Int32
	compared atomic.Int32
	release  chan struct{}
}

func (c *overlappingPasswordClient) AuthenticatePassword(ctx context.Context, r *authn.Request, username, password string) (*authn.Identity, error) {
	c.entered.Add(1)
	if c.hold.Load() {
		<-c.release
	}
	identity, err := c.inner.AuthenticatePassword(ctx, r, username, password)
	if err != nil || identity == nil {
		c.compared.Add(1)
	}
	return identity, err
}

func newPasswordLogin(t *testing.T, cfg *setting.Cfg) (*overlappingPasswordClient, *Password) {
	t.Helper()

	store := db.NewTestStore(t)
	attempts := loginattemptimpl.ProvideService(store, cfg, nil)
	tracer := tracing.InitializeTracerForTest()

	// Stored hash is a placeholder. Every guess is wrong, and comparison still
	// runs EncodePassword the way a real account does.
	users := &usertest.FakeUserService{
		ExpectedUser: &user.User{
			ID:       1,
			Login:    "lockout-target",
			Password: "stored-hash-placeholder",
			Salt:     "testsalt",
		},
	}
	grafana := ProvideGrafana(cfg, users, tracer)
	gate := &overlappingPasswordClient{
		inner:   grafana,
		release: make(chan struct{}),
	}
	gate.hold.Store(true)
	return gate, ProvidePassword(attempts, tracer, gate)
}

func overlappingGuesses(t *testing.T, cfg *setting.Cfg, burst int, request func(i int) *authn.Request, login loginFunc) (int, int) {
	t.Helper()

	gate, password := newPasswordLogin(t, cfg)
	ctx := context.Background()

	var wg sync.WaitGroup
	var finished atomic.Int32
	errs := make([]error, burst)

	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer finished.Add(1)
			_, errs[i] = login(ctx, password, request(i))
		}(i)
	}

	settled := false
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		entered := int(gate.entered.Load())
		done := int(finished.Load())
		// Every request has either reached password verification or returned
		// without it. The ones inside verification are still held, so no
		// failure row has been inserted yet.
		if entered == burst || entered+done == burst {
			settled = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Snapshot while the overlapped attempts are still held inside password
	// verification, before Password inserts the failure rows.
	guesses := int(gate.entered.Load())
	close(gate.release)
	wg.Wait()
	compared := int(gate.compared.Load())

	if !settled {
		t.Fatalf("timed out waiting for overlapping logins: reached password verification %d, finished %d, burst %d, first error %v", guesses, finished.Load(), burst, errs[0])
	}

	for i, err := range errs {
		require.Errorf(t, err, "login %d succeeded", i)
		if !attemptRejectedOrFailed(err) {
			t.Fatalf("login %d failed for an unexpected reason: %v", i, err)
		}
	}

	// Once the overlapped attempts have recorded their failures, another guess
	// must not reach password comparison.
	gate.hold.Store(false)
	enteredBefore := gate.entered.Load()
	comparedBefore := gate.compared.Load()
	_, err := login(ctx, password, request(burst))
	require.Error(t, err)
	require.Equalf(t, enteredBefore, gate.entered.Load(), "a guess after the overlapped attempts were recorded still reached password verification: %v", err)
	require.Equal(t, comparedBefore, gate.compared.Load())

	return guesses, compared
}

func attemptRejectedOrFailed(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "temporarily blocked") || strings.Contains(msg, "failed to authenticate identity")
}

func formLoginRequest(t *testing.T, username, password string) *authn.Request {
	t.Helper()
	body := fmt.Sprintf(`{"user":%q,"password":%q}`, username, password)
	req, err := http.NewRequest(http.MethodPost, "http://grafana.local/login", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.10:443"
	return &authn.Request{HTTPRequest: req}
}

func basicLoginRequest(t *testing.T, username, password string) *authn.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://grafana.local/api/user", nil)
	require.NoError(t, err)
	req.SetBasicAuth(username, password)
	req.RemoteAddr = "198.51.100.10:443"
	return &authn.Request{HTTPRequest: req}
}
