package clients_test

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattemptimpl"
	"github.com/grafana/grafana/pkg/services/org/orgtest"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Shipped brute-force defaults from conf/defaults.ini, loaded in pkg/setting/setting.go.
// Username protection is on, IP protection is off, and the budget is five attempts.
const (
	shippedMaxLoginAttempts = 5
	placeholderPassword     = "placeholder-password"
	placeholderWrong        = "placeholder-wrong"
	attackerAddr            = "203.0.113.50:443"
)

// identifierLockout is the password-login path an unauthenticated caller hits:
// form (POST /login) and basic auth, the shared password client, the Grafana
// password client, the user store, and the login-attempt store.
type identifierLockout struct {
	attempts *loginattemptimpl.Service
	form     *clients.Form
	basic    *clients.Basic
	userID   string
	login    string
	email    string
}

func TestIntegrationIdentifierLockout_FormSharesBudgetAcrossLoginAndEmail(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := newIdentifierLockout(t, "lockout-subject", "lockout-subject@example.com")

	loginIdentity, err := h.attempt(t, h.form, h.login, placeholderPassword)
	require.NoError(t, err)
	require.Equal(t, h.userID, loginIdentity.ID)

	emailIdentity, err := h.attempt(t, h.form, h.email, placeholderPassword)
	require.NoError(t, err)
	require.Equal(t, h.userID, emailIdentity.ID)

	h.spendBudget(t, h.form, h.login)

	identity, err := h.attempt(t, h.form, h.login, placeholderPassword)
	require.Error(t, err)
	require.Nil(t, identity)

	identity, err = h.attempt(t, h.form, h.email, placeholderPassword)
	require.Error(t, err, "correct password on the account email authenticated after the login identifier had spent the attempt budget")
	require.Nil(t, identity)
}

func TestIntegrationIdentifierLockout_BasicSharesBudgetAcrossLoginAndEmail(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := newIdentifierLockout(t, "basic-lockout-subject", "basic-lockout-subject@example.com")

	h.spendBudget(t, h.basic, h.email)

	identity, err := h.attempt(t, h.basic, h.login, placeholderPassword)
	require.Error(t, err, "correct password on the account login authenticated after the email identifier had spent the attempt budget")
	require.Nil(t, identity)
}

func TestIntegrationIdentifierLockout_LoginContainingAtSharesBudget(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	// A login that itself contains "@" is looked up as an email first, misses,
	// then matches the login column. It still authenticates the same account
	// as the real email, so both strings have to share one budget.
	h := newIdentifierLockout(t, "lockout-subject@example.net", "lockout-subject@example.com")

	h.spendBudget(t, h.form, h.login)

	identity, err := h.attempt(t, h.form, h.email, placeholderPassword)
	require.Error(t, err)
	require.Nil(t, identity)
}

func TestIntegrationIdentifierLockout_SplitAttemptsShareOneBudget(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := newIdentifierLockout(t, "split-lockout-subject", "split-lockout-subject@example.com")

	// Neither identifier reaches the limit on its own. Together they do.
	for range shippedMaxLoginAttempts - 1 {
		identity, err := h.attempt(t, h.form, h.login, placeholderWrong)
		require.Error(t, err)
		require.Nil(t, identity)
	}
	identity, err := h.attempt(t, h.basic, h.email, placeholderWrong)
	require.Error(t, err)
	require.Nil(t, identity)

	identity, err = h.attempt(t, h.form, h.login, placeholderPassword)
	require.Error(t, err, "correct password authenticated on the login after login and email attempts together spent the budget")
	require.Nil(t, identity)

	identity, err = h.attempt(t, h.basic, h.email, placeholderPassword)
	require.Error(t, err, "correct password authenticated on the email after login and email attempts together spent the budget")
	require.Nil(t, identity)
}

func TestIntegrationIdentifierLockout_ResetByLoginClearsAttemptsFromEitherIdentifier(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := newIdentifierLockout(t, "reset-lockout-subject", "reset-lockout-subject@example.com")

	h.spendBudget(t, h.form, h.email)

	identity, err := h.attempt(t, h.form, h.email, placeholderPassword)
	require.Error(t, err)
	require.Nil(t, identity)

	// Password reset and admin password update both call Reset with the
	// account login, including when the failed attempts were submitted as the email.
	require.NoError(t, h.attempts.Reset(context.Background(), h.login))

	identity, err = h.attempt(t, h.basic, h.email, placeholderPassword)
	require.NoError(t, err)
	require.NotNil(t, identity)
	require.Equal(t, h.userID, identity.ID)
}

func TestIntegrationIdentifierLockout_SeparateAccountsDoNotShareBudget(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	cfg, attempts, users := newLockoutServices(t)
	first := createLockoutAccount(t, cfg, attempts, users, "first-lockout-subject", "first-lockout-subject@example.com")
	second := createLockoutAccount(t, cfg, attempts, users, "second-lockout-subject", "second-lockout-subject@example.com")

	first.spendBudget(t, first.form, first.login)

	identity, err := second.attempt(t, second.form, second.login, placeholderPassword)
	require.NoError(t, err)
	require.Equal(t, second.userID, identity.ID)
}

type passwordEntry interface {
	Authenticate(ctx context.Context, r *authn.Request) (*authn.Identity, error)
}

func (h *identifierLockout) attempt(t *testing.T, entry passwordEntry, identifier, password string) (*authn.Identity, error) {
	t.Helper()

	var (
		req *http.Request
		err error
	)
	switch entry.(type) {
	case *clients.Basic:
		req, err = http.NewRequest(http.MethodGet, "http://grafana.example/api/user", nil)
		require.NoError(t, err)
		req.SetBasicAuth(identifier, password)
	default:
		body := fmt.Sprintf(`{"user":%q,"password":%q}`, identifier, password)
		req, err = http.NewRequest(http.MethodPost, "http://grafana.example/login", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
	}
	req.RemoteAddr = attackerAddr

	return entry.Authenticate(context.Background(), &authn.Request{HTTPRequest: req})
}

func (h *identifierLockout) spendBudget(t *testing.T, entry passwordEntry, identifier string) {
	t.Helper()

	for range shippedMaxLoginAttempts {
		identity, err := h.attempt(t, entry, identifier, placeholderWrong)
		require.Error(t, err)
		require.Nil(t, identity)
	}
}

func newIdentifierLockout(t *testing.T, login, email string) *identifierLockout {
	t.Helper()

	cfg, attempts, users := newLockoutServices(t)
	return createLockoutAccount(t, cfg, attempts, users, login, email)
}

func newLockoutServices(t *testing.T) (*setting.Cfg, *loginattemptimpl.Service, user.Service) {
	t.Helper()

	cfg := setting.NewCfg()
	applyShippedLockoutDefaults(cfg)
	store := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))

	users, err := userimpl.NewLegacyService(
		legacysql.NewDatabaseProvider(store),
		orgtest.NewOrgServiceFake(),
		cfg,
		nil,
		nil,
		tracing.InitializeTracerForTest(),
		quotatest.New(false, nil),
		supportbundlestest.NewFakeBundleService(),
	)
	require.NoError(t, err)

	attempts := loginattemptimpl.ProvideService(store, cfg, nil)
	return cfg, attempts, users
}

func createLockoutAccount(t *testing.T, cfg *setting.Cfg, attempts *loginattemptimpl.Service, users user.Service, login, email string) *identifierLockout {
	t.Helper()

	require.NotEqual(t, strings.ToLower(login), strings.ToLower(email))

	created, err := users.Create(context.Background(), &user.CreateUserCommand{
		Login:        login,
		Email:        email,
		Password:     user.Password(placeholderPassword),
		SkipOrgSetup: true,
	})
	require.NoError(t, err)

	tracer := tracing.InitializeTracerForTest()
	passwordClient := clients.ProvidePassword(attempts, tracer, clients.ProvideGrafana(cfg, users, tracer))
	return &identifierLockout{
		attempts: attempts,
		form:     clients.ProvideForm(passwordClient),
		basic:    clients.ProvideBasic(passwordClient),
		userID:   strconv.FormatInt(created.ID, 10),
		login:    strings.ToLower(login),
		email:    strings.ToLower(email),
	}
}

func applyShippedLockoutDefaults(cfg *setting.Cfg) {
	cfg.DisableBruteForceLoginProtection = false
	cfg.BruteForceLoginProtectionMaxAttempts = shippedMaxLoginAttempts
	cfg.DisableUsernameLoginProtection = false
	cfg.DisableIPAddressLoginProtection = true
	cfg.DisableLogin = false
	cfg.DisableLoginForm = false
	cfg.BasicAuthEnabled = true
	cfg.BasicAuthStrongPasswordPolicy = false
}
