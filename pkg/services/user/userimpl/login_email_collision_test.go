package userimpl

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// These tests specify the identifier collision between the user.login and user.email
// columns. They fail while a sign-in name that contains "@" is resolved from the email
// column before the login column, and while create/update accept an email that is
// already another user's login (or a login that is already another user's email).

const (
	// Obvious placeholders. They are not credentials from any deployment.
	collisionVictimPassword   = "placeholder-victim"
	collisionAttackerPassword = "placeholder-attacker"
)

func TestIntegrationLoginEmailIdentifierCollision(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	svc, ss, cfg := newCollisionUserService(t)
	ctx := context.Background()

	t.Run("profile update rejects an email that is another user's login", func(t *testing.T) {
		victim := createCollisionUser(t, svc, "victim-update@example.com", "victim-update@example.com", collisionVictimPassword)
		// Changing only the contact email leaves the email-shaped login in place.
		// The profile form submits the existing login together with the new email.
		require.NoError(t, svc.Update(ctx, &user.UpdateUserCommand{
			UserID: victim.ID,
			Login:  victim.Login,
			Email:  "victim-update.contact@example.com",
			Name:   "Victim",
		}))

		attacker := createCollisionUser(t, svc, "attacker-update", "attacker-update@example.com", collisionAttackerPassword)
		err := svc.Update(ctx, &user.UpdateUserCommand{
			UserID: attacker.ID,
			Login:  attacker.Login,
			Email:  "Victim-Update@example.com",
			Name:   "Attacker",
		})
		require.ErrorIs(t, err, user.ErrUserAlreadyExists)

		stored, getErr := svc.GetByID(ctx, &user.GetUserByIDQuery{ID: attacker.ID})
		require.NoError(t, getErr)
		require.Equal(t, "attacker-update@example.com", stored.Email)
		require.Equal(t, "attacker-update", stored.Login)
	})

	t.Run("profile update rejects a login that is another user's email", func(t *testing.T) {
		victim := createCollisionUser(t, svc, "victim-login", "victim-login.contact@example.com", collisionVictimPassword)
		attacker := createCollisionUser(t, svc, "attacker-login", "attacker-login@example.com", collisionAttackerPassword)

		err := svc.Update(ctx, &user.UpdateUserCommand{
			UserID: attacker.ID,
			Login:  "victim-login.contact@example.com",
			Email:  attacker.Email,
			Name:   "Attacker",
		})
		require.ErrorIs(t, err, user.ErrUserAlreadyExists)

		stored, getErr := svc.GetByID(ctx, &user.GetUserByIDQuery{ID: attacker.ID})
		require.NoError(t, getErr)
		require.Equal(t, "attacker-login", stored.Login)
		require.Equal(t, "attacker-login@example.com", stored.Email)
		require.Equal(t, victim.ID, mustUserByLogin(t, svc, "victim-login").ID)
	})

	t.Run("create rejects an email that is another user's login", func(t *testing.T) {
		victim := createCollisionUser(t, svc, "victim-create@example.com", "victim-create@example.com", collisionVictimPassword)
		require.NoError(t, svc.Update(ctx, &user.UpdateUserCommand{
			UserID: victim.ID,
			Login:  "victim-create@example.com",
			Email:  "victim-create.contact@example.com",
			Name:   "Victim",
		}))

		_, err := svc.Create(ctx, &user.CreateUserCommand{
			Login:    "attacker-create",
			Email:    "victim-create@example.com",
			Name:     "Attacker",
			OrgName:  "org-attacker-create",
			Password: user.Password(collisionAttackerPassword),
		})
		require.ErrorIs(t, err, user.ErrUserAlreadyExists)
		_, getErr := svc.GetByLogin(ctx, &user.GetUserByLoginQuery{LoginOrEmail: "attacker-create"})
		require.ErrorIs(t, getErr, user.ErrUserNotFound)
	})

	t.Run("create rejects a login that is another user's email", func(t *testing.T) {
		createCollisionUser(t, svc, "victim-create-login", "victim-create-login@example.com", collisionVictimPassword)

		_, err := svc.Create(ctx, &user.CreateUserCommand{
			Login:    "victim-create-login@example.com",
			Email:    "attacker-create-login@example.com",
			Name:     "Attacker",
			OrgName:  "org-attacker-create-login",
			Password: user.Password(collisionAttackerPassword),
		})
		require.ErrorIs(t, err, user.ErrUserAlreadyExists)
		_, getErr := svc.GetByEmail(ctx, &user.GetUserByEmailQuery{Email: "attacker-create-login@example.com"})
		require.ErrorIs(t, getErr, user.ErrUserNotFound)
	})

	t.Run("password sign-in keeps the login owner when another user's email matches it", func(t *testing.T) {
		insertCollisionUser(t, ss, "victim-auth.contact@example.com", "victim-auth@example.com", collisionVictimPassword)
		insertCollisionUser(t, ss, "victim-auth@example.com", "attacker-auth", collisionAttackerPassword)

		victim := mustUserByEmail(t, svc, "victim-auth.contact@example.com")
		attacker := mustUserByLogin(t, svc, "attacker-auth")
		require.NotEqual(t, victim.ID, attacker.ID)
		require.Equal(t, "victim-auth@example.com", attacker.Email)
		require.Equal(t, "victim-auth@example.com", victim.Login)

		grafanaClient := clients.ProvideGrafana(cfg, svc, tracing.InitializeTracerForTest())
		formClient := clients.ProvideForm(grafanaClient)
		basicClient := clients.ProvideBasic(grafanaClient)

		// The contact address belongs only to the victim, so this signs that account in.
		contact, err := authenticateForm(t, formClient, "victim-auth.contact@example.com", collisionVictimPassword)
		require.NoError(t, err)
		require.Equal(t, strconv.FormatInt(victim.ID, 10), contact.ID)

		// The login form and basic authentication both reach the same password client.
		attackerForm, attackerFormErr := authenticateForm(t, formClient, "victim-auth@example.com", collisionAttackerPassword)
		if attackerFormErr == nil {
			require.NotEqual(t, strconv.FormatInt(attacker.ID, 10), attackerForm.ID)
		}
		require.Error(t, attackerFormErr)

		victimForm, err := authenticateForm(t, formClient, "victim-auth@example.com", collisionVictimPassword)
		require.NoError(t, err)
		require.Equal(t, strconv.FormatInt(victim.ID, 10), victimForm.ID)

		victimBasic, err := authenticateBasic(t, basicClient, "victim-auth@example.com", collisionVictimPassword)
		require.NoError(t, err)
		require.Equal(t, strconv.FormatInt(victim.ID, 10), victimBasic.ID)

		_, attackerBasicErr := authenticateBasic(t, basicClient, "Victim-Auth@example.com", collisionAttackerPassword)
		require.Error(t, attackerBasicErr)

		// Password reset resolves the same identifier as password sign-in.
		resetUser, err := svc.GetByLoginWithPassword(ctx, &user.GetUserByLoginQuery{LoginOrEmail: "victim-auth@example.com"})
		require.NoError(t, err)
		require.Equal(t, victim.ID, resetUser.ID)
		require.Equal(t, victim.Email, resetUser.Email)
	})
}

func newCollisionUserService(t *testing.T) (*Service, *sqlstore.SQLStore, *setting.Cfg) {
	t.Helper()

	ss, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	require.False(t, cfg.Smtp.Enabled)
	require.False(t, cfg.VerifyEmailEnabled)

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(ss), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(ss), cfg, quotaService)
	require.NoError(t, err)
	svc, err := ProvideService(
		legacysql.NewDatabaseProvider(ss), orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	return svc, ss, cfg
}

func createCollisionUser(t *testing.T, svc *Service, login, email, password string) *user.User {
	t.Helper()

	created, err := svc.Create(context.Background(), &user.CreateUserCommand{
		Login:    login,
		Email:    email,
		Name:     login,
		OrgName:  "org-" + login,
		Password: user.Password(password),
	})
	require.NoError(t, err)
	return created
}

func insertCollisionUser(t *testing.T, ss *sqlstore.SQLStore, email, login, password string) {
	t.Helper()

	// Plant the two rows directly. A later write-side check must not be able to
	// hide a lookup that still prefers the email column over the owned login.
	salt := "fixture-salt"
	hashed, err := util.EncodePassword(password, salt)
	require.NoError(t, err)

	err = ss.WithDbSession(context.Background(), func(sess *sqlstore.DBSession) error {
		rawSQL := fmt.Sprintf(
			"INSERT INTO %s (email, login, password, salt, rands, org_id, version, is_admin, is_service_account, created, updated) VALUES (?,?,?,?,?,?,0,%s,%s,?,?)",
			ss.Quote("user"),
			ss.GetDialect().BooleanStr(false),
			ss.GetDialect().BooleanStr(false),
		)
		now := time.Now()
		_, execErr := sess.Exec(rawSQL, email, login, hashed, salt, "0123456789", int64(1), now, now)
		return execErr
	})
	require.NoError(t, err)
}

func mustUserByEmail(t *testing.T, svc *Service, email string) *user.User {
	t.Helper()
	usr, err := svc.GetByEmail(context.Background(), &user.GetUserByEmailQuery{Email: email})
	require.NoError(t, err)
	return usr
}

func mustUserByLogin(t *testing.T, svc *Service, login string) *user.User {
	t.Helper()
	usr, err := svc.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: login})
	require.NoError(t, err)
	return usr
}

func authenticateForm(t *testing.T, client *clients.Form, username, password string) (*authn.Identity, error) {
	t.Helper()

	body := bytes.NewBufferString(fmt.Sprintf(`{"user":%q,"password":%q}`, username, password))
	req := httptest.NewRequest(http.MethodPost, "/login", body)
	req.Header.Set("Content-Type", "application/json")
	return client.Authenticate(context.Background(), &authn.Request{HTTPRequest: req, OrgID: 1})
}

func authenticateBasic(t *testing.T, client *clients.Basic, username, password string) (*authn.Identity, error) {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/api/user", nil)
	req.SetBasicAuth(username, password)
	return client.Authenticate(context.Background(), &authn.Request{HTTPRequest: req, OrgID: 1})
}
