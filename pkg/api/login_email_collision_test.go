package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/util/testutil"
)

// Obvious placeholders. They are not credentials from any deployment.
const collisionAPIPassword = "placeholder-profile"

func TestIntegrationUpdateSignedInUserEmailCannotShadowLogin(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	ss, cfg := db.InitTestDBWithCfg(t) //nolint:staticcheck // legacy shared-DB test setup; migrate to NewTestStore
	// Shipped defaults: verification runs only when SMTP and verify_email_enabled are both on.
	require.False(t, cfg.Smtp.Enabled)
	require.False(t, cfg.VerifyEmailEnabled)

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(ss), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(ss), cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(ss), orgService, cfg, nil, nil, tracing.InitializeTracerForTest(),
		quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	ctx := context.Background()
	victim, err := userService.Create(ctx, &user.CreateUserCommand{
		Login:    "victim-api@example.com",
		Email:    "victim-api@example.com",
		Name:     "Victim",
		Password: user.Password(collisionAPIPassword),
	})
	require.NoError(t, err)
	require.NoError(t, userService.Update(ctx, &user.UpdateUserCommand{
		UserID: victim.ID,
		Login:  "victim-api@example.com",
		Email:  "victim-api.contact@example.com",
		Name:   "Victim",
	}))

	attacker, err := userService.Create(ctx, &user.CreateUserCommand{
		Login:    "attacker-api",
		Email:    "attacker-api@example.com",
		Name:     "Attacker",
		Password: user.Password(collisionAPIPassword),
	})
	require.NoError(t, err)

	// Local users have no external auth info. PUT /api/user calls handleUpdateUser
	// for whichever signed-in user is on the request.
	hs := &HTTPServer{
		Cfg:         cfg,
		userService: userService,
		authInfoService: &authinfotest.FakeService{
			ExpectedError: user.ErrUserNotFound,
		},
	}

	resp := hs.handleUpdateUser(ctx, user.UpdateUserCommand{
		UserID: attacker.ID,
		Login:  "attacker-api",
		Email:  "victim-api@example.com",
		Name:   "Attacker",
	})
	require.Equal(t, http.StatusConflict, resp.Status())

	stored, err := userService.GetByID(ctx, &user.GetUserByIDQuery{ID: attacker.ID})
	require.NoError(t, err)
	require.Equal(t, "attacker-api@example.com", stored.Email)
	require.Equal(t, "attacker-api", stored.Login)
}
