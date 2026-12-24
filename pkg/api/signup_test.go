package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/events"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/temp_user/tempuserimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util/testutil"
	"github.com/grafana/grafana/pkg/web/webtest"
)

func TestIntegrationSignUpRepeatedForSameMailbox(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	cfg := setting.NewCfg()
	cfg.AllowUserSignUp = true
	cfg.VerifyEmailEnabled = true
	sqlStore := db.NewTestStore(t, db.WithCfg(cfg))

	eventBus := bus.ProvideBus(tracing.InitializeTracerForTest())
	signUpsStarted := map[string]int{}
	eventBus.AddEventListener(func(_ context.Context, e *events.SignUpStarted) error {
		signUpsStarted[strings.ToLower(e.Email)]++
		return nil
	})

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.log = log.NewNopLogger()
		hs.bus = eventBus
		hs.userService = &usertest.FakeUserService{ExpectedError: user.ErrUserNotFound}
		hs.tempUserService = tempuserimpl.ProvideService(sqlStore, cfg)
	})

	signUp := func(email, clientIP string) {
		req := server.NewPostRequest("/api/user/signup", strings.NewReader(`{"email":"`+email+`"}`))
		req.Header.Set("X-Real-IP", clientIP)
		res, err := server.SendJSON(webtest.RequestWithSignedInUser(req, &user.SignedInUser{}))
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, http.StatusOK, res.StatusCode, email)
	}

	signUp("user@example.com", "203.0.113.10")
	signUp("user@example.com", "203.0.113.11")
	signUp("User@Example.com", "203.0.113.12")
	signUp("user+alias@example.com", "198.51.100.13")
	signUp("other@example.com", "203.0.113.10")

	require.Equal(t, map[string]int{"user@example.com": 1, "other@example.com": 1}, signUpsStarted)
}
