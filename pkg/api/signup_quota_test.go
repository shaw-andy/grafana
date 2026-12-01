package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/routing"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/middleware/csrf"
	"github.com/grafana/grafana/pkg/services/accesscontrol/acimpl"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/licensing"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/searchusers"
	"github.com/grafana/grafana/pkg/services/sqlstore"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	tempuser "github.com/grafana/grafana/pkg/services/temp_user"
	"github.com/grafana/grafana/pkg/services/temp_user/tempuserimpl"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/web/webtest"
)

// placeholderPassword is a fake password used only to satisfy signup form validation.
const placeholderPassword = "placeholder-password"

// signupQuotaFixture is a Grafana HTTP API with quotas enabled, local sign-up
// allowed, email verification left off, and auto-assignment pointed at one
// organization. A second organization is left empty so a quota check against
// the wrong organization does not look like enforcement.
type signupQuotaFixture struct {
	cfg       *setting.Cfg
	server    *webtest.Server
	quotaSvc  quota.Service
	userSvc   user.Service
	orgSvc    org.Service
	tempUsers tempuser.Service
	autoOrgID int64
	spareOrg  int64
}

func newSignupQuotaFixture(t *testing.T, orgUserLimit, globalUserLimit int64) *signupQuotaFixture {
	t.Helper()

	cfg := setting.NewCfg()
	cfg.AllowUserSignUp = true
	cfg.VerifyEmailEnabled = false
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgRole = string(org.RoleViewer)
	cfg.LoginCookieName = "grafana_session"
	cfg.Quota = setting.QuotaSettings{
		Enabled: true,
		Org:     setting.OrgQuota{User: orgUserLimit},
		User:    setting.UserQuota{Org: -1},
		Global: setting.GlobalQuota{
			User: globalUserLimit,
			Org:  -1,
		},
	}

	sqlStore := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))
	tracer := tracing.InitializeTracerForTest()
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaSvc := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(sqlStore), cfgProvider)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgSvc, cfg, nil, nil, tracer,
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)

	ctx := context.Background()
	autoOrg, err := orgSvc.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "Main Org."})
	require.NoError(t, err)
	cfg.AutoAssignOrgId = int(autoOrg.ID)

	spare, err := orgSvc.CreateWithMember(ctx, &org.CreateOrgCommand{Name: "Spare Org"})
	require.NoError(t, err)

	hs := &HTTPServer{
		RouteRegister:      routing.NewRouteRegister(),
		License:            &licensing.OSSLicensingService{},
		Features:           featuremgmt.WithFeatures(),
		AccessControl:      acimpl.ProvideAccessControl(featuremgmt.WithFeatures()),
		Cfg:                cfg,
		log:                log.New("signup-quota-test"),
		bus:                bus.ProvideBus(tracer),
		QuotaService:       quotaSvc,
		searchUsersService: &searchusers.OSSService{},
		userService:        userSvc,
		orgService:         orgSvc,
		tempUserService:    tempuserimpl.ProvideService(sqlStore, cfg),
		AuthTokenService:   authtest.NewFakeUserAuthTokenService(),
	}
	hs.registerRoutes()

	server := webtest.NewServer(t, hs.RouteRegister)
	// Same skip rule as the server: a request with no login cookie is not a CSRF failure.
	server.Mux.UseMiddleware(csrf.ProvideCSRFFilter(cfg).Middleware())

	return &signupQuotaFixture{
		cfg:       cfg,
		server:    server,
		quotaSvc:  quotaSvc,
		userSvc:   userSvc,
		orgSvc:    orgSvc,
		tempUsers: hs.tempUserService,
		autoOrgID: autoOrg.ID,
		spareOrg:  spare.ID,
	}
}

func (f *signupQuotaFixture) seedAutoOrgMembers(t *testing.T, n int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < n; i++ {
		_, err := f.userSvc.Create(ctx, &user.CreateUserCommand{
			Email: fmt.Sprintf("seed-%d@example.com", i),
			Login: fmt.Sprintf("seed-%d", i),
			Name:  fmt.Sprintf("Seed %d", i),
		})
		require.NoError(t, err)
	}
}

func (f *signupQuotaFixture) postJSON(t *testing.T, path string, body any) *http.Response {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := f.server.NewPostRequest(path, bytes.NewReader(payload))
	// No login cookie and no authorization header: the caller is not signed in.
	resp, err := f.server.SendJSON(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (f *signupQuotaFixture) userByLogin(t *testing.T, login string) (*user.User, error) {
	t.Helper()
	return f.userSvc.GetByLogin(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: login})
}

func (f *signupQuotaFixture) orgUserCount(t *testing.T, orgID int64) int64 {
	t.Helper()
	rows, err := f.quotaSvc.GetQuotasByScope(context.Background(), quota.OrgScope, orgID)
	require.NoError(t, err)
	for _, row := range rows {
		if row.Target == org.OrgUserQuotaTarget {
			return row.Used
		}
	}
	t.Fatalf("organization user quota was not reported for org %d", orgID)
	return 0
}

func (f *signupQuotaFixture) globalUserCount(t *testing.T) int64 {
	t.Helper()
	rows, err := f.quotaSvc.GetQuotasByScope(context.Background(), quota.GlobalScope, 0)
	require.NoError(t, err)
	for _, row := range rows {
		if row.Target == user.QuotaTarget && row.Service == user.QuotaTargetSrv {
			return row.Used
		}
	}
	t.Fatalf("global user quota was not reported")
	return 0
}

func signupStep2Body(email, orgName string) dtos.SignUpStep2Form {
	return dtos.SignUpStep2Form{
		Email:    email,
		Username: email,
		Name:     "New Person",
		Password: placeholderPassword,
		OrgName:  orgName,
	}
}

func TestSignupCompletionEnforcesQuotas(t *testing.T) {
	const orgUserCap int64 = 10 // shipped default in conf/defaults.ini [quota] org_user

	t.Run("organization cap blocks completion and leaves no user", func(t *testing.T) {
		f := newSignupQuotaFixture(t, orgUserCap, -1)
		f.seedAutoOrgMembers(t, int(orgUserCap))
		require.Equal(t, orgUserCap, f.orgUserCount(t, f.autoOrgID))
		require.Equal(t, int64(0), f.orgUserCount(t, f.spareOrg))

		// The quota service itself sees the auto-assigned organization as full.
		// An anonymous check, which is what the middleware on the temporary
		// signup route performs, does not, because it has no organization id.
		reached, err := f.quotaSvc.CheckQuotaReached(context.Background(), quota.TargetSrv(org.QuotaTargetSrv), &quota.ScopeParameters{OrgID: f.autoOrgID})
		require.NoError(t, err)
		require.True(t, reached)
		anonymous, err := f.quotaSvc.CheckQuotaReached(context.Background(), quota.TargetSrv(org.QuotaTargetSrv), &quota.ScopeParameters{})
		require.NoError(t, err)
		require.False(t, anonymous)
		spareReached, err := f.quotaSvc.CheckQuotaReached(context.Background(), quota.TargetSrv(org.QuotaTargetSrv), &quota.ScopeParameters{OrgID: f.spareOrg})
		require.NoError(t, err)
		require.False(t, spareReached)

		email := "org-cap@example.com"
		resp := f.postJSON(t, "/api/user/signup/step2", signupStep2Body(email, "brand-new-org"))
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		_, lookupErr := f.userByLogin(t, email)
		require.ErrorIs(t, lookupErr, user.ErrUserNotFound, "completion response %d %s", resp.StatusCode, body)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, "body %s", body)
		require.Equal(t, orgUserCap, f.orgUserCount(t, f.autoOrgID))
		require.Equal(t, int64(0), f.orgUserCount(t, f.spareOrg))
		_, err = f.orgSvc.GetByName(context.Background(), &org.GetOrgByNameQuery{Name: "brand-new-org"})
		require.ErrorIs(t, err, org.ErrOrgNotFound)
	})

	t.Run("global user cap blocks completion and the temporary signup route", func(t *testing.T) {
		const globalCap int64 = 3
		f := newSignupQuotaFixture(t, -1, globalCap)
		f.seedAutoOrgMembers(t, int(globalCap))
		require.Equal(t, globalCap, f.globalUserCount(t))

		reached, err := f.quotaSvc.CheckQuotaReached(context.Background(), quota.TargetSrv(user.QuotaTargetSrv), &quota.ScopeParameters{})
		require.NoError(t, err)
		require.True(t, reached)

		// The earlier signup route carries the global user quota middleware.
		// Completion is the request that inserts the account when email
		// verification is off, and it has to enforce the same cap.
		tempResp := f.postJSON(t, "/api/user/signup", dtos.SignUpForm{Email: "temp-global@example.com"})
		tempBody, err := io.ReadAll(tempResp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, tempResp.StatusCode, "temporary signup body %s", tempBody)

		email := "global-cap@example.com"
		resp := f.postJSON(t, "/api/user/signup/step2", signupStep2Body(email, ""))
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		_, lookupErr := f.userByLogin(t, email)
		require.ErrorIs(t, lookupErr, user.ErrUserNotFound, "completion response %d %s", resp.StatusCode, body)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, "body %s", body)
		require.Equal(t, globalCap, f.globalUserCount(t))
		require.Equal(t, globalCap, f.orgUserCount(t, f.autoOrgID))
	})

	t.Run("one remaining organization seat admits one completion and refuses the next", func(t *testing.T) {
		f := newSignupQuotaFixture(t, orgUserCap, -1)
		f.seedAutoOrgMembers(t, int(orgUserCap-1))

		first := "seat-taken@example.com"
		firstResp := f.postJSON(t, "/api/user/signup/step2", signupStep2Body(first, "brand-new-org"))
		firstBody, err := io.ReadAll(firstResp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, firstResp.StatusCode, "body %s", firstBody)

		created, err := f.userByLogin(t, first)
		require.NoError(t, err)
		memberships, err := f.orgSvc.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: created.ID})
		require.NoError(t, err)
		require.Len(t, memberships, 1)
		require.Equal(t, f.autoOrgID, memberships[0].OrgID)
		require.Equal(t, orgUserCap, f.orgUserCount(t, f.autoOrgID))

		second := "seat-denied@example.com"
		secondResp := f.postJSON(t, "/api/user/signup/step2", signupStep2Body(second, "brand-new-org"))
		secondBody, err := io.ReadAll(secondResp.Body)
		require.NoError(t, err)
		_, lookupErr := f.userByLogin(t, second)
		require.ErrorIs(t, lookupErr, user.ErrUserNotFound, "second completion response %d %s", secondResp.StatusCode, secondBody)
		require.Equal(t, http.StatusForbidden, secondResp.StatusCode, "body %s", secondBody)
		require.Equal(t, orgUserCap, f.orgUserCount(t, f.autoOrgID))
	})

	t.Run("below both caps completion joins the auto-assigned organization", func(t *testing.T) {
		f := newSignupQuotaFixture(t, orgUserCap, -1)
		f.seedAutoOrgMembers(t, 1)

		email := "under-cap@example.com"
		resp := f.postJSON(t, "/api/user/signup/step2", signupStep2Body(email, "brand-new-org"))
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, "body %s", body)

		created, err := f.userByLogin(t, email)
		require.NoError(t, err)
		memberships, err := f.orgSvc.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: created.ID})
		require.NoError(t, err)
		require.Len(t, memberships, 1)
		require.Equal(t, f.autoOrgID, memberships[0].OrgID)
		_, err = f.orgSvc.GetByName(context.Background(), &org.GetOrgByNameQuery{Name: "brand-new-org"})
		require.ErrorIs(t, err, org.ErrOrgNotFound)
	})
}

func TestInviteCompletionEnforcesQuotas(t *testing.T) {
	const orgUserCap int64 = 10

	issueInvite := func(t *testing.T, f *signupQuotaFixture, email string) string {
		t.Helper()
		code := "invite-code-" + email
		_, err := f.tempUsers.CreateTempUser(context.Background(), &tempuser.CreateTempUserCommand{
			Email:  email,
			Name:   "Invited Person",
			OrgID:  f.autoOrgID,
			Status: tempuser.TmpUserInvitePending,
			Code:   code,
			Role:   org.RoleViewer,
		})
		require.NoError(t, err)
		return code
	}

	complete := func(email, code string) dtos.CompleteInviteForm {
		return dtos.CompleteInviteForm{
			InviteCode: code,
			Email:      email,
			Name:       "Invited Person",
			Username:   email,
			Password:   placeholderPassword,
		}
	}

	t.Run("organization cap blocks invite completion", func(t *testing.T) {
		f := newSignupQuotaFixture(t, orgUserCap, -1)
		f.seedAutoOrgMembers(t, int(orgUserCap))
		email := "invite-org-cap@example.com"
		code := issueInvite(t, f, email)

		resp := f.postJSON(t, "/api/user/invite/complete", complete(email, code))
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		_, lookupErr := f.userByLogin(t, email)
		require.ErrorIs(t, lookupErr, user.ErrUserNotFound, "invite completion response %d %s", resp.StatusCode, body)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, "body %s", body)
		require.Equal(t, orgUserCap, f.orgUserCount(t, f.autoOrgID))
	})

	t.Run("global user cap blocks invite completion", func(t *testing.T) {
		const globalCap int64 = 3
		f := newSignupQuotaFixture(t, -1, globalCap)
		f.seedAutoOrgMembers(t, int(globalCap))
		email := "invite-global-cap@example.com"
		code := issueInvite(t, f, email)

		resp := f.postJSON(t, "/api/user/invite/complete", complete(email, code))
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		_, lookupErr := f.userByLogin(t, email)
		require.ErrorIs(t, lookupErr, user.ErrUserNotFound, "invite completion response %d %s", resp.StatusCode, body)
		require.Equal(t, http.StatusForbidden, resp.StatusCode, "body %s", body)
		require.Equal(t, globalCap, f.globalUserCount(t))
	})
}
