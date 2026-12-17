package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/bus"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/remotecache"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authnimpl/sync"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/ldap/service"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/login/authinfoimpl"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotatest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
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

// inviteePasswordPlaceholder is an obvious placeholder, not a real credential.
const inviteePasswordPlaceholder = "placeholder"

// TestUsernameInviteCompletion_ExternalLoginDoesNotAdoptUnverifiedEmail checks the
// public invite completion endpoint together with external login that looks users
// up by email. A username invite has no trusted address. Completing it with some
// other address must not leave an account that still accepts the invitee's
// password, carries the invited organization role, and is the account an external
// provider signs into when it looks that address up.
func TestUsernameInviteCompletion_ExternalLoginDoesNotAdoptUnverifiedEmail(t *testing.T) {
	h := newInviteCompletionHarness(t)
	const (
		invitedLogin   = "invited-person"
		submittedEmail = "victim@example.com"
		chosenLogin    = "invitee-login"
		invitedRole    = org.RoleViewer
	)

	code := h.createInvite(t, invitedLogin, invitedRole)
	status, body := h.completeInvite(t, code, submittedEmail, chosenLogin)
	t.Logf("username invite completion status=%d body=%s", status, body)

	exploited, detail := h.externalEmailLoginAdoptsInvitee(t, submittedEmail, invitedRole)
	require.Falsef(t, exploited, "username invite completion bound an unverified address that external email lookup signs into while the invitee password still works: %s", detail)
}

// TestEmailInviteCompletion_KeepsAddressBoundToInvite checks the existing guard
// on invites that were issued to an email address. A different submitted address
// must not become an account, and completing the invite with the invited address
// must still create an account that accepts the invitee's password.
func TestEmailInviteCompletion_KeepsAddressBoundToInvite(t *testing.T) {
	h := newInviteCompletionHarness(t)
	const (
		invitedEmail   = "intended@example.com"
		submittedEmail = "other@example.com"
		chosenLogin    = "other-login"
		invitedRole    = org.RoleViewer
	)

	code := h.createInvite(t, invitedEmail, invitedRole)
	status, body := h.completeInvite(t, code, submittedEmail, chosenLogin)
	t.Logf("changed email completion status=%d body=%s", status, body)

	_, err := h.userSvc.GetByEmail(context.Background(), &user.GetUserByEmailQuery{Email: submittedEmail})
	require.Error(t, err)

	sameCode := h.createInvite(t, invitedEmail, invitedRole)
	sameStatus, sameBody := h.completeInvite(t, sameCode, invitedEmail, "intended-login")
	require.Equalf(t, http.StatusOK, sameStatus, "completing an invite with its original email address should still create the account: %s", sameBody)

	id, ok := h.passwordUserID(t, invitedEmail)
	require.True(t, ok, "the invited address should be able to authenticate with the password set at completion")
	require.NotZero(t, id)
	h.requireOrgRole(t, id, invitedRole)
}

type inviteCompletionHarness struct {
	cfg      *setting.Cfg
	server   *webtest.Server
	orgSvc   org.Service
	userSvc  user.Service
	authInfo login.AuthInfoService
	userSync *sync.UserSync
	password *clients.Grafana
	ldap     *clients.LDAP
	orgID    int64
	tracer   tracing.Tracer
}

func newInviteCompletionHarness(t *testing.T) *inviteCompletionHarness {
	t.Helper()

	cfg := setting.NewCfg()
	// Match the shipped defaults the invite and login paths consult.
	cfg.VerifyEmailEnabled = false
	cfg.DisableLoginForm = false
	cfg.BasicAuthStrongPasswordPolicy = false
	cfg.LDAPAllowSignup = false
	cfg.LoginCookieName = "grafana_session"

	sqlStore := sqlstore.NewTestStore(t, sqlstore.WithCfg(cfg))
	quotaSvc := quotatest.New(false, nil)
	orgSvc, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(sqlStore), cfg, quotaSvc)
	require.NoError(t, err)
	tracer := tracing.InitializeTracerForTest()
	userSvc, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(sqlStore), orgSvc, cfg, nil, nil, tracer,
		quotaSvc, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	tempUsers := tempuserimpl.ProvideService(sqlStore, cfg)

	secretsSvc := fakes.NewFakeSecretsService()
	authStore, err := authinfoimpl.ProvideStore(context.Background(), legacysql.NewDatabaseProvider(sqlStore), secretsSvc)
	require.NoError(t, err)
	authInfo := authinfoimpl.ProvideService(authStore, remotecache.NewFakeCacheStorage(), secretsSvc)

	orgID, err := orgSvc.GetOrCreate(context.Background(), "Invited Org")
	require.NoError(t, err)

	server := SetupAPITestServer(t, func(hs *HTTPServer) {
		hs.Cfg = cfg
		hs.log = log.New("invite-test")
		hs.SQLStore = sqlStore
		hs.bus = bus.ProvideBus(tracer)
		hs.userService = userSvc
		hs.orgService = orgSvc
		hs.tempUserService = tempUsers
		hs.authInfoService = authInfo
		hs.AuthTokenService = authtest.NewFakeUserAuthTokenService()
		hs.QuotaService = quotaSvc
	})

	userSync := sync.ProvideUserSync(
		userSvc,
		authinfoimpl.ProvideOSSUserProtectionService(),
		authInfo,
		quotaSvc,
		tracer,
		featuremgmt.WithFeatures(),
		cfg,
		nil,
	)
	ldapClient := clients.ProvideLDAP(cfg, &service.LDAPFakeService{ExpectedEnabled: true}, userSvc, authInfo, tracer)

	return &inviteCompletionHarness{
		cfg:      cfg,
		server:   server,
		orgSvc:   orgSvc,
		userSvc:  userSvc,
		authInfo: authInfo,
		userSync: userSync,
		password: clients.ProvideGrafana(cfg, userSvc, tracer),
		ldap:     ldapClient,
		orgID:    orgID,
		tracer:   tracer,
	}
}

func (h *inviteCompletionHarness) createInvite(t *testing.T, loginOrEmail string, role org.RoleType) string {
	t.Helper()

	body := `{"loginOrEmail":"` + loginOrEmail + `","role":"` + string(role) + `","sendEmail":false}`
	req := webtest.RequestWithSignedInUser(
		h.server.NewPostRequest("/api/org/invites", strings.NewReader(body)),
		orgAdmin(h.orgID),
	)
	res, err := h.server.SendJSON(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	payload, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, res.StatusCode, "creating an invite failed: %s", payload)

	listReq := webtest.RequestWithSignedInUser(h.server.NewGetRequest("/api/org/invites"), orgAdmin(h.orgID))
	listRes, err := h.server.SendJSON(listReq)
	require.NoError(t, err)
	defer func() { _ = listRes.Body.Close() }()
	listBody, err := io.ReadAll(listRes.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, listRes.StatusCode, "listing invites failed: %s", listBody)

	var invites []*tempuser.TempUserDTO
	require.NoError(t, json.Unmarshal(listBody, &invites))
	for _, invite := range invites {
		if invite.Email == loginOrEmail && invite.Status == tempuser.TmpUserInvitePending {
			code := path.Base(invite.URL)
			require.NotEmpty(t, code)
			return code
		}
	}
	t.Fatalf("pending invite for %s was not returned", loginOrEmail)
	return ""
}

func (h *inviteCompletionHarness) completeInvite(t *testing.T, code, email, username string) (int, string) {
	t.Helper()

	payload, err := json.Marshal(map[string]string{
		"inviteCode": code,
		"email":      email,
		"name":       "Invited User",
		"username":   username,
		"password":   inviteePasswordPlaceholder,
	})
	require.NoError(t, err)

	// No signed-in user: /api/user/invite/complete is registered without an auth wrapper.
	req := h.server.NewPostRequest("/api/user/invite/complete", strings.NewReader(string(payload)))
	res, err := h.server.SendJSON(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(body)
}

// externalEmailLoginAdoptsInvitee signs in through the LDAP client, which is an
// external provider that looks existing users up by email, then checks whether
// that session is the invitee's password account in the invited role.
func (h *inviteCompletionHarness) externalEmailLoginAdoptsInvitee(t *testing.T, email string, role org.RoleType) (bool, string) {
	t.Helper()
	ctx := context.Background()

	beforeID, passwordBefore := h.passwordUserID(t, email)

	const directoryLogin = "directory-user"
	const directorySubject = "directory-subject"
	h.ldap = clients.ProvideLDAP(h.cfg, &service.LDAPFakeService{
		ExpectedEnabled: true,
		ExpectedUser: &login.ExternalUserInfo{
			AuthModule: login.LDAPAuthModule,
			AuthId:     directorySubject,
			Email:      email,
			Login:      directoryLogin,
			Name:       "Directory User",
		},
	}, h.userSvc, h.authInfo, h.tracer)

	external, err := h.ldap.AuthenticateProxy(ctx, &authn.Request{OrgID: h.orgID}, directoryLogin, nil)
	if err != nil || external == nil {
		return false, "external login did not produce an identity"
	}
	// directoryLogin is not an email and is not the login chosen when the
	// invite was completed, so a login-field lookup cannot select that account.
	syncErr := h.userSync.SyncUserHook(ctx, external, &authn.Request{OrgID: h.orgID})
	afterID, passwordAfter := h.passwordUserID(t, email)

	externalID, idErr := external.GetInternalID()
	roleHeld := false
	if externalID != 0 && idErr == nil {
		roleHeld = h.orgRole(t, externalID) == role
	}

	authLinked := false
	if info, infoErr := h.authInfo.GetAuthInfo(ctx, &login.GetAuthInfoQuery{
		AuthModule: login.LDAPAuthModule,
		AuthId:     directorySubject,
	}); infoErr == nil && info != nil && info.UserId == externalID && externalID != 0 {
		authLinked = true
	}

	detail := strings.Join([]string{
		"passwordBefore=" + boolStr(passwordBefore),
		"passwordAfter=" + boolStr(passwordAfter),
		"sync=" + errString(syncErr),
		"roleHeld=" + boolStr(roleHeld),
		"authLinked=" + boolStr(authLinked),
	}, " ")

	adopted := passwordBefore && passwordAfter && syncErr == nil && idErr == nil &&
		beforeID != 0 && beforeID == externalID && afterID == externalID &&
		roleHeld && authLinked
	return adopted, detail
}

func (h *inviteCompletionHarness) passwordUserID(t *testing.T, loginOrEmail string) (int64, bool) {
	t.Helper()
	identity, err := h.password.AuthenticatePassword(context.Background(), &authn.Request{}, loginOrEmail, inviteePasswordPlaceholder)
	if err != nil || identity == nil {
		return 0, false
	}
	id, err := identity.GetInternalID()
	if err != nil {
		return 0, false
	}
	return id, true
}

func (h *inviteCompletionHarness) orgRole(t *testing.T, userID int64) org.RoleType {
	t.Helper()
	memberships, err := h.orgSvc.GetUserOrgList(context.Background(), &org.GetUserOrgListQuery{UserID: userID})
	require.NoError(t, err)
	for _, membership := range memberships {
		if membership.OrgID == h.orgID {
			return membership.Role
		}
	}
	return org.RoleNone
}

func (h *inviteCompletionHarness) requireOrgRole(t *testing.T, userID int64, role org.RoleType) {
	t.Helper()
	require.Equal(t, role, h.orgRole(t, userID))
}

func orgAdmin(orgID int64) *user.SignedInUser {
	permissions := []accesscontrol.Permission{{Action: accesscontrol.ActionOrgUsersAdd}}
	return &user.SignedInUser{
		UserID:  1,
		OrgID:   orgID,
		OrgRole: identity.RoleAdmin,
		Permissions: map[int64]map[string][]string{
			orgID: accesscontrol.GroupScopesByActionContext(context.Background(), permissions),
		},
	}
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
