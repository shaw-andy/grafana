package orginvite

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/server"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/tests/testinfra"
	"github.com/grafana/grafana/pkg/tests/testsuite"
	"github.com/grafana/grafana/pkg/util/testutil"
)

func TestMain(m *testing.M) {
	testsuite.Run(m)
}

// placeholderPassword is a fixture secret created by this test for users it inserts.
// It is not a credential from the deployment.
const placeholderPassword = "placeholder-password"

func TestIntegrationOrgInviteQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := startHarness(t, map[string]map[string]string{
		"quota": {
			"enabled":     "true",
			"org_user":    "2",
			"global_user": "-1",
		},
		"users": {
			"allow_sign_up": "true",
		},
	})
	require.True(t, h.env.Cfg.Quota.Enabled)
	require.Equal(t, int64(2), h.env.Cfg.Quota.Org.User)
	require.Equal(t, int64(-1), h.env.Cfg.Quota.Global.User)
	require.True(t, h.env.Cfg.AllowUserSignUp)

	t.Run("configured org cap is enforced for direct add and bypassed by invites", func(t *testing.T) {
		admin := h.createOrgAdmin("cap-admin")
		outsider := h.createOrgAdmin("cap-outsider")
		h.fillOrg(admin.orgID)

		members := h.countOrgMembers(admin.orgID)
		require.Equal(t, h.orgUserLimit, members)

		status, body := h.request(t, admin.login, http.MethodPost, "/api/org/users", inviteBody(outsider.email))
		requireQuotaRejection(t, "org", status, body)
		require.False(t, h.isMember(admin.orgID, outsider.userID))
		require.Equal(t, members, h.countOrgMembers(admin.orgID))

		status, body = h.request(t, admin.login, http.MethodPost, fmt.Sprintf("/api/orgs/%d/users", admin.orgID), inviteBody(outsider.email))
		requireQuotaRejection(t, "org", status, body)
		require.False(t, h.isMember(admin.orgID, outsider.userID))
		require.Equal(t, members, h.countOrgMembers(admin.orgID))

		freshEmail := h.email("cap-fresh")
		status, body = h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(freshEmail))
		requireQuotaRejection(t, "org", status, body)
		require.False(t, h.tempUserExists(admin.orgID, freshEmail))
		require.Equal(t, members, h.countOrgMembers(admin.orgID))

		status, body = h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(outsider.email))
		requireQuotaRejection(t, "org", status, body)
		require.False(t, h.tempUserExists(admin.orgID, outsider.email))
		require.False(t, h.isMember(admin.orgID, outsider.userID))
		require.Equal(t, members, h.countOrgMembers(admin.orgID))
	})

	t.Run("invite accepted after the org fills does not add the member", func(t *testing.T) {
		admin := h.createOrgAdmin("late-admin")
		email := h.email("late-invitee")
		require.Less(t, h.countOrgMembers(admin.orgID), h.orgUserLimit)

		status, body := h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(email))
		require.Equalf(t, http.StatusOK, status, "invite while under the cap: %s", body)
		invite := h.tempUser(admin.orgID, email)
		require.Equal(t, "InvitePending", invite.Status)
		require.NotEmpty(t, invite.Code)
		require.Equal(t, int64(1), h.countOrgMembers(admin.orgID))

		h.fillOrg(admin.orgID)
		require.Equal(t, h.orgUserLimit, h.countOrgMembers(admin.orgID))
		usersBefore := h.countUsers()

		status, body = h.request(t, "", http.MethodPost, "/api/user/invite/complete", completeBody(invite.Code, email))
		requireQuotaRejection(t, "org", status, body)
		require.Equal(t, usersBefore, h.countUsers())
		require.False(t, h.userExists(email))
		require.Equal(t, h.orgUserLimit, h.countOrgMembers(admin.orgID))
		require.Equal(t, "InvitePending", h.tempUser(admin.orgID, email).Status)
	})

	t.Run("completing an invite under the cap adds one member", func(t *testing.T) {
		admin := h.createOrgAdmin("ok-admin")
		email := h.email("ok-invitee")
		status, body := h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(email))
		require.Equalf(t, http.StatusOK, status, "invite while under the cap: %s", body)
		invite := h.tempUser(admin.orgID, email)

		status, body = h.request(t, "", http.MethodPost, "/api/user/invite/complete", completeBody(invite.Code, email))
		require.Equalf(t, http.StatusOK, status, "complete while under the cap: %s", body)
		require.Equal(t, int64(2), h.countOrgMembers(admin.orgID))
		require.True(t, h.userExists(email))
		require.Equal(t, "Completed", h.tempUser(admin.orgID, email).Status)
	})

	t.Run("signup completion does not join an org that is already at the cap", func(t *testing.T) {
		admin := h.createOrgAdmin("signup-admin")
		email := h.email("signup-invitee")
		status, body := h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(email))
		require.Equalf(t, http.StatusOK, status, "invite while under the cap: %s", body)
		h.fillOrg(admin.orgID)
		usersBefore := h.countUsers()

		status, body = h.request(t, "", http.MethodPost, "/api/user/signup/step2", fmt.Sprintf(
			`{"email":%q,"username":%q,"name":"Signup Invitee","password":%q}`,
			email, email, placeholderPassword,
		))
		requireQuotaRejection(t, "org", status, body)
		require.Equal(t, usersBefore, h.countUsers())
		require.False(t, h.userExists(email))
		require.Equal(t, h.orgUserLimit, h.countOrgMembers(admin.orgID))
		require.Equal(t, "InvitePending", h.tempUser(admin.orgID, email).Status)
	})
}

func TestIntegrationOrgInviteGlobalUserQuota(t *testing.T) {
	testutil.SkipIntegrationTestInShortMode(t)

	h := startHarness(t, map[string]map[string]string{
		"quota": {
			"enabled":     "true",
			"org_user":    "10",
			"global_user": "3",
		},
	})
	require.True(t, h.env.Cfg.Quota.Enabled)
	require.Equal(t, int64(3), h.env.Cfg.Quota.Global.User)
	require.Equal(t, int64(1), h.countUsers(), "startup should leave one non-service user, the built-in admin")

	admin := h.createOrgAdmin("global-admin")
	require.Equal(t, int64(2), h.countUsers())
	require.Less(t, h.countOrgMembers(admin.orgID), h.orgUserLimit)

	email := h.email("global-invitee")
	status, body := h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(email))
	require.Equalf(t, http.StatusOK, status, "invite while under the global cap: %s", body)
	invite := h.tempUser(admin.orgID, email)
	require.Equal(t, "InvitePending", invite.Status)

	// One more account reaches the global user cap without filling the org.
	h.createUserInOrg(admin.orgID, org.RoleViewer)
	require.Equal(t, h.env.Cfg.Quota.Global.User, h.countUsers())
	require.Less(t, h.countOrgMembers(admin.orgID), h.orgUserLimit)
	usersBefore := h.countUsers()
	membersBefore := h.countOrgMembers(admin.orgID)

	status, body = h.request(t, "", http.MethodPost, "/api/user/invite/complete", completeBody(invite.Code, email))
	requireQuotaRejection(t, "user", status, body)
	require.Equal(t, usersBefore, h.countUsers())
	require.False(t, h.userExists(email))
	require.Equal(t, membersBefore, h.countOrgMembers(admin.orgID))
	require.Equal(t, "InvitePending", h.tempUser(admin.orgID, email).Status)

	blocked := h.email("global-blocked")
	status, body = h.request(t, admin.login, http.MethodPost, "/api/org/invites", inviteBody(blocked))
	requireQuotaRejection(t, "user", status, body)
	require.False(t, h.tempUserExists(admin.orgID, blocked))
	require.Equal(t, usersBefore, h.countUsers())
}

type account struct {
	userID int64
	orgID  int64
	login  string
	email  string
}

type harness struct {
	t            *testing.T
	addr         string
	env          *server.TestEnv
	users        user.Service
	orgs         org.Service
	orgUserLimit int64
	seq          int
}

func startHarness(t *testing.T, sections map[string]map[string]string) *harness {
	t.Helper()

	dir, cfgPath := testinfra.CreateGrafDir(t, testinfra.GrafanaOpts{
		DisableAnonymous:  true,
		AppModeProduction: true,
	})
	appendINI(t, cfgPath, sections)

	addr, env := testinfra.StartGrafanaEnv(t, dir, cfgPath)
	users, orgs := newIdentityServices(t, env.SQLStore, env.Cfg)
	return &harness{
		t:            t,
		addr:         addr,
		env:          env,
		users:        users,
		orgs:         orgs,
		orgUserLimit: env.Cfg.Quota.Org.User,
	}
}

func newIdentityServices(t *testing.T, store db.DB, cfg *setting.Cfg) (user.Service, org.Service) {
	t.Helper()

	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), legacysql.NewDatabaseProvider(store), cfgProvider)
	orgService, err := orgimpl.ProvideService(legacysql.NewDatabaseProvider(store), cfg, quotaService)
	require.NoError(t, err)
	userService, err := userimpl.ProvideService(
		legacysql.NewDatabaseProvider(store), orgService, cfg, nil, nil,
		tracing.InitializeTracerForTest(), quotaService, supportbundlestest.NewFakeBundleService(), nil,
	)
	require.NoError(t, err)
	return userService, orgService
}

func appendINI(t *testing.T, cfgPath string, sections map[string]map[string]string) {
	t.Helper()

	var b strings.Builder
	for name, keys := range sections {
		fmt.Fprintf(&b, "\n[%s]\n", name)
		for key, value := range keys {
			fmt.Fprintf(&b, "%s = %s\n", key, value)
		}
	}
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString(b.String())
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func (h *harness) email(prefix string) string {
	h.seq++
	return fmt.Sprintf("%s-%d-%d@example.com", prefix, h.seq, time.Now().UnixNano())
}

func (h *harness) createOrgAdmin(prefix string) account {
	h.t.Helper()

	email := h.email(prefix)
	created, err := h.users.Create(context.Background(), &user.CreateUserCommand{
		Email:        email,
		Login:        email,
		Name:         prefix,
		Password:     user.Password(placeholderPassword),
		SkipOrgSetup: true,
	})
	require.NoError(h.t, err)

	orga, err := h.orgs.CreateWithMember(context.Background(), &org.CreateOrgCommand{
		Name:   email,
		UserID: created.ID,
	})
	require.NoError(h.t, err)

	orgID := orga.ID
	require.NoError(h.t, h.users.Update(context.Background(), &user.UpdateUserCommand{
		UserID: created.ID,
		OrgID:  &orgID,
	}))
	return account{userID: created.ID, orgID: orgID, login: email, email: email}
}

func (h *harness) createUserInOrg(orgID int64, role org.RoleType) account {
	h.t.Helper()

	email := h.email("member")
	created, err := h.users.Create(context.Background(), &user.CreateUserCommand{
		Email:          email,
		Login:          email,
		Password:       user.Password(placeholderPassword),
		OrgID:          orgID,
		DefaultOrgRole: string(role),
	})
	require.NoError(h.t, err)
	return account{userID: created.ID, orgID: orgID, login: email, email: email}
}

func (h *harness) fillOrg(orgID int64) {
	h.t.Helper()
	for h.countOrgMembers(orgID) < h.orgUserLimit {
		h.createUserInOrg(orgID, org.RoleViewer)
	}
	require.Equal(h.t, h.orgUserLimit, h.countOrgMembers(orgID))
}

func (h *harness) request(t *testing.T, login, method, path, body string) (int, string) {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://"+h.addr+path, reader)
	require.NoError(t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if login != "" {
		req.SetBasicAuth(login, placeholderPassword)
	}

	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() {
		_ = res.Body.Close()
	}()
	payload, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(payload)
}

func inviteBody(email string) string {
	return fmt.Sprintf(`{"loginOrEmail":%q,"name":"Invited","role":"Viewer","sendEmail":false}`, email)
}

func completeBody(code, email string) string {
	return fmt.Sprintf(
		`{"inviteCode":%q,"email":%q,"username":%q,"name":"Invited","password":%q}`,
		code, email, email, placeholderPassword,
	)
}

func requireQuotaRejection(t *testing.T, target string, status int, body string) {
	t.Helper()
	require.Equalf(t, http.StatusForbidden, status, "body: %s", body)
	require.Containsf(t, body, target+" Quota reached", "body: %s", body)
}

func (h *harness) countOrgMembers(orgID int64) int64 {
	h.t.Helper()
	return h.scalar(fmt.Sprintf(
		"SELECT COUNT(*) AS count FROM org_user WHERE org_id = ? AND user_id IN (SELECT id FROM %s WHERE is_service_account = FALSE)",
		h.env.SQLStore.Quote("user"),
	), orgID)
}

func (h *harness) countUsers() int64 {
	h.t.Helper()
	return h.scalar(fmt.Sprintf(
		"SELECT COUNT(*) AS count FROM %s WHERE is_service_account = FALSE",
		h.env.SQLStore.Quote("user"),
	))
}

func (h *harness) scalar(query string, args ...any) int64 {
	h.t.Helper()
	var row struct {
		Count int64 `xorm:"count"`
	}
	err := h.env.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		_, err := sess.SQL(query, args...).Get(&row)
		return err
	})
	require.NoError(h.t, err)
	return row.Count
}

type tempUserRow struct {
	Code   string `xorm:"code"`
	Status string `xorm:"status"`
	Email  string `xorm:"email"`
}

func (h *harness) tempUser(orgID int64, email string) tempUserRow {
	h.t.Helper()
	row, ok := h.findTempUser(orgID, email)
	require.Truef(h.t, ok, "temp user %s in org %d", email, orgID)
	return row
}

func (h *harness) tempUserExists(orgID int64, email string) bool {
	h.t.Helper()
	_, ok := h.findTempUser(orgID, email)
	return ok
}

func (h *harness) findTempUser(orgID int64, email string) (tempUserRow, bool) {
	h.t.Helper()
	var row tempUserRow
	var has bool
	err := h.env.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		has, err = sess.Table("temp_user").Where("org_id = ? AND email = ?", orgID, email).Get(&row)
		return err
	})
	require.NoError(h.t, err)
	return row, has
}

func (h *harness) userExists(email string) bool {
	h.t.Helper()
	var has bool
	err := h.env.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		has, err = sess.Table("user").Where("email = ?", strings.ToLower(email)).Exist()
		return err
	})
	require.NoError(h.t, err)
	return has
}

func (h *harness) isMember(orgID, userID int64) bool {
	h.t.Helper()
	var n int64
	err := h.env.SQLStore.WithDbSession(context.Background(), func(sess *db.Session) error {
		var err error
		n, err = sess.Table("org_user").Where("org_id = ? AND user_id = ?", orgID, userID).Count()
		return err
	})
	require.NoError(h.t, err)
	return n > 0
}
