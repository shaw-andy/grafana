package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/open-feature/go-sdk/openfeature/memprovider"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"

	claims "github.com/grafana/authlib/types"
	iamv0 "github.com/grafana/grafana/apps/iam/pkg/apis/iam/v0alpha1"
	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/configprovider"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/apiserver"
	"github.com/grafana/grafana/pkg/services/auth/authtest"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/contexthandler/ctxkey"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/featuremgmt"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/notifications"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/org/orgimpl"
	"github.com/grafana/grafana/pkg/services/quota/quotaimpl"
	"github.com/grafana/grafana/pkg/services/supportbundles/supportbundlestest"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/userimpl"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/storage/legacysql"
	"github.com/grafana/grafana/pkg/web"
)

// Obvious placeholders. They are not credentials.
const (
	placeholderCurrentSecret     = "PLACEHOLDER_CURRENT_SECRET"
	placeholderReplacementSecret = "PLACEHOLDER_REPLACEMENT_SECRET"
	placeholderMismatchSecret    = "PLACEHOLDER_MISMATCH_SECRET"
	placeholderEmailCodeKey      = "PLACEHOLDER_EMAIL_CODE_KEY"
)

func TestKubernetesUsersRedirectPasswordChange(t *testing.T) {
	h := newPasswordRedirectHarness(t)

	t.Run("redirect disabled commits a signed-in password change", func(t *testing.T) {
		account := h.createAccount(t, "redirect-default")
		result := h.changePassword(t, account, placeholderCurrentSecret, placeholderReplacementSecret)
		requireCommittedPassword(t, h, account.login, result)
	})

	h.enableUsersRedirect(t)

	t.Run("signed-in profile update is served by the kubernetes user service", func(t *testing.T) {
		account := h.createAccount(t, "redirect-profile")
		before := h.k8sUpdates.Load()
		reqCtx := h.signedInContext(account, http.MethodPut, "/api/user", nil, nil)
		err := h.users.Update(reqCtx.Req.Context(), &user.UpdateUserCommand{UserID: account.id, Name: "Renamed"})
		require.NoError(t, err)
		require.Greater(t, h.k8sUpdates.Load(), before, "kubernetesUsersRedirect did not route the signed-in update")
	})

	t.Run("signed-in password change must not leave the previous secret working", func(t *testing.T) {
		account := h.createAccount(t, "redirect-self")
		result := h.changePassword(t, account, placeholderCurrentSecret, placeholderReplacementSecret)
		requirePasswordChangeCommitted(t, h, account.login, result)
	})

	t.Run("signed-in password change with a mismatched previous secret must not succeed", func(t *testing.T) {
		account := h.createAccount(t, "redirect-mismatch")
		result := h.changePassword(t, account, placeholderMismatchSecret, placeholderReplacementSecret)
		requirePasswordChangeRefused(t, h, account.login, result)
	})

	t.Run("admin password reset must not leave the previous secret working", func(t *testing.T) {
		account := h.createAccount(t, "redirect-admin")
		result := h.adminSetPassword(t, account, placeholderReplacementSecret)
		requirePasswordChangeCommitted(t, h, account.login, result)
	})

	t.Run("emailed reset without a signed-in org must not leave a replaced secret half-applied", func(t *testing.T) {
		account := h.createAccount(t, "redirect-reset")
		result := h.completeEmailedReset(t, account, placeholderReplacementSecret)
		requirePasswordChangeCommitted(t, h, account.login, result)
	})

	t.Run("service identity without a request context still commits the password", func(t *testing.T) {
		account := h.createAccount(t, "redirect-service")
		ctx := identity.WithServiceIdentityContext(context.Background(), account.orgID)
		replacement := user.Password(placeholderReplacementSecret)
		err := h.users.Update(ctx, &user.UpdateUserCommand{UserID: account.id, Password: &replacement})
		require.NoError(t, err)
		require.False(t, h.authenticates(t, account.login, placeholderCurrentSecret))
		require.True(t, h.authenticates(t, account.login, placeholderReplacementSecret))
	})
}

type passwordResult struct {
	status  int
	revoked bool
}

func (r passwordResult) succeeded() bool {
	return r.status >= 200 && r.status < 300
}

// requirePasswordChangeCommitted accepts either outcome that closes the stale-secret hole:
// the handler refuses the change and leaves the previous secret in place, or it reports
// success only after the replacement secret authenticates and the previous one does not.
// Revoking sessions is only allowed once the replacement authenticates.
func requirePasswordChangeCommitted(t *testing.T, h *passwordRedirectHarness, login string, result passwordResult) {
	t.Helper()
	previousOK := h.authenticates(t, login, placeholderCurrentSecret)
	replacementOK := h.authenticates(t, login, placeholderReplacementSecret)
	if result.revoked {
		require.True(t, replacementOK, "sessions were revoked before the replacement secret could authenticate")
		require.False(t, previousOK, "sessions were revoked while the previous secret still authenticates")
	}
	if result.succeeded() {
		require.False(t, previousOK, "handler reported success while the previous secret still authenticates")
		require.True(t, replacementOK, "handler reported success but the replacement secret does not authenticate")
		return
	}
	require.False(t, result.revoked, "sessions were revoked although the password change was refused")
	require.True(t, previousOK, "refused change no longer accepts the previous secret")
	require.False(t, replacementOK, "refused change accepted the replacement secret")
}

// requirePasswordChangeRefused is the mismatched-previous-secret case: the handler
// must not report success, the stored secret must be unchanged, and sessions must not be revoked.
func requirePasswordChangeRefused(t *testing.T, h *passwordRedirectHarness, login string, result passwordResult) {
	t.Helper()
	require.False(t, result.succeeded(), "handler reported success for a previous secret that does not match")
	require.False(t, result.revoked, "sessions were revoked for a password change that did not match the stored secret")
	require.True(t, h.authenticates(t, login, placeholderCurrentSecret))
	require.False(t, h.authenticates(t, login, placeholderReplacementSecret))
}

func requireCommittedPassword(t *testing.T, h *passwordRedirectHarness, login string, result passwordResult) {
	t.Helper()
	require.True(t, result.succeeded())
	require.False(t, h.authenticates(t, login, placeholderCurrentSecret))
	require.True(t, h.authenticates(t, login, placeholderReplacementSecret))
	require.False(t, result.revoked, "a signed-in password change does not revoke sessions")
}

type account struct {
	id    int64
	orgID int64
	login string
	email string
}

type passwordRedirectHarness struct {
	t          *testing.T
	cfg        *setting.Cfg
	users      user.Service
	hs         *HTTPServer
	passwords  *clients.Grafana
	k8sUpdates *syncInt
	records    map[int64]iamv0.User
	mu         sync.Mutex
	revoked    []int64
}

func newPasswordRedirectHarness(t *testing.T) *passwordRedirectHarness {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.EmailCodeValidMinutes = 120
	cfg.SecretKey = placeholderEmailCodeKey
	// Match conf/defaults.ini: new users join org 1, which is also DefaultOrgID.
	cfg.AutoAssignOrg = true
	cfg.AutoAssignOrgId = 1

	store := db.NewTestStore(t)
	sql := legacysql.NewDatabaseProvider(store)
	cfgProvider, err := configprovider.ProvideService(cfg)
	require.NoError(t, err)
	quotaService := quotaimpl.ProvideService(context.Background(), sql, cfgProvider)
	orgService, err := orgimpl.ProvideService(sql, cfg, quotaService)
	require.NoError(t, err)
	_, err = orgService.CreateWithMember(context.Background(), &org.CreateOrgCommand{Name: orgimpl.MainOrgName})
	require.NoError(t, err)

	h := &passwordRedirectHarness{
		t:          t,
		cfg:        cfg,
		k8sUpdates: &syncInt{},
		records:    map[int64]iamv0.User{},
	}
	server := httptest.NewServer(http.HandlerFunc(h.serveUserAPI))
	t.Cleanup(server.Close)

	tracer := tracing.InitializeTracerForTest()
	users, err := userimpl.ProvideService(
		sql, orgService, cfg, nil, nil, tracer,
		quotaService, supportbundlestest.NewFakeBundleService(),
		&directRestConfigProvider{serverURL: server.URL},
	)
	require.NoError(t, err)
	h.users = users
	h.passwords = clients.ProvideGrafana(cfg, users, tracer)

	tokenService := authtest.NewFakeUserAuthTokenService()
	tokenService.RevokeAllUserTokensProvider = func(_ context.Context, userID int64) error {
		h.mu.Lock()
		h.revoked = append(h.revoked, userID)
		h.mu.Unlock()
		return nil
	}
	h.hs = &HTTPServer{
		log:                 log.NewNopLogger(),
		Cfg:                 cfg,
		userService:         users,
		authInfoService:     &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound},
		loginAttemptService: loginattempttest.FakeLoginAttemptService{},
		AuthTokenService:    tokenService,
		NotificationService: &notifications.NotificationService{Cfg: cfg},
	}
	return h
}

func (h *passwordRedirectHarness) enableUsersRedirect(t *testing.T) {
	t.Helper()
	flag, err := setting.ParseFlag(featuremgmt.FlagKubernetesUsersRedirect, "true")
	require.NoError(t, err)
	provider, err := featuremgmt.CreateStaticProviderWithStandardFlags(map[string]memprovider.InMemoryFlag{
		featuremgmt.FlagKubernetesUsersRedirect: flag,
	})
	require.NoError(t, err)
	require.NoError(t, openfeature.SetProviderAndWait(provider))
	t.Cleanup(func() {
		_ = openfeature.SetProviderAndWait(memprovider.NewInMemoryProvider(nil))
	})
}

func (h *passwordRedirectHarness) createAccount(t *testing.T, login string) account {
	t.Helper()
	// Service identity with no request context keeps user creation on the legacy
	// store, including after kubernetesUsersRedirect is enabled.
	created, err := h.users.Create(identity.WithServiceIdentityContext(context.Background(), 1), &user.CreateUserCommand{
		Login:    login,
		Email:    login + "@example.com",
		Name:     login,
		Password: user.Password(placeholderCurrentSecret),
	})
	require.NoError(t, err)
	require.NotZero(t, created.ID)
	require.NotZero(t, created.OrgID)

	stored, err := h.users.GetByLoginWithPassword(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: created.Login})
	require.NoError(t, err)

	h.mu.Lock()
	h.records[stored.ID] = iamv0.User{
		TypeMeta: metav1.TypeMeta{APIVersion: iamv0.GroupVersion.Identifier(), Kind: "User"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      stored.UID,
			Namespace: claims.OrgNamespaceFormatter(stored.OrgID),
			Labels:    map[string]string{"grafana.app/deprecatedInternalID": strconv.FormatInt(stored.ID, 10)},
		},
		Spec: iamv0.UserSpec{Login: stored.Login, Email: stored.Email, Title: stored.Name},
	}
	h.mu.Unlock()

	return account{id: stored.ID, orgID: stored.OrgID, login: stored.Login, email: stored.Email}
}

func (h *passwordRedirectHarness) changePassword(t *testing.T, account account, previous, replacement string) passwordResult {
	t.Helper()
	payload, err := json.Marshal(user.ChangeUserPasswordCommand{
		OldPassword: user.Password(previous),
		NewPassword: user.Password(replacement),
	})
	require.NoError(t, err)
	before := len(h.revokedIDs())
	reqCtx := h.signedInContext(account, http.MethodPut, "/api/user/password", strings.NewReader(string(payload)), nil)
	resp := h.hs.ChangeUserPassword(reqCtx)
	h.observe(t, "change password", resp.Status(), resp.Body())
	return passwordResult{status: resp.Status(), revoked: len(h.revokedIDs()) > before}
}

func (h *passwordRedirectHarness) adminSetPassword(t *testing.T, account account, replacement string) passwordResult {
	t.Helper()
	payload, err := json.Marshal(dtos.AdminUpdateUserPasswordForm{Password: user.Password(replacement)})
	require.NoError(t, err)
	admin := account
	admin.id = account.id + 100000
	before := len(h.revokedIDs())
	reqCtx := h.signedInContext(admin, http.MethodPut, "/api/admin/users/"+strconv.FormatInt(account.id, 10)+"/password", strings.NewReader(string(payload)), map[string]string{
		":id": strconv.FormatInt(account.id, 10),
	})
	resp := h.hs.AdminUpdateUserPassword(reqCtx)
	h.observe(t, "admin password", resp.Status(), resp.Body())
	return passwordResult{status: resp.Status(), revoked: len(h.revokedIDs()) > before}
}

func (h *passwordRedirectHarness) completeEmailedReset(t *testing.T, account account, replacement string) passwordResult {
	t.Helper()
	stored, err := h.users.GetByLoginWithPassword(context.Background(), &user.GetUserByLoginQuery{LoginOrEmail: account.login})
	require.NoError(t, err)
	code, err := emailResetCode(h.cfg, stored)
	require.NoError(t, err)
	payload, err := json.Marshal(dtos.ResetUserPasswordForm{
		Code:            code,
		NewPassword:     user.Password(replacement),
		ConfirmPassword: user.Password(replacement),
	})
	require.NoError(t, err)
	before := len(h.revokedIDs())
	reqCtx := h.anonymousContext(http.MethodPost, "/api/user/password/reset", strings.NewReader(string(payload)))
	resp := h.hs.ResetPassword(reqCtx)
	require.NotContains(t, string(resp.Body()), "Invalid or expired reset password code", "reset code was rejected before the user update")
	h.observe(t, "emailed reset", resp.Status(), resp.Body())
	return passwordResult{status: resp.Status(), revoked: len(h.revokedIDs()) > before}
}

func (h *passwordRedirectHarness) observe(t *testing.T, action string, status int, body []byte) {
	t.Helper()
	t.Logf("%s status %d", action, status)
	if status >= 200 && status < 300 {
		return
	}
	// Keep the failure body for debugging refused updates. It is an API message, not a secret.
	t.Logf("%s body %s", action, string(body))
}

func (h *passwordRedirectHarness) authenticates(t *testing.T, login, secret string) bool {
	t.Helper()
	_, err := h.passwords.AuthenticatePassword(context.Background(), &authn.Request{}, login, secret)
	return err == nil
}

func (h *passwordRedirectHarness) revokedIDs() []int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]int64, len(h.revoked))
	copy(out, h.revoked)
	return out
}

func (h *passwordRedirectHarness) signedInContext(account account, method, target string, body io.Reader, params map[string]string) *contextmodel.ReqContext {
	signedIn := &user.SignedInUser{
		UserID:  account.id,
		OrgID:   account.orgID,
		Login:   account.login,
		Email:   account.email,
		OrgRole: "Admin",
	}
	return h.requestContext(method, target, body, params, signedIn, true)
}

func (h *passwordRedirectHarness) anonymousContext(method, target string, body io.Reader) *contextmodel.ReqContext {
	return h.requestContext(method, target, body, nil, &user.SignedInUser{IsAnonymous: true}, false)
}

func (h *passwordRedirectHarness) requestContext(method, target string, body io.Reader, params map[string]string, signedIn *user.SignedInUser, withRequester bool) *contextmodel.ReqContext {
	req := httptest.NewRequest(method, target, body)
	req.Header.Set("Content-Type", "application/json")
	if params != nil {
		req = web.SetURLParams(req, params)
	}
	reqCtx := &contextmodel.ReqContext{
		Context:      &web.Context{Req: req, Resp: web.NewResponseWriter(method, httptest.NewRecorder())},
		SignedInUser: signedIn,
		IsSignedIn:   withRequester,
		Logger:       log.NewNopLogger(),
	}
	ctx := req.Context()
	ctx = context.WithValue(ctx, ctxkey.Key{}, reqCtx)
	if withRequester {
		ctx = identity.WithRequester(ctx, signedIn)
	}
	req = req.WithContext(ctx)
	reqCtx.Req = req
	return reqCtx
}

func (h *passwordRedirectHarness) serveUserAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		matched := h.usersMatching(r)
		list := map[string]any{
			"apiVersion": "v1",
			"kind":       "List",
			"items":      matched,
		}
		_ = json.NewEncoder(w).Encode(list)
		return
	}
	h.k8sUpdates.Add(1)
	var sent map[string]any
	_ = json.NewDecoder(r.Body).Decode(&sent)
	if sent == nil {
		sent = map[string]any{
			"apiVersion": iamv0.GroupVersion.Identifier(),
			"kind":       "User",
		}
	}
	_ = json.NewEncoder(w).Encode(sent)
}

func (h *passwordRedirectHarness) usersMatching(r *http.Request) []iamv0.User {
	raw := r.URL.RequestURI()
	h.mu.Lock()
	defer h.mu.Unlock()
	matched := make([]iamv0.User, 0, 1)
	for id, record := range h.records {
		if !strings.Contains(raw, "/namespaces/"+record.Namespace+"/") {
			continue
		}
		token := "deprecatedInternalID=" + strconv.FormatInt(id, 10)
		encoded := "deprecatedInternalID%3D" + strconv.FormatInt(id, 10)
		if strings.Contains(raw, token) || strings.Contains(raw, encoded) {
			matched = append(matched, record)
		}
	}
	return matched
}

type directRestConfigProvider struct {
	serverURL string
}

func (p *directRestConfigProvider) GetDirectRestConfig(_ *contextmodel.ReqContext) *rest.Config {
	return &rest.Config{Host: p.serverURL}
}

func (p *directRestConfigProvider) DirectlyServeHTTP(http.ResponseWriter, *http.Request) {}

func (p *directRestConfigProvider) IsReady() bool { return true }

var _ apiserver.DirectRestConfigProvider = (*directRestConfigProvider)(nil)

type syncInt struct {
	mu sync.Mutex
	n  int
}

func (s *syncInt) Add(d int) {
	s.mu.Lock()
	s.n += d
	s.mu.Unlock()
}

func (s *syncInt) Load() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// emailResetCode reproduces notifications.createUserEmailCode so the reset
// handler can be given a code its real validator accepts. The code is derived
// from the stored user and the test key; it is not a credential.
func emailResetCode(cfg *setting.Cfg, usr *user.User) (string, error) {
	minutes := cfg.EmailCodeValidMinutes
	start := time.Now()
	startStr := start.Format("200601021504")
	endStr := start.Add(time.Minute * time.Duration(minutes)).Format("200601021504")
	payload := strconv.FormatInt(usr.ID, 10) + usr.Email + usr.Login + string(usr.Password) + usr.Rands
	mac := hmac.New(sha256.New, []byte(cfg.SecretKey))
	if _, err := mac.Write([]byte(payload + startStr + endStr)); err != nil {
		return "", err
	}
	code := fmt.Sprintf("%s%06d%s", startStr, minutes, hex.EncodeToString(mac.Sum(nil)))
	code += hex.EncodeToString([]byte(usr.Login))
	return code, nil
}
