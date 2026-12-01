package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/grafana/grafana/pkg/api/dtos"
	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/events"
	"github.com/grafana/grafana/pkg/infra/metrics"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/org"
	"github.com/grafana/grafana/pkg/services/quota"
	tempuser "github.com/grafana/grafana/pkg/services/temp_user"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

// maxPreAuthFormBodySize caps pre-auth form-shaped request bodies (signup, password reset, invite completion, login).
const maxPreAuthFormBodySize = 100 * 1024 // 100 KiB

// GET /api/user/signup/options
func (hs *HTTPServer) GetSignUpOptions(c *contextmodel.ReqContext) response.Response {
	return response.JSON(http.StatusOK, util.DynMap{
		"verifyEmailEnabled": hs.Cfg.VerifyEmailEnabled,
		"autoAssignOrg":      hs.Cfg.AutoAssignOrg,
	})
}

// POST /api/user/signup
func (hs *HTTPServer) SignUp(c *contextmodel.ReqContext) response.Response {
	c.Req.Body = http.MaxBytesReader(c.Resp, c.Req.Body, maxPreAuthFormBodySize)

	form := dtos.SignUpForm{}
	var err error
	if err = web.Bind(c.Req, &form); err != nil {
		return response.Error(http.StatusBadRequest, "bad request data", err)
	}
	if !hs.Cfg.AllowUserSignUp {
		return response.Error(http.StatusUnauthorized, "User signup is disabled", nil)
	}

	form.Email, err = ValidateAndNormalizeEmail(form.Email)
	if err != nil {
		return response.Error(http.StatusBadRequest, "Invalid email address", nil)
	}

	existing := user.GetUserByLoginQuery{LoginOrEmail: form.Email}
	_, err = hs.userService.GetByLogin(c.Req.Context(), &existing)
	if err == nil {
		return response.Error(http.StatusUnprocessableEntity, "User with same email address already exists", nil)
	}

	userID, err := identity.UserIdentifier(c.GetID())
	if err != nil {
		hs.log.Debug("Failed to parse user id", "err", err)
	}

	cmd := tempuser.CreateTempUserCommand{}
	cmd.OrgID = -1
	cmd.Email = form.Email
	cmd.Status = tempuser.TmpUserSignUpStarted
	cmd.InvitedByUserID = userID
	cmd.Code, err = util.GetRandomString(20)
	if err != nil {
		return response.Error(http.StatusInternalServerError, "Failed to generate random string", err)
	}
	cmd.RemoteAddr = c.RemoteAddr()

	if _, err := hs.tempUserService.CreateTempUser(c.Req.Context(), &cmd); err != nil {
		return response.Error(http.StatusInternalServerError, "Failed to create signup", err)
	}

	if err := hs.bus.Publish(c.Req.Context(), &events.SignUpStarted{
		Email: form.Email,
		Code:  cmd.Code,
	}); err != nil {
		return response.Error(http.StatusInternalServerError, "Failed to publish event", err)
	}

	metrics.MApiUserSignUpStarted.Inc()

	return response.JSON(http.StatusOK, util.DynMap{"status": "SignUpCreated"})
}

func (hs *HTTPServer) SignUpStep2(c *contextmodel.ReqContext) response.Response {
	c.Req.Body = http.MaxBytesReader(c.Resp, c.Req.Body, maxPreAuthFormBodySize)

	form := dtos.SignUpStep2Form{}
	if err := web.Bind(c.Req, &form); err != nil {
		return response.Error(http.StatusBadRequest, "bad request data", err)
	}
	if !hs.Cfg.AllowUserSignUp {
		return response.Error(http.StatusUnauthorized, "User signup is disabled", nil)
	}

	createUserCmd := user.CreateUserCommand{
		Email:    form.Email,
		Login:    form.Username,
		Name:     form.Name,
		Password: form.Password,
		OrgName:  form.OrgName,
	}

	// verify email
	if hs.Cfg.VerifyEmailEnabled {
		if ok, rsp := hs.verifyUserSignUpEmail(c.Req.Context(), form.Email, form.Code); !ok {
			return rsp
		}
		createUserCmd.EmailVerified = true
	}

	usr, invites, rsp := hs.createSignUpUser(c.Req.Context(), &createUserCmd)
	if rsp != nil {
		return rsp
	}

	// publish signup event
	if err := hs.bus.Publish(c.Req.Context(), &events.SignUpCompleted{
		Email: usr.Email,
		Name:  usr.NameOrFallback(),
	}); err != nil {
		return response.Error(http.StatusInternalServerError, "Failed to publish event", err)
	}

	// mark temp user as completed
	if ok, rsp := hs.updateTempUserStatus(c.Req.Context(), form.Code, tempuser.TmpUserCompleted); !ok {
		return rsp
	}

	apiResponse := util.DynMap{"message": "User sign up completed successfully", "code": "redirect-to-landing-page"}
	if len(invites) > 0 {
		apiResponse["code"] = "redirect-to-select-org"
	}

	if err := hs.loginUserWithUser(usr, c); err != nil {
		return response.Error(http.StatusInternalServerError, "failed to login user", err)
	}

	metrics.MApiUserSignUpCompleted.Inc()

	return response.JSON(http.StatusOK, apiResponse)
}

// createSignUpUser creates the user and adds it to the orgs of its pending invites, provided
// that neither the global user quota nor the quota of any org it joins is reached.
func (hs *HTTPServer) createSignUpUser(ctx context.Context, cmd *user.CreateUserCommand) (*user.User, []*tempuser.TempUserDTO, response.Response) {
	hs.newUserQuotaMu.Lock()
	defer hs.newUserQuotaMu.Unlock()

	invitesQuery := tempuser.GetTempUsersQuery{Email: cmd.Email, Status: tempuser.TmpUserInvitePending}
	invites, err := hs.tempUserService.GetTempUsersQuery(ctx, &invitesQuery)
	if err != nil {
		return nil, nil, response.Error(http.StatusInternalServerError, "Failed to query database for invites", err)
	}

	// Pin the org id so user creation joins the org the quota was checked against.
	var joinOrgIDs []int64
	if hs.Cfg.AutoAssignOrg {
		cmd.OrgID = int64(hs.Cfg.AutoAssignOrgId)
		joinOrgIDs = append(joinOrgIDs, cmd.OrgID)
	}
	for _, invite := range invites {
		joinOrgIDs = append(joinOrgIDs, invite.OrgID)
	}
	if rsp := hs.checkNewUserQuota(ctx, joinOrgIDs...); rsp != nil {
		return nil, nil, rsp
	}

	usr, err := hs.userService.Create(ctx, cmd)
	if err != nil {
		if errors.Is(err, user.ErrUserAlreadyExists) {
			return nil, nil, response.Error(http.StatusUnauthorized, "User with same email address already exists", nil)
		}
		return nil, nil, response.Error(http.StatusInternalServerError, "Failed to create user", err)
	}

	for _, invite := range invites {
		if ok, rsp := hs.applyUserInvite(ctx, usr, invite, false); !ok {
			return nil, nil, rsp
		}
	}
	return usr, invites, nil
}

// checkNewUserQuota returns a 403 response when creating one more user and adding it to
// orgIDs would exceed the global user quota or the quotas of those orgs. With no orgIDs the
// user gets a new org, so only global limits apply. Sign-up and invite completion are
// anonymous, so the quota middleware cannot scope its check to the orgs being joined.
// Callers hold newUserQuotaMu until the user and its org memberships are written, so
// concurrent completions are counted against each other.
func (hs *HTTPServer) checkNewUserQuota(ctx context.Context, orgIDs ...int64) response.Response {
	check := func(srv string, params *quota.ScopeParameters) response.Response {
		reached, err := hs.QuotaService.CheckQuotaReached(ctx, quota.TargetSrv(srv), params)
		if err != nil {
			return response.Error(http.StatusInternalServerError, "Failed to get quota", err)
		}
		if reached {
			return response.Error(http.StatusForbidden, fmt.Sprintf("%s Quota reached", srv), nil)
		}
		return nil
	}

	if rsp := check(user.QuotaTargetSrv, nil); rsp != nil {
		return rsp
	}
	if len(orgIDs) == 0 {
		return check(org.QuotaTargetSrv, nil)
	}
	for _, orgID := range orgIDs {
		if rsp := check(org.QuotaTargetSrv, &quota.ScopeParameters{OrgID: orgID}); rsp != nil {
			return rsp
		}
	}
	return nil
}

func (hs *HTTPServer) verifyUserSignUpEmail(ctx context.Context, email string, code string) (bool, response.Response) {
	query := tempuser.GetTempUserByCodeQuery{Code: code}

	queryResult, err := hs.tempUserService.GetTempUserByCode(ctx, &query)
	if err != nil {
		if errors.Is(err, tempuser.ErrTempUserNotFound) {
			return false, response.Error(http.StatusNotFound, "Invalid email verification code", nil)
		}
		return false, response.Error(http.StatusInternalServerError, "Failed to read temp user", err)
	}

	tempUser := queryResult
	if tempUser.Email != email {
		return false, response.Error(http.StatusNotFound, "Email verification code does not match email", nil)
	}

	return true, nil
}
