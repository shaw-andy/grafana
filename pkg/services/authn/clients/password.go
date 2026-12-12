package clients

import (
	"context"
	"errors"
	"net"

	"go.opentelemetry.io/otel/trace"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/loginattempt"
	"github.com/grafana/grafana/pkg/web"
)

var (
	errInvalidPassword                    = errutil.Unauthorized("password-auth.invalid", errutil.WithPublicMessage("Invalid password or username"))
	errPasswordAuthFailed                 = errutil.Unauthorized("password-auth.failed", errutil.WithPublicMessage("Invalid username or password"))
	errPasswordClientTooManyLoginAttempts = errutil.Unauthorized("login-attempt.blocked", errutil.WithPublicMessage("Login temporarily blocked"))
)

var _ authn.PasswordClient = new(Password)

func ProvidePassword(loginAttempts loginattempt.Service, tracer trace.Tracer, clients ...authn.PasswordClient) *Password {
	return &Password{loginAttempts: loginAttempts, clients: clients, log: log.New("authn.password"), tracer: tracer}
}

type Password struct {
	loginAttempts  loginattempt.Service
	clients        []authn.PasswordClient
	log            log.Logger
	tracer         trace.Tracer
	trustedProxies []*net.IPNet
}

// WithTrustedProxies sets the reverse proxies whose X-Forwarded-For entries are used to
// attribute failed logins to a client IP address.
func (c *Password) WithTrustedProxies(trustedProxies []*net.IPNet) *Password {
	c.trustedProxies = trustedProxies
	return c
}

func (c *Password) AuthenticatePassword(ctx context.Context, r *authn.Request, username, password string) (*authn.Identity, error) {
	ctx, span := c.tracer.Start(ctx, "authn.password.AuthenticatePassword")
	defer span.End()
	r.SetMeta(authn.MetaKeyUsername, username)

	ok, err := c.loginAttempts.Validate(ctx, username)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errPasswordAuthFailed.Errorf("too many consecutive incorrect login attempts for user - login for user temporarily blocked")
	}

	// Resolved once so the address that is checked is the address the failure is recorded against.
	clientIP := web.ClientIP(r.HTTPRequest, c.trustedProxies)
	ok, err = c.loginAttempts.ValidateIPAddress(ctx, clientIP)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errPasswordClientTooManyLoginAttempts.Errorf("too many consecutive incorrect login attempts for IP address - login for IP address temporarily blocked")
	}

	if len(password) == 0 {
		return nil, errPasswordAuthFailed.Errorf("no password provided")
	}

	var clientErrs error
	for _, pwClient := range c.clients {
		identity, clientErr := pwClient.AuthenticatePassword(ctx, r, username, password)
		clientErrs = errors.Join(clientErrs, clientErr)
		// we always try next client on any error
		if clientErr != nil {
			c.log.FromContext(ctx).Debug("Failed to authenticate password identity", "client", pwClient, "error", clientErr)
			continue
		}

		if identity == nil {
			continue
		}

		return identity, nil
	}

	err = c.loginAttempts.Add(ctx, username, clientIP)
	if err != nil {
		return nil, err
	}

	return nil, errPasswordAuthFailed.Errorf("failed to authenticate identity: %w", clientErrs)
}
