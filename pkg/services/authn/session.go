package authn

import (
	"context"
	"errors"

	"github.com/grafana/grafana/pkg/models/usertoken"
)

// ErrSessionNotValid is returned when a session token no longer exists, was revoked or has expired.
var ErrSessionNotValid = errors.New("session is no longer valid")

// SessionValidator checks that a session token is still valid in the session store.
type SessionValidator interface {
	ValidateSession(ctx context.Context, token *usertoken.UserToken) error
}

// SessionCheck re-checks the session that authenticated a request.
type SessionCheck func(ctx context.Context) error

type sessionCheckKey struct{}

// WithSessionCheck stores check in ctx so that long-lived connections opened by a
// session-authenticated request, such as websockets, can detect logout and revocation.
func WithSessionCheck(ctx context.Context, check SessionCheck) context.Context {
	return context.WithValue(ctx, sessionCheckKey{}, check)
}

// SessionCheckFromContext returns the session check stored in ctx, if the request was
// authenticated with a session.
func SessionCheckFromContext(ctx context.Context) (SessionCheck, bool) {
	check, ok := ctx.Value(sessionCheckKey{}).(SessionCheck)
	return check, ok && check != nil
}
