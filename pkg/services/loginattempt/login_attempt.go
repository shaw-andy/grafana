package loginattempt

import (
	"context"
)

type Service interface {
	// Add adds a new login attempt record for provided username
	Add(ctx context.Context, username, ipAddress string) error
	// Validate checks if username has to many login attempts inside a window.
	// Will return true if provided username do not have too many attempts.
	Validate(ctx context.Context, username string) (bool, error)
	// Validate checks if IP address has to many login attempts inside a window.
	// Will return true if provided IP address do not have too many attempts.
	ValidateIPAddress(ctx context.Context, ipAddress string) (bool, error)
	// Reset resets all login attempts attached to username
	Reset(ctx context.Context, username string) error
	// Reserve records a login attempt for username and IP address before the
	// credentials are checked and reports whether it is within the configured
	// limits. An attempt over a limit is not kept. A kept attempt counts as a
	// failure unless it is released with Release.
	Reserve(ctx context.Context, username, ipAddress string) (Reservation, error)
	// Release removes an attempt kept by Reserve, used once the credentials
	// turn out to be valid.
	Release(ctx context.Context, reservation Reservation) error
}

type Reservation struct {
	// AttemptID is the recorded attempt, or 0 when nothing was kept.
	AttemptID        int64
	UsernameBlocked  bool
	IPAddressBlocked bool
}

type LoginAttempt struct {
	Id        int64
	Username  string
	IpAddress string
	Created   int64
}
