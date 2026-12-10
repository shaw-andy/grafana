package loginattempt

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"
)

// MaxUsernameLength matches the width of login_attempt.username. SQLite does
// not enforce the declared width, so it has to be checked before inserting.
const MaxUsernameLength = 190

var ErrUsernameTooLong = errors.New("username exceeds maximum length for login attempts")

// UsernameTooLong reports whether username, as stored, exceeds MaxUsernameLength.
func UsernameTooLong(username string) bool {
	if len(username) <= MaxUsernameLength {
		return false
	}
	return utf8.RuneCountInString(strings.ToLower(username)) > MaxUsernameLength
}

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
}

type LoginAttempt struct {
	Id        int64
	Username  string
	IpAddress string
	Created   int64
}
