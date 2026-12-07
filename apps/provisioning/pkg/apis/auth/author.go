package auth

import (
	"context"

	authlib "github.com/grafana/authlib/types"

	"github.com/grafana/grafana/apps/provisioning/pkg/repository"
	"github.com/grafana/grafana/pkg/apimachinery/identity"
)

// GetUserSignature returns the commit signature for the user in ctx. It
// returns false when there is no requester or the request is not made by a
// user (for example a background service identity), in which case the caller
// should not attribute anything to a user.
//
// Profile fields are editable by the user, so only values that are safe to
// write into a git identity are returned. The email is only returned once it
// has been verified: an unverified address may belong to someone else, and git
// hosts link commits to accounts by email. When a field is left empty the
// commit keeps the default Grafana value for it.
func GetUserSignature(ctx context.Context) (repository.CommitSignature, bool) {
	id, err := identity.GetRequester(ctx)
	if err != nil || !id.IsIdentityType(authlib.TypeUser) {
		return repository.CommitSignature{}, false
	}

	sig := repository.CommitSignature{
		Name: repository.SignatureFieldOr(id.GetName(), repository.SignatureFieldOr(id.GetLogin(), "")),
	}
	if id.GetEmailVerified() {
		sig.Email = repository.SignatureFieldOr(id.GetEmail(), "")
	}
	return sig, true
}
